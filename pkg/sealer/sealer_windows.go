//go:build windows

package sealer

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"syscall"
	"unsafe"
)

const (
	ncryptPlatformProviderName = "Microsoft Platform Crypto Provider"
	ncryptSEALKeyName          = "SalpSealerTPMKey"
	ncryptRSAAlg               = "RSA"
	ncryptKeyLengthProp        = "Length"
	ncryptPadOAEPFlag          = 0x00000004
	ncryptOverwriteKeyFlag     = 0x00000080
	tpmEnvelopeMagic           = "TPM1"
	cryptProtectUIForbidden    = 0x1
)

type dataBlob struct {
	cbData uint32
	pbData *byte
}

type bcryptOAEPPaddingInfo struct {
	pszAlgId *uint16
	pbLabel  *byte
	cbLabel  uint32
}

var (
	crypt32              = syscall.NewLazyDLL("crypt32.dll")
	kernel32             = syscall.NewLazyDLL("kernel32.dll")
	procCryptProtectData = crypt32.NewProc("CryptProtectData")
	procCryptUnprotect   = crypt32.NewProc("CryptUnprotectData")
	procLocalFree        = kernel32.NewProc("LocalFree")

	ncryptDLL                 = syscall.NewLazyDLL("ncrypt.dll")
	procNCryptOpenProvider    = ncryptDLL.NewProc("NCryptOpenStorageProvider")
	procNCryptOpenKey         = ncryptDLL.NewProc("NCryptOpenKey")
	procNCryptCreatePersisted = ncryptDLL.NewProc("NCryptCreatePersistedKey")
	procNCryptSetProperty     = ncryptDLL.NewProc("NCryptSetProperty")
	procNCryptFinalizeKey     = ncryptDLL.NewProc("NCryptFinalizeKey")
	procNCryptEncrypt         = ncryptDLL.NewProc("NCryptEncrypt")
	procNCryptDecrypt         = ncryptDLL.NewProc("NCryptDecrypt")
	procNCryptFreeObject      = ncryptDLL.NewProc("NCryptFreeObject")
)

func bytesToBlob(b []byte) dataBlob {
	if len(b) == 0 {
		return dataBlob{}
	}
	return dataBlob{cbData: uint32(len(b)), pbData: &b[0]}
}

func blobToBytes(b dataBlob) []byte {
	if b.cbData == 0 || b.pbData == nil {
		return nil
	}
	out := make([]byte, b.cbData)
	copy(out, unsafe.Slice(b.pbData, b.cbData))
	return out
}

func dpapiEntropy(label string) []byte {
	sum := sha256.Sum256([]byte("salp-sealer-v1:" + label))
	return sum[:]
}

func dpapiProtect(label string, plain []byte) ([]byte, error) {
	in := bytesToBlob(plain)
	ent := bytesToBlob(dpapiEntropy(label))
	var out dataBlob
	r, _, err := procCryptProtectData.Call(
		uintptr(unsafe.Pointer(&in)), 0,
		uintptr(unsafe.Pointer(&ent)), 0, 0,
		cryptProtectUIForbidden, uintptr(unsafe.Pointer(&out)),
	)
	if r == 0 {
		return nil, fmt.Errorf("Windows DPAPI CryptProtectData failed for the current user session: %w", err)
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(out.pbData)))
	// Prepend the label-bound magic so Unseal can refuse cross-label replay
	// even when DPAPI itself succeeds.
	sealed := blobToBytes(out)
	return append([]byte("SDP1"), sealed...), nil
}

func dpapiUnprotect(label string, sealed []byte) ([]byte, error) {
	if !bytes.HasPrefix(sealed, []byte("SDP1")) {
		return nil, ErrLabelMismatch
	}
	in := bytesToBlob(sealed[4:])
	ent := bytesToBlob(dpapiEntropy(label))
	var out dataBlob
	r, _, err := procCryptUnprotect.Call(
		uintptr(unsafe.Pointer(&in)), 0,
		uintptr(unsafe.Pointer(&ent)), 0, 0,
		cryptProtectUIForbidden, uintptr(unsafe.Pointer(&out)),
	)
	if r == 0 {
		return nil, fmt.Errorf("%w: %v", ErrLabelMismatch, err)
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(out.pbData)))
	return blobToBytes(out), nil
}

// ProbeCNGTPMAvailable checks whether the Windows CNG Platform Crypto
// Provider (TPM 2.0 KSP) can be opened without blocking on non-TPM systems.
func ProbeCNGTPMAvailable() bool {
	if err := ncryptDLL.Load(); err != nil {
		return false
	}
	prov, err := syscall.UTF16PtrFromString(ncryptPlatformProviderName)
	if err != nil {
		return false
	}
	var hProv uintptr
	r, _, _ := procNCryptOpenProvider.Call(uintptr(unsafe.Pointer(&hProv)), uintptr(unsafe.Pointer(prov)), 0)
	if r != 0 || hProv == 0 {
		return false
	}
	_, _, _ = procNCryptFreeObject.Call(hProv)
	return true
}

func openOrCreateTPMSealKey(createIfMissing bool) (uintptr, uintptr, error) {
	if err := ncryptDLL.Load(); err != nil {
		return 0, 0, err
	}
	provUTF16, _ := syscall.UTF16PtrFromString(ncryptPlatformProviderName)
	keyUTF16, _ := syscall.UTF16PtrFromString(ncryptSEALKeyName)
	algUTF16, _ := syscall.UTF16PtrFromString(ncryptRSAAlg)
	lenPropUTF16, _ := syscall.UTF16PtrFromString(ncryptKeyLengthProp)

	var hProv, hKey uintptr
	r, _, _ := procNCryptOpenProvider.Call(uintptr(unsafe.Pointer(&hProv)), uintptr(unsafe.Pointer(provUTF16)), 0)
	if r != 0 || hProv == 0 {
		return 0, 0, fmt.Errorf("NCryptOpenStorageProvider failed: 0x%x", uint32(r))
	}
	r, _, _ = procNCryptOpenKey.Call(hProv, uintptr(unsafe.Pointer(&hKey)), uintptr(unsafe.Pointer(keyUTF16)), 0, 0)
	if r == 0 && hKey != 0 {
		return hProv, hKey, nil
	}
	if !createIfMissing {
		_, _, _ = procNCryptFreeObject.Call(hProv)
		return 0, 0, fmt.Errorf("TPM seal key not found: 0x%x", uint32(r))
	}
	r, _, _ = procNCryptCreatePersisted.Call(
		hProv, uintptr(unsafe.Pointer(&hKey)),
		uintptr(unsafe.Pointer(algUTF16)), uintptr(unsafe.Pointer(keyUTF16)),
		0, ncryptOverwriteKeyFlag,
	)
	if r != 0 || hKey == 0 {
		_, _, _ = procNCryptFreeObject.Call(hProv)
		return 0, 0, fmt.Errorf("NCryptCreatePersistedKey failed: 0x%x", uint32(r))
	}
	bits := uint32(2048)
	r, _, _ = procNCryptSetProperty.Call(hKey, uintptr(unsafe.Pointer(lenPropUTF16)), uintptr(unsafe.Pointer(&bits)), 4, 0)
	if r != 0 {
		_, _, _ = procNCryptFreeObject.Call(hKey)
		_, _, _ = procNCryptFreeObject.Call(hProv)
		return 0, 0, fmt.Errorf("NCryptSetProperty(Length) failed: 0x%x", uint32(r))
	}
	r, _, _ = procNCryptFinalizeKey.Call(hKey, 0)
	if r != 0 {
		_, _, _ = procNCryptFreeObject.Call(hKey)
		_, _, _ = procNCryptFreeObject.Call(hProv)
		return 0, 0, fmt.Errorf("NCryptFinalizeKey failed: 0x%x", uint32(r))
	}
	return hProv, hKey, nil
}

func cngTPMProtect(label string, plain []byte) ([]byte, error) {
	hProv, hKey, err := openOrCreateTPMSealKey(true)
	if err != nil {
		return nil, err
	}
	defer func() {
		_, _, _ = procNCryptFreeObject.Call(hKey)
		_, _, _ = procNCryptFreeObject.Call(hProv)
	}()

	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		return nil, err
	}
	defer clear(dek)

	shaAlg, _ := syscall.UTF16PtrFromString("SHA256")
	padInfo := bcryptOAEPPaddingInfo{pszAlgId: shaAlg}
	var wrappedLen uint32
	r, _, _ := procNCryptEncrypt.Call(
		hKey, uintptr(unsafe.Pointer(&dek[0])), uintptr(len(dek)),
		uintptr(unsafe.Pointer(&padInfo)), 0, 0,
		uintptr(unsafe.Pointer(&wrappedLen)), ncryptPadOAEPFlag,
	)
	if r != 0 || wrappedLen == 0 || wrappedLen > 4096 {
		return nil, fmt.Errorf("NCryptEncrypt size probe failed: 0x%x", uint32(r))
	}
	wrapped := make([]byte, wrappedLen)
	r, _, _ = procNCryptEncrypt.Call(
		hKey, uintptr(unsafe.Pointer(&dek[0])), uintptr(len(dek)),
		uintptr(unsafe.Pointer(&padInfo)), uintptr(unsafe.Pointer(&wrapped[0])),
		uintptr(wrappedLen), uintptr(unsafe.Pointer(&wrappedLen)), ncryptPadOAEPFlag,
	)
	if r != 0 {
		return nil, fmt.Errorf("NCryptEncrypt failed: 0x%x", uint32(r))
	}
	wrapped = wrapped[:wrappedLen]

	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	aadInput := append(append([]byte{}, wrapped...), []byte(label)...)
	aad := sha256.Sum256(aadInput)
	ct := gcm.Seal(nil, nonce, plain, aad[:])

	out := make([]byte, 0, len(tpmEnvelopeMagic)+2+len(wrapped)+len(nonce)+len(ct))
	out = append(out, []byte(tpmEnvelopeMagic)...)
	out = append(out, byte(len(wrapped)>>8), byte(len(wrapped)))
	out = append(out, wrapped...)
	out = append(out, nonce...)
	out = append(out, ct...)
	return out, nil
}

func cngTPMUnprotect(label string, sealed []byte) ([]byte, error) {
	if !bytes.HasPrefix(sealed, []byte(tpmEnvelopeMagic)) || len(sealed) < len(tpmEnvelopeMagic)+2+12+16 {
		return nil, ErrLabelMismatch
	}
	wLen := (int(sealed[4]) << 8) | int(sealed[5])
	pos := 6
	if wLen <= 0 || pos+wLen+12+16 > len(sealed) {
		return nil, ErrLabelMismatch
	}
	wrapped := sealed[pos : pos+wLen]
	pos += wLen
	nonce := sealed[pos : pos+12]
	ct := sealed[pos+12:]

	hProv, hKey, err := openOrCreateTPMSealKey(false)
	if err != nil {
		return nil, err
	}
	defer func() {
		_, _, _ = procNCryptFreeObject.Call(hKey)
		_, _, _ = procNCryptFreeObject.Call(hProv)
	}()
	shaAlg, _ := syscall.UTF16PtrFromString("SHA256")
	padInfo := bcryptOAEPPaddingInfo{pszAlgId: shaAlg}
	var dekLen uint32
	r, _, _ := procNCryptDecrypt.Call(
		hKey, uintptr(unsafe.Pointer(&wrapped[0])), uintptr(len(wrapped)),
		uintptr(unsafe.Pointer(&padInfo)), 0, 0,
		uintptr(unsafe.Pointer(&dekLen)), ncryptPadOAEPFlag,
	)
	if r != 0 || dekLen == 0 || dekLen > 256 {
		return nil, fmt.Errorf("NCryptDecrypt size probe failed: 0x%x", uint32(r))
	}
	dek := make([]byte, dekLen)
	defer clear(dek)
	r, _, _ = procNCryptDecrypt.Call(
		hKey, uintptr(unsafe.Pointer(&wrapped[0])), uintptr(len(wrapped)),
		uintptr(unsafe.Pointer(&padInfo)), uintptr(unsafe.Pointer(&dek[0])),
		uintptr(dekLen), uintptr(unsafe.Pointer(&dekLen)), ncryptPadOAEPFlag,
	)
	if r != 0 {
		return nil, fmt.Errorf("NCryptDecrypt failed: 0x%x", uint32(r))
	}
	dek = dek[:dekLen]
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	aadInput := append(append([]byte{}, wrapped...), []byte(label)...)
	aad := sha256.Sum256(aadInput)
	plain, err := gcm.Open(nil, nonce, ct, aad[:])
	if err != nil {
		return nil, ErrLabelMismatch
	}
	return plain, nil
}

type platformSealer struct {
	backend string
}

// NewPlatformSealer selects the best available Windows sealing backend.
func NewPlatformSealer(cfg SealerConfig) (Sealer, error) {
	backend := cfg.Backend
	switch backend {
	case "", "auto":
		backend = "dpapi"
		if cfg.PreferHardware || cfg.RequireHardware {
			if ProbeCNGTPMAvailable() {
				backend = "cng-tpm"
			} else if cfg.RequireHardware {
				return nil, ErrHardwareKeyRequired
			}
		}
	case "dpapi":
		// Windows DPAPI is always available for the current user.
	case "cng-tpm":
		if !ProbeCNGTPMAvailable() {
			return nil, ErrHardwareKeyRequired
		}
	default:
		return nil, fmt.Errorf("sealer: unsupported windows backend %q", backend)
	}
	return &platformSealer{backend: backend}, nil
}

func (s *platformSealer) BackendName() string { return s.backend }

func (s *platformSealer) Seal(ctx context.Context, label string, plaintext []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(plaintext) == 0 {
		return nil, ErrEmptyPlaintext
	}
	if s.backend == "cng-tpm" {
		sealed, err := cngTPMProtect(label, plaintext)
		if err != nil {
			return nil, err
		}
		return sealed, nil
	}
	return dpapiProtect(label, plaintext)
}

func (s *platformSealer) Unseal(ctx context.Context, label string, ciphertext []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(ciphertext) == 0 {
		return nil, ErrEmptyCiphertext
	}
	if bytes.HasPrefix(ciphertext, []byte(tpmEnvelopeMagic)) {
		return cngTPMUnprotect(label, ciphertext)
	}
	if s.backend == "cng-tpm" {
		return nil, ErrLabelMismatch
	}
	return dpapiUnprotect(label, ciphertext)
}
