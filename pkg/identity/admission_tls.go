package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"time"
)

var admissionOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 3, 1}

func checkAdmission(raw []byte, pub ed25519.PublicKey, trust *TrustStore, network string, now time.Time) (*AdmissionClaims, error) {
	if trust == nil || len(raw) == 0 || len(raw) > 8192 {
		return nil, errors.New("transport: missing or invalid admission certificate")
	}
	for _, root := range trust.Roots() {
		claims, err := VerifyAdmissionCert(raw, root, now)
		if err != nil {
			continue
		}
		// SALP-L5: the admission gate uses the same issuance skew as
		// VerifyAdmissionCert so a cert verified with skew cannot fail here.
		if claims.NetworkID != network || !claims.SubjectPubKey.Equal(pub) || now.Before(claims.IssuedAt.Add(-clockSkew)) || !now.Before(claims.ExpiresAt) {
			return nil, errors.New("transport: admission does not match network, key or current time")
		}
		if trust.IsRevokedPeer(PeerIDFromPublic(pub), pub) || trust.IsRevokedCert(raw) {
			return nil, RevokedError
		}
		return claims, nil
	}
	return nil, errors.New("transport: admission has no trusted signature")
}

// AdmissionTLS wraps a root-issued Salp admission certificate in a TLS leaf
// bound to the same Ed25519 key. The Salp root, not the Web PKI, anchors trust.
func AdmissionTLS(priv ed25519.PrivateKey, admission []byte, trust *TrustStore, network string) (tls.Certificate, func([][]byte) error, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return tls.Certificate{}, nil, errors.New("transport: invalid node signing key")
	}
	pub := priv.Public().(ed25519.PublicKey)
	claims, err := checkAdmission(admission, pub, trust, network, time.Now())
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	serial.Add(serial, big.NewInt(1))
	template := &x509.Certificate{SerialNumber: serial, NotBefore: claims.IssuedAt, NotAfter: claims.ExpiresAt, KeyUsage: x509.KeyUsageDigitalSignature, ExtraExtensions: []pkix.Extension{{Id: admissionOID, Value: admission}}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, admissionVerifier(trust, network), nil
}

func admissionVerifier(trust *TrustStore, network string) func([][]byte) error {
	return func(chain [][]byte) error {
		if len(chain) != 1 || len(chain[0]) > 16*1024 {
			return errors.New("transport: invalid peer certificate chain")
		}
		leaf, err := x509.ParseCertificate(chain[0])
		if err != nil {
			return err
		}
		pub, ok := leaf.PublicKey.(ed25519.PublicKey)
		if !ok {
			return errors.New("transport: peer signing key is not Ed25519")
		}
		for _, ext := range leaf.Extensions {
			if ext.Id.Equal(admissionOID) {
				_, err = checkAdmission(ext.Value, pub, trust, network, time.Now())
				return err
			}
		}
		return errors.New("transport: peer has no admission certificate")
	}
}
