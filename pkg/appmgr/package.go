// Package appmgr stores signed, static Web apps. These apps have no core
// capabilities and do not share trust with executable plugins or the network.
package appmgr

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"unicode/utf8"
)

const (
	MaxPackage = 384 << 10
	maxHTML    = 256 << 10
)

var (
	idPattern      = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,46}[a-z0-9])?$`)
	versionPattern = regexp.MustCompile(`^[0-9]{1,8}\.[0-9]{1,8}\.[0-9]{1,8}$`)
	ErrExists      = errors.New("app already installed; uninstall before replacing")
)

type Manifest struct {
	Format  int    `json:"format"`
	ID      string `json:"id"`
	Version string `json:"version"`
	Name    string `json:"name"`
	SHA256  string `json:"sha256"`
}
type Package struct {
	Manifest  Manifest `json:"manifest"`
	HTML      []byte   `json:"html"`
	Signature []byte   `json:"signature"`
}
type entry struct {
	Publisher []byte  `json:"publisher"`
	Package   Package `json:"package"`
}

func signingBytes(m Manifest) []byte {
	body, _ := json.Marshal(m)
	return append([]byte("salp.static-web-app.v1\x00"), body...)
}

func Sign(id, version, name string, html []byte, key ed25519.PrivateKey) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid Ed25519 private key")
	}
	digest := sha256.Sum256(html)
	m := Manifest{Format: 1, ID: id, Version: version, Name: name, SHA256: hex.EncodeToString(digest[:])}
	p := Package{Manifest: m, HTML: html, Signature: ed25519.Sign(key, signingBytes(m))}
	if err := p.verify(key.Public().(ed25519.PublicKey)); err != nil {
		return nil, err
	}
	return json.Marshal(p)
}

func (p Package) verify(key []byte) error {
	m := p.Manifest
	if m.Format != 1 || !ValidID(m.ID) || !versionPattern.MatchString(m.Version) || len(m.Name) == 0 || len(m.Name) > 100 || len(p.HTML) == 0 || len(p.HTML) > maxHTML || !utf8.Valid(p.HTML) {
		return errors.New("invalid static Web app manifest or HTML")
	}
	digest := sha256.Sum256(p.HTML)
	if m.SHA256 != hex.EncodeToString(digest[:]) {
		return errors.New("Web app content hash does not match")
	}
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, signingBytes(m), p.Signature) {
		return errors.New("Web app signature does not match the approved publisher key")
	}
	return nil
}

type Store struct {
	mu  sync.Mutex
	dir string
}

func NewStore(dir string) *Store { return &Store{dir: dir} }

func decode(raw []byte, dst any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return err
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return errors.New("unexpected data after Web app package")
	}
	return nil
}

func (s *Store) Install(raw []byte, publisherKey string) (Manifest, error) {
	var e entry
	if len(raw) > MaxPackage {
		return Manifest{}, errors.New("Web app package too large")
	}
	if err := decode(raw, &e.Package); err != nil {
		return Manifest{}, err
	}
	key, err := hex.DecodeString(publisherKey)
	if err != nil {
		return Manifest{}, errors.New("publisher key must be hexadecimal")
	}
	if err := e.Package.verify(key); err != nil {
		return Manifest{}, err
	}
	e.Publisher = key
	b, err := json.Marshal(e)
	if err != nil {
		return Manifest{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(s.dir, 0700); err != nil {
		return Manifest{}, err
	}
	path := filepath.Join(s.dir, e.Package.Manifest.ID+".json")
	if _, err := os.Stat(path); err == nil {
		return Manifest{}, ErrExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return Manifest{}, err
	}
	f, err := os.CreateTemp(s.dir, ".install-")
	if err != nil {
		return Manifest{}, err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return Manifest{}, err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return Manifest{}, err
	}
	return e.Package.Manifest, nil
}

// ValidID excludes privileged and remote-site labels.
func ValidID(id string) bool {
	return idPattern.MatchString(id) && id != "console" && id != "im" && !bytes.Contains([]byte(id), []byte("--"))
}

func (s *Store) Open(id string) (Package, error) {
	if !ValidID(id) {
		return Package{}, os.ErrNotExist
	}
	f, err := os.Open(filepath.Join(s.dir, id+".json"))
	if err != nil {
		return Package{}, err
	}
	defer f.Close()
	const limit = MaxPackage + 1024
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return Package{}, err
	}
	if len(b) > limit {
		return Package{}, errors.New("stored Web app too large")
	}
	var e entry
	if err := decode(b, &e); err != nil {
		return Package{}, err
	}
	if e.Package.Manifest.ID != id {
		return Package{}, errors.New("stored Web app ID mismatch")
	}
	return e.Package, e.Package.verify(e.Publisher)
}
func (s *Store) List() ([]Manifest, error) {
	files, err := os.ReadDir(s.dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Manifest
	for _, f := range files {
		if f.IsDir() || filepath.Ext(f.Name()) != ".json" {
			continue
		}
		p, err := s.Open(f.Name()[:len(f.Name())-5])
		if err == nil {
			out = append(out, p.Manifest)
		}
	}
	return out, nil
}

// IsEnabled reports whether the app can be opened. A marker is separate from
// the signed manifest so local controls never alter publisher-signed data.
func (s *Store) IsEnabled(id string) (bool, error) {
	if !ValidID(id) {
		return false, os.ErrNotExist
	}
	_, err := os.Stat(filepath.Join(s.dir, id+".disabled"))
	if errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	return false, err
}

func (s *Store) SetEnabled(id string, enabled bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.Open(id); err != nil {
		return err
	}
	path := filepath.Join(s.dir, id+".disabled")
	if enabled {
		err := os.Remove(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return f.Close()
}

func (s *Store) Remove(id string) error {
	if !ValidID(id) {
		return os.ErrNotExist
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.Remove(filepath.Join(s.dir, id+".json")); err != nil {
		return err
	}
	err := os.Remove(filepath.Join(s.dir, id+".disabled"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
