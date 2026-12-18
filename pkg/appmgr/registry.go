package appmgr

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/w3743/salp/pkg/identity"
)

const (
	maxRegistry    = 64 << 10
	registryDomain = "salp.app-registry.v1\x00"
)

type RegistryEntry struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	Type      string `json:"type"`
	URL       string `json:"url"`
	SHA256    string `json:"sha256"`
	Publisher string `json:"publisher"`
}

type Registry struct {
	Format  int             `json:"format"`
	Expires int64           `json:"expires_unix"`
	Entries []RegistryEntry `json:"entries"`
}

type SignedRegistry struct {
	Registry   Registry `json:"registry"`
	Signatures [][]byte `json:"signatures"`
}

func (r Registry) SigningBytes() ([]byte, error) {
	b, err := json.Marshal(r)
	return append([]byte(registryDomain), b...), err
}

func hexLength(s string, n int) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == n && hex.EncodeToString(b) == s
}

func httpsURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == ""
}

func VerifyRegistry(r SignedRegistry, trust *identity.TrustStore, now time.Time) error {
	expiry := time.Unix(r.Registry.Expires, 0)
	if trust == nil || r.Registry.Format != 1 || !expiry.After(now) || expiry.After(now.Add(30*24*time.Hour)) ||
		len(r.Registry.Entries) > 64 || len(r.Signatures) > 32 {
		return errors.New("invalid or expired app registry")
	}
	roots := trust.Roots()
	if len(roots) < 3 {
		return errors.New("the app registry requires at least three trusted roots")
	}
	b, err := r.Registry.SigningBytes()
	if err != nil {
		return err
	}
	valid := 0
	for _, root := range roots {
		for _, sig := range r.Signatures {
			if ed25519.Verify(root, b, sig) {
				valid++
				break
			}
		}
	}
	if valid < (2*len(roots)+2)/3 {
		return errors.New("app registry signature threshold not met")
	}
	seen := map[string]bool{}
	for _, e := range r.Registry.Entries {
		if !ValidID(e.ID) || seen[e.ID] || e.Name == "" || len(e.Name) > 100 || !versionPattern.MatchString(e.Version) ||
			e.Type != "web" || !httpsURL(e.URL) || !hexLength(e.Publisher, ed25519.PublicKeySize) || !hexLength(e.SHA256, sha256.Size) {
			return errors.New("invalid or unsupported app registry entry")
		}
		seen[e.ID] = true
	}
	return nil
}

func download(ctx context.Context, raw string, limit int) ([]byte, error) {
	if !httpsURL(raw) {
		return nil, errors.New("app registry downloads require HTTPS")
	}
	client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("app download HTTP %d", res.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, errors.New("app download exceeded size limit")
	}
	return data, nil
}

func FetchRegistry(ctx context.Context, raw string, trust *identity.TrustStore) ([]RegistryEntry, error) {
	if trust == nil || len(trust.Roots()) < 3 {
		return nil, errors.New("configure three trusted app registry roots")
	}
	b, err := download(ctx, raw, maxRegistry)
	if err != nil {
		return nil, err
	}
	var r SignedRegistry
	if err = decode(b, &r); err != nil {
		return nil, err
	}
	if err = VerifyRegistry(r, trust, time.Now()); err != nil {
		return nil, err
	}
	return r.Registry.Entries, nil
}

// InstallFromRegistry fetches a fresh signed registry before downloading an ID
// and verifies the entire package hash and its independent publisher signature.
func (s *Store) InstallFromRegistry(ctx context.Context, raw, id string, trust *identity.TrustStore) (Manifest, error) {
	entries, err := FetchRegistry(ctx, raw, trust)
	if err != nil {
		return Manifest{}, err
	}
	for _, e := range entries {
		if e.ID != id {
			continue
		}
		b, err := download(ctx, e.URL, MaxPackage)
		if err != nil {
			return Manifest{}, err
		}
		return s.installRegistryEntry(e, b)
	}
	return Manifest{}, errors.New("app not in signed registry")
}

func (s *Store) installRegistryEntry(e RegistryEntry, b []byte) (Manifest, error) {
	digest := sha256.Sum256(b)
	if hex.EncodeToString(digest[:]) != e.SHA256 {
		return Manifest{}, errors.New("app package hash does not match registry")
	}
	var p Package
	if err := decode(b, &p); err != nil {
		return Manifest{}, err
	}
	if p.Manifest.ID != e.ID || p.Manifest.Version != e.Version || p.Manifest.Name != e.Name {
		return Manifest{}, errors.New("app manifest does not match registry")
	}
	return s.Install(b, e.Publisher)
}
