package updater

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/w3743/salp/pkg/identity"
)

const (
	// PeerUpdateProtocolID identifies the overlay stream protocol for neighbor
	// update manifest and content-addressed chunk sharing.
	PeerUpdateProtocolID = "/salp/update/1.0"

	// PeerUpdateFrameKind tags single-request peer update frames multiplexed on
	// the public/LAN fabric TCP listener.
	PeerUpdateFrameKind = "salp-peer-update-v1"

	maxPeerUpdateReqBytes     = 1024
	maxPeerUpdateRespHdrBytes = 64 * 1024
	maxPeerUpdateChunkBytes   = 4 << 20
	maxStartupPeers           = 8
	cachedManifestFilename    = "manifest-v2.json"
)

// PeerUpdateRequest asks a neighbor for its cached root-signed v2 manifest or
// one content-addressed binary chunk.
type PeerUpdateRequest struct {
	Kind string `json:"kind"`
	Op   string `json:"op"` // "manifest" | "chunk"
	Hash string `json:"hash,omitempty"`
}

// PeerUpdateResponse precedes raw manifest JSON or raw chunk bytes on the wire.
type PeerUpdateResponse struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	Size  int64  `json:"size,omitempty"`
}

// PeerUpdateSource fetches untrusted manifest and chunk bytes from one neighbor.
// Callers must always verify root signatures and SHA-256 hashes before trusting data.
type PeerUpdateSource interface {
	Label() string
	FetchManifest(ctx context.Context) (*FallbackBundle, error)
	FetchChunk(ctx context.Context, hash string) ([]byte, error)
}

// SaveVerifiedManifest atomically caches a verified v2 fallback bundle inside
// stageDir so this node can seed neighboring devices without trusting itself to re-sign.
func SaveVerifiedManifest(stageDir string, b *FallbackBundle) error {
	if stageDir == "" || b == nil || b.Schema != FallbackSchemaV2 {
		return errors.New("updater: invalid verified manifest to cache")
	}
	if err := os.MkdirAll(stageDir, 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return err
	}
	if len(raw) > maxFallbackBundleSize {
		return errors.New("updater: manifest exceeds max size")
	}
	return atomicWriteFallbackArtifact(filepath.Join(stageDir, cachedManifestFilename), raw)
}

// LoadVerifiedManifest reads the locally cached manifest-v2.json and validates
// its schema, expiry, and root signatures against trust.
func LoadVerifiedManifest(stageDir string, trust *identity.TrustStore, now time.Time) ([]byte, *FallbackBundle, error) {
	if stageDir == "" || trust == nil {
		return nil, nil, ErrFallbackUntrusted
	}
	path := filepath.Join(stageDir, cachedManifestFilename)
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxFallbackBundleSize+1))
	if err != nil {
		return nil, nil, err
	}
	if len(raw) == 0 || len(raw) > maxFallbackBundleSize {
		return nil, nil, errors.New("updater: cached manifest exceeds size bounds")
	}
	var b FallbackBundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, nil, err
	}
	if b.Schema != FallbackSchemaV2 {
		return nil, nil, errors.New("updater: cached manifest must be v2")
	}
	if err := VerifyFallbackBundle(&b, trust, 0, now); err != nil {
		return nil, nil, err
	}
	return raw, &b, nil
}

// PeerUpdateServer serves cached root-signed v2 manifests and verified binary
// chunks to neighboring devices over a net.Conn or overlay stream.
type PeerUpdateServer struct {
	StageDir string
	Chunks   *ChunkStore
	Trust    *identity.TrustStore
	NowFn    func() time.Time
}

// ServeConn reads one newline-delimited PeerUpdateRequest from conn and serves it.
func (s *PeerUpdateServer) ServeConn(conn net.Conn) error {
	if conn == nil {
		return errors.New("updater: nil conn")
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	rd := bufio.NewReaderSize(io.LimitReader(conn, maxPeerUpdateReqBytes), maxPeerUpdateReqBytes)
	line, err := rd.ReadBytes('\n')
	if err != nil {
		return err
	}
	return s.ServeRequestLine(line, conn)
}

// ServeRequestLine handles an already-read PeerUpdateRequest JSON line and writes
// the response header line (and payload bytes on success) to conn.
func (s *PeerUpdateServer) ServeRequestLine(firstLine []byte, conn net.Conn) error {
	if conn == nil {
		return errors.New("updater: nil conn")
	}
	var req PeerUpdateRequest
	if err := json.Unmarshal(firstLine, &req); err != nil || req.Kind != PeerUpdateFrameKind {
		return writePeerUpdateResp(conn, PeerUpdateResponse{OK: false, Error: "invalid request"}, nil)
	}
	switch req.Op {
	case "manifest":
		now := time.Now()
		if s.NowFn != nil {
			now = s.NowFn()
		}
		raw, _, err := LoadVerifiedManifest(s.StageDir, s.Trust, now)
		if err != nil {
			return writePeerUpdateResp(conn, PeerUpdateResponse{OK: false, Error: "manifest not available"}, nil)
		}
		return writePeerUpdateResp(conn, PeerUpdateResponse{OK: true, Size: int64(len(raw))}, raw)
	case "chunk":
		hash := strings.ToLower(strings.TrimSpace(req.Hash))
		if !ValidChunkHash(hash) || s.Chunks == nil {
			return writePeerUpdateResp(conn, PeerUpdateResponse{OK: false, Error: "chunk not found"}, nil)
		}
		data, err := s.Chunks.Get(hash)
		if err != nil || len(data) == 0 || len(data) > maxPeerUpdateChunkBytes {
			return writePeerUpdateResp(conn, PeerUpdateResponse{OK: false, Error: "chunk not found"}, nil)
		}
		return writePeerUpdateResp(conn, PeerUpdateResponse{OK: true, Size: int64(len(data))}, data)
	default:
		return writePeerUpdateResp(conn, PeerUpdateResponse{OK: false, Error: "unknown operation"}, nil)
	}
}

func writePeerUpdateResp(conn net.Conn, hdr PeerUpdateResponse, payload []byte) error {
	raw, err := json.Marshal(hdr)
	if err != nil {
		return err
	}
	if _, err := conn.Write(append(raw, '\n')); err != nil {
		return err
	}
	if hdr.OK && len(payload) > 0 {
		_, err = conn.Write(payload)
		return err
	}
	return nil
}

// ConnPeerUpdateSource implements PeerUpdateSource using a dial callback that
// returns either an overlay stream or a direct fabric/LAN TCP connection.
type ConnPeerUpdateSource struct {
	label string
	dial  func(context.Context) (net.Conn, error)
}

// NewConnPeerUpdateSource constructs a PeerUpdateSource backed by dial.
func NewConnPeerUpdateSource(label string, dial func(context.Context) (net.Conn, error)) *ConnPeerUpdateSource {
	return &ConnPeerUpdateSource{label: strings.TrimSpace(label), dial: dial}
}

func (s *ConnPeerUpdateSource) Label() string { return s.label }

func (s *ConnPeerUpdateSource) request(ctx context.Context, req PeerUpdateRequest, defaultTimeout time.Duration, maxBytes int64) ([]byte, error) {
	if s == nil || s.dial == nil {
		return nil, errors.New("updater: nil peer dialer")
	}
	reqCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		reqCtx, cancel = context.WithTimeout(ctx, defaultTimeout)
		defer cancel()
	}
	conn, err := s.dial(reqCtx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := reqCtx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(defaultTimeout))
	}
	req.Kind = PeerUpdateFrameKind
	rawReq, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(append(rawReq, '\n')); err != nil {
		return nil, err
	}
	rd := bufio.NewReaderSize(io.LimitReader(conn, maxPeerUpdateRespHdrBytes+maxBytes), 32*1024)
	hdrLine, err := readBoundedLine(rd, maxPeerUpdateRespHdrBytes)
	if err != nil {
		return nil, err
	}
	var hdr PeerUpdateResponse
	if err := json.Unmarshal(hdrLine, &hdr); err != nil {
		return nil, err
	}
	if !hdr.OK {
		if hdr.Error == "" {
			hdr.Error = "peer rejected update request"
		}
		return nil, errors.New(hdr.Error)
	}
	if hdr.Size <= 0 || hdr.Size > maxBytes {
		return nil, fmt.Errorf("updater: peer response size %d out of bounds", hdr.Size)
	}
	buf := make([]byte, hdr.Size)
	if _, err := io.ReadFull(rd, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func readBoundedLine(rd *bufio.Reader, limit int) ([]byte, error) {
	var out []byte
	for len(out) < limit {
		frag, err := rd.ReadSlice('\n')
		out = append(out, frag...)
		if err == nil {
			if len(out) > limit {
				return nil, errors.New("updater: response header exceeds limit")
			}
			return out, nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return nil, err
		}
	}
	return nil, errors.New("updater: response header exceeds limit")
}

// FetchManifest requests the neighbor's cached v2 fallback manifest.
func (s *ConnPeerUpdateSource) FetchManifest(ctx context.Context) (*FallbackBundle, error) {
	raw, err := s.request(ctx, PeerUpdateRequest{Op: "manifest"}, 5*time.Second, maxFallbackBundleSize)
	if err != nil {
		return nil, err
	}
	var b FallbackBundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, err
	}
	return &b, nil
}

// FetchChunk requests one SHA-256-addressed chunk from the neighbor and
// verifies its digest before returning.
func (s *ConnPeerUpdateSource) FetchChunk(ctx context.Context, hash string) ([]byte, error) {
	hash = strings.ToLower(strings.TrimSpace(hash))
	if !ValidChunkHash(hash) {
		return nil, errors.New("updater: invalid chunk hash")
	}
	data, err := s.request(ctx, PeerUpdateRequest{Op: "chunk", Hash: hash}, 10*time.Second, maxPeerUpdateChunkBytes)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != hash {
		return nil, fmt.Errorf("updater: peer %s served tampered chunk %s", s.label, hash)
	}
	return data, nil
}
