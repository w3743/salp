package identity

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/w3743/salp/pkg/transport"
	"github.com/w3743/salp/pkg/transport/egress"
)

// JoinRelayProtocolID is the reserved stream protocol used to relay an
// encrypted join request through an ordinary admitted member.
const JoinRelayProtocolID = "/salp/join/1.0"

const maxJoinFrame = 1 << 20 // 1 MiB

// JoinRelayRequest is the opaque encrypted join request envelope forwarded by
// a member. The relay cannot read the inner payload.
type JoinRelayRequest struct {
	InviteID   string `json:"invite_id"`
	Token      string `json:"token,omitempty"`
	ServiceURL string `json:"service_url"`
	Payload    []byte `json:"payload"` // opaque encrypted join request
	HopLimit   int    `json:"hop_limit"`
	Nonce      string `json:"nonce"`
	NetworkID  string `json:"network_id,omitempty"`
}

// JoinRelayResponse carries the opaque encrypted response from the service.
type JoinRelayResponse struct {
	Payload   []byte `json:"payload,omitempty"`
	Error     string `json:"error,omitempty"`
	RelayedBy string `json:"relayed_by,omitempty"`
}

// JoinRelay implements member-side forwarding of encrypted join requests.
type JoinRelay struct {
	mtx sync.Mutex
	// Client optionally supplies a timeout. Its transport and redirect policy are not used.
	Client       *http.Client
	MaxHops      int
	MaxBodyBytes int64
	// AllowTarget optionally restricts which service URLs may be forwarded to.
	AllowTarget func(u *url.URL) bool
	// Forward overrides HTTP forwarding (useful in tests and custom transports).
	Forward func(ctx context.Context, req JoinRelayRequest) ([]byte, error)
}

var (
	defaultJoinRelayMu sync.RWMutex
	defaultJoinRelay   = &JoinRelay{
		Client:       &http.Client{Timeout: 20 * time.Second},
		MaxHops:      4,
		MaxBodyBytes: maxJoinFrame,
	}
)

// SetDefaultJoinRelay replaces the package-level relay used by
// HandleJoinRelayStream.
func SetDefaultJoinRelay(r *JoinRelay) {
	if r == nil {
		return
	}
	defaultJoinRelayMu.Lock()
	defaultJoinRelay = r
	defaultJoinRelayMu.Unlock()
}

func currentJoinRelay() *JoinRelay {
	defaultJoinRelayMu.RLock()
	r := defaultJoinRelay
	defaultJoinRelayMu.RUnlock()
	return r
}

// HandleJoinRelayStream handles one inbound join-relay stream using the
// package-level relay configuration.
func HandleJoinRelayStream(ctx context.Context, stream transport.Stream) error {
	return currentJoinRelay().HandleStream(ctx, stream)
}

// HandleStream reads one request frame, validates hop limits and forwards the
// opaque encrypted payload to the invite's join service, then writes one
// response frame.
func (r *JoinRelay) HandleStream(ctx context.Context, stream transport.Stream) error {
	if stream == nil {
		return errors.New("identity: nil join stream")
	}
	_ = stream.SetDeadline(time.Now().Add(30 * time.Second))
	reader := bufio.NewReaderSize(io.LimitReader(stream, maxJoinFrame+1), 4096)
	line, err := reader.ReadBytes('\n')
	if err != nil {
		return err
	}
	if len(line) > maxJoinFrame {
		return errors.New("identity: join frame too large")
	}
	var req JoinRelayRequest
	if err := json.Unmarshal(line, &req); err != nil {
		return fmt.Errorf("identity: decode join request: %w", err)
	}
	if req.InviteID == "" || len(req.Payload) == 0 || req.Nonce == "" {
		return errors.New("identity: incomplete join request")
	}
	maxHops := r.MaxHops
	if maxHops <= 0 {
		maxHops = 4
	}
	if req.HopLimit <= 0 || req.HopLimit > maxHops {
		return errors.New("identity: join hop limit exceeded")
	}
	req.HopLimit--
	resp := JoinRelayResponse{}
	out, err := r.forward(ctx, req)
	if err != nil {
		resp.Error = err.Error()
	} else {
		resp.Payload = out
	}
	raw, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	_, err = stream.Write(append(raw, '\n'))
	return err
}

func (r *JoinRelay) forward(ctx context.Context, req JoinRelayRequest) ([]byte, error) {
	if r.Forward != nil {
		return r.Forward(ctx, req)
	}
	u, err := url.Parse(req.ServiceURL)
	if err != nil {
		return nil, fmt.Errorf("identity: bad join service url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("identity: join service url must be http or https")
	}
	if strings.TrimSpace(u.Hostname()) == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("identity: join service URL requires a host and cannot contain credentials or fragments")
	}
	if r.AllowTarget != nil && !r.AllowTarget(u) {
		return nil, errors.New("identity: join service target not allowed")
	}
	// The downstream service needs only the join envelope, not relay routing.
	body, err := json.Marshal(struct {
		InviteID  string `json:"invite_id"`
		Token     string `json:"token,omitempty"`
		Payload   []byte `json:"payload"`
		Nonce     string `json:"nonce"`
		NetworkID string `json:"network_id,omitempty"`
	}{req.InviteID, req.Token, req.Payload, req.Nonce, req.NetworkID})
	if err != nil {
		return nil, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	timeout := 20 * time.Second
	if r.Client != nil && r.Client.Timeout > 0 {
		timeout = r.Client.Timeout
	}
	tr := &http.Transport{DialContext: egress.DialContext, TLSHandshakeTimeout: 10 * time.Second, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	httpResp, err := client.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer httpResp.Body.Close()
	limit := r.MaxBodyBytes
	if limit <= 0 {
		limit = maxJoinFrame
	}
	data, err := io.ReadAll(io.LimitReader(httpResp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("identity: join service response too large")
	}
	if httpResp.StatusCode < 200 || httpResp.StatusCode >= 300 {
		return nil, fmt.Errorf("identity: join service returned HTTP %d", httpResp.StatusCode)
	}
	return data, nil
}

// DialJoinViaPeer opens a join-relay stream to peerID, sends an encrypted join
// request for invite, and returns the service response payload.
func DialJoinViaPeer(ctx context.Context, mux transport.StreamMux, peerID string, invite *InviteToken, encryptedRequest []byte) ([]byte, error) {
	if mux == nil {
		return nil, errors.New("identity: nil stream mux")
	}
	if invite == nil {
		return nil, errors.New("identity: nil invite")
	}
	if peerID == "" {
		return nil, errors.New("identity: peer id required")
	}
	if len(encryptedRequest) == 0 {
		return nil, errors.New("identity: empty encrypted join request")
	}
	if invite.ServiceURL == "" {
		return nil, errors.New("identity: invite has no join service url")
	}
	stream, err := mux.OpenStream(ctx, peerID, JoinRelayProtocolID)
	if err != nil {
		return nil, err
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(45 * time.Second))
	req := JoinRelayRequest{
		InviteID:   invite.InviteID,
		Token:      invite.Token,
		ServiceURL: invite.ServiceURL,
		Payload:    encryptedRequest,
		HopLimit:   2,
		NetworkID:  invite.NetworkID,
	}
	nonce, err := randomNonceHex()
	if err != nil {
		return nil, err
	}
	req.Nonce = nonce
	line, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	if _, err := stream.Write(append(line, '\n')); err != nil {
		return nil, err
	}
	reader := bufio.NewReaderSize(io.LimitReader(stream, maxJoinFrame+1), 4096)
	respLine, err := reader.ReadBytes('\n')
	if err != nil {
		return nil, err
	}
	var resp JoinRelayResponse
	if err := json.Unmarshal(respLine, &resp); err != nil {
		return nil, fmt.Errorf("identity: decode join response: %w", err)
	}
	if resp.Error != "" {
		return nil, fmt.Errorf("identity: join relay failed: %s", resp.Error)
	}
	return resp.Payload, nil
}
