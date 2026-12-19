package tui

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Client talks to a local Salp node HTTP API and its IM workspace origin.
type Client struct {
	baseURL *url.URL
	imHost  string
	token   string
	csrf    string
	http    *http.Client
}

// NewClient initializes a loopback client targeting apiURL (or discovering desktop-instance.json / default 127.0.0.1:8848).
func NewClient(apiURL, token string) (*Client, error) {
	if strings.TrimSpace(apiURL) == "" {
		apiURL = strings.TrimSpace(os.Getenv("SALP_API"))
	}
	if apiURL == "" {
		if addr := discoverDesktopAddr(); addr != "" {
			apiURL = "http://" + addr
		} else {
			apiURL = "http://127.0.0.1:8848"
		}
	}
	if !strings.Contains(apiURL, "://") {
		apiURL = "http://" + apiURL
	}
	u, err := url.Parse(apiURL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid API URL %q", apiURL)
	}
	if token == "" {
		token = strings.TrimSpace(os.Getenv("SALP_TOKEN"))
	}
	imHost := "im.salp.localhost"
	if p := u.Port(); p != "" {
		imHost += ":" + p
	}
	tr := &http.Transport{Proxy: nil}
	return &Client{
		baseURL: u,
		imHost:  imHost,
		token:   token,
		http:    &http.Client{Timeout: 8 * time.Second, Transport: tr},
	}, nil
}

func discoverDesktopAddr() string {
	dir, err := os.UserConfigDir()
	if err != nil || dir == "" {
		return ""
	}
	for _, rel := range []string{
		filepath.Join(dir, "salp", "desktop", "desktop-instance.json"),
		filepath.Join(dir, "Salp", "desktop", "desktop-instance.json"),
	} {
		raw, err := os.ReadFile(rel)
		if err != nil {
			continue
		}
		var doc struct {
			Addr string `json:"Addr"`
		}
		if json.Unmarshal(raw, &doc) == nil && doc.Addr != "" {
			return doc.Addr
		}
	}
	return ""
}

func (c *Client) BaseURL() string { return c.baseURL.String() }

func (c *Client) doJSON(ctx context.Context, imOrigin bool, method, path string, payload any, out any) error {
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	reqURL := strings.TrimRight(c.baseURL.String(), "/") + path
	req, err := http.NewRequestWithContext(ctx, method, reqURL, body)
	if err != nil {
		return err
	}
	if imOrigin {
		req.Host = c.imHost
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if !imOrigin && method != http.MethodGet && c.csrf != "" {
		req.Header.Set("X-Salp-CSRF", c.csrf)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(raw))
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		return errors.New(msg)
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

// FetchCSRF retrieves the local console CSRF token so write APIs work seamlessly.
func (c *Client) FetchCSRF(ctx context.Context) error {
	reqURL := strings.TrimRight(c.baseURL.String(), "/") + "/api/settings"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Salp-Console", "1")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	var doc struct {
		CSRF string `json:"csrf"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&doc) == nil && doc.CSRF != "" {
		c.csrf = doc.CSRF
	}
	return nil
}

type NodeStatus struct {
	PeerID              string   `json:"peer_id"`
	AccountID           string   `json:"account_id"`
	DeviceName          string   `json:"device_name"`
	PublicNetwork       bool     `json:"public_network"`
	PublicGroup         string   `json:"public_group"`
	PublicGroupMembers  []string `json:"public_group_members"`
	Joined              bool     `json:"joined"`
	Network             string   `json:"network"`
	NetworkOwner        bool     `json:"network_owner"`
	FabricReady         bool     `json:"fabric_ready"`
	FabricIPv4          string   `json:"fabric_ipv4"`
	PrivateNetwork      bool     `json:"private_network"`
	NetworkStartFailed  bool     `json:"network_start_failed"`
	NetworkStartFailure string   `json:"network_start_failure"`
}

func (c *Client) Status(ctx context.Context) (NodeStatus, error) {
	var st NodeStatus
	err := c.doJSON(ctx, false, http.MethodGet, "/api/status", nil, &st)
	return st, err
}

type IMBootstrap struct {
	Self         string      `json:"self"`
	OfflineReady bool        `json:"offline_ready"`
	Peers        []string    `json:"peers"`
	Groups       []IMGroup   `json:"groups"`
	DMs          []IMMessage `json:"dms"`
}

type IMGroup struct {
	GroupID  string      `json:"group_id"`
	Name     string      `json:"name"`
	Epoch    uint64      `json:"epoch"`
	Members  []string    `json:"members"`
	Messages []IMMessage `json:"messages"`
}

type IMMessage struct {
	PeerID    string `json:"peer_id,omitempty"`
	From      string `json:"from,omitempty"`
	Sender    string `json:"sender,omitempty"`
	Text      string `json:"text"`
	SentAt    int64  `json:"sent_at"`
	Deposited bool   `json:"-"`
}

func (m IMMessage) Author() string {
	if m.From != "" {
		return m.From
	}
	return m.Sender
}

func (c *Client) IMBootstrap(ctx context.Context) (IMBootstrap, error) {
	var out IMBootstrap
	err := c.doJSON(ctx, true, http.MethodGet, "/api/bootstrap", nil, &out)
	return out, err
}

func (c *Client) SendOfflineDM(ctx context.Context, peerID, text string) error {
	return c.doJSON(ctx, true, http.MethodPost, "/api/im/offline/send", map[string]string{
		"peer_id": peerID,
		"text":    text,
	}, nil)
}

func (c *Client) SyncOffline(ctx context.Context) (int, error) {
	var res struct {
		Received int `json:"received"`
	}
	err := c.doJSON(ctx, true, http.MethodPost, "/api/im/offline/sync", map[string]any{}, &res)
	return res.Received, err
}

func (c *Client) CreateGroup(ctx context.Context, name string) (string, error) {
	var b [16]byte
	_, _ = rand.Read(b[:])
	id := hex.EncodeToString(b[:])
	err := c.doJSON(ctx, true, http.MethodPost, "/api/groups/create", map[string]string{
		"group_id": id,
		"name":     name,
	}, nil)
	return id, err
}

// WatchIMEvents listens to SSE /api/events on the IM origin and notifies ch on state changes.
func (c *Client) WatchIMEvents(ctx context.Context, ch chan<- struct{}) {
	sseClient := &http.Client{Transport: &http.Transport{Proxy: nil}}
	for {
		if ctx.Err() != nil {
			return
		}
		reqURL := strings.TrimRight(c.baseURL.String(), "/") + "/api/events"
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
		if err != nil {
			return
		}
		req.Host = c.imHost
		req.Header.Set("Accept", "text/event-stream")
		resp, err := sseClient.Do(req)
		if err == nil && resp.StatusCode == http.StatusOK {
			sc := bufio.NewScanner(resp.Body)
			for sc.Scan() {
				if strings.HasPrefix(sc.Text(), "data:") {
					select {
					case ch <- struct{}{}:
					default:
					}
				}
			}
			_ = resp.Body.Close()
		} else if resp != nil {
			_ = resp.Body.Close()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(3 * time.Second):
		}
	}
}

type DriveFile struct {
	FileID      string   `json:"file_id"`
	GroupID     string   `json:"group_id,omitempty"`
	Name        string   `json:"name"`
	Size        int64    `json:"size"`
	ChunkHashes []string `json:"chunk_hashes"`
}

func (c *Client) DriveFiles(ctx context.Context) ([]DriveFile, error) {
	var out struct {
		Files []DriveFile `json:"files"`
	}
	err := c.doJSON(ctx, false, http.MethodGet, "/p/drive/api/files", nil, &out)
	return out.Files, err
}

func (c *Client) DriveUpload(ctx context.Context, groupID, localPath string) (DriveFile, error) {
	raw, err := os.ReadFile(localPath)
	if err != nil {
		return DriveFile{}, err
	}
	var out struct {
		File DriveFile `json:"file"`
	}
	err = c.doJSON(ctx, false, http.MethodPost, "/p/drive/api/upload", map[string]any{
		"group_id":    groupID,
		"name":        filepath.Base(localPath),
		"data_base64": base64.StdEncoding.EncodeToString(raw),
		"replicas":    2,
	}, &out)
	return out.File, err
}

type VoiceParticipant struct {
	SignPub string `json:"sign_pub"`
	Alias   string `json:"alias"`
	Role    string `json:"role"`
	Muted   bool   `json:"muted"`
}

type VoiceRoom struct {
	GroupID      string             `json:"group_id"`
	LatestSeq    uint64             `json:"latest_seq"`
	Participants []VoiceParticipant `json:"participants"`
}

func (c *Client) VoiceRooms(ctx context.Context) ([]VoiceRoom, error) {
	var out struct {
		Rooms []VoiceRoom `json:"rooms"`
	}
	err := c.doJSON(ctx, false, http.MethodGet, "/p/voice/api/rooms", nil, &out)
	return out.Rooms, err
}

func (c *Client) VoiceJoin(ctx context.Context, groupID, signPub, alias string) error {
	if signPub == "" {
		signPub = "local-tui"
	}
	if alias == "" {
		alias = "me"
	}
	return c.doJSON(ctx, false, http.MethodPost, "/p/voice/api/join", map[string]string{
		"group_id": groupID,
		"sign_pub": signPub,
		"alias":    alias,
		"role":     "speaker",
	}, nil)
}

func (c *Client) LedgerBalance(ctx context.Context, peer string) (int64, error) {
	var out struct {
		Balance int64 `json:"balance"`
	}
	err := c.doJSON(ctx, false, http.MethodGet, "/p/ledger/api/balance?peer="+url.QueryEscape(peer), nil, &out)
	return out.Balance, err
}

func (c *Client) LedgerCredit(ctx context.Context, peer string, amount int64) (int64, error) {
	var out struct {
		Balance int64 `json:"balance"`
	}
	err := c.doJSON(ctx, false, http.MethodPost, "/p/ledger/api/credit", map[string]any{
		"peer":   peer,
		"amount": amount,
	}, &out)
	return out.Balance, err
}

type PluginInfo struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	State     string `json:"state"`
	TrustTier string `json:"trust_tier"`
}

func (c *Client) Plugins(ctx context.Context) ([]PluginInfo, error) {
	var raw json.RawMessage
	if err := c.doJSON(ctx, false, http.MethodGet, "/api/plugins", nil, &raw); err != nil {
		return nil, err
	}
	var list []PluginInfo
	if json.Unmarshal(raw, &list) == nil {
		return list, nil
	}
	var wrap struct {
		Plugins []PluginInfo `json:"plugins"`
	}
	if err := json.Unmarshal(raw, &wrap); err != nil {
		return nil, err
	}
	return wrap.Plugins, nil
}

func (c *Client) PluginAction(ctx context.Context, id, action string) error {
	return c.doJSON(ctx, false, http.MethodPost, "/api/plugins/action", map[string]string{
		"id":     id,
		"action": action,
	}, nil)
}

func (c *Client) PluginInstall(ctx context.Context, path string) error {
	return c.doJSON(ctx, false, http.MethodPost, "/api/plugins/install", map[string]string{
		"path": path,
	}, nil)
}

func (c *Client) PluginInvoke(ctx context.Context, id, tool string, args map[string]any) (map[string]any, error) {
	if args == nil {
		args = map[string]any{}
	}
	var out map[string]any
	err := c.doJSON(ctx, false, http.MethodPost, "/api/plugins/invoke", map[string]any{
		"id":        id,
		"tool":      tool,
		"arguments": args,
	}, &out)
	return out, err
}

func (c *Client) NetworkPost(ctx context.Context, endpoint string, payload map[string]string) (map[string]any, error) {
	var out map[string]any
	err := c.doJSON(ctx, false, http.MethodPost, endpoint, payload, &out)
	return out, err
}

func (c *Client) Traffic(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.doJSON(ctx, false, http.MethodGet, "/api/traffic", nil, &out)
	return out, err
}

func (c *Client) SetTrafficRatio(ctx context.Context, ratio float64) error {
	return c.doJSON(ctx, false, http.MethodPost, "/api/traffic", map[string]any{
		"max_relay_ratio": ratio,
	}, nil)
}

func (c *Client) Netgrade(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.doJSON(ctx, false, http.MethodGet, "/api/netgrade", nil, &out)
	return out, err
}

type TokenInfo struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Scopes    []string `json:"scopes"`
	ExpiresAt string   `json:"expires_at"`
}

func (c *Client) Tokens(ctx context.Context) ([]TokenInfo, error) {
	var raw json.RawMessage
	if err := c.doJSON(ctx, false, http.MethodGet, "/api/tokens", nil, &raw); err != nil {
		return nil, err
	}
	var list []TokenInfo
	if json.Unmarshal(raw, &list) == nil {
		return list, nil
	}
	var wrap struct {
		Tokens []TokenInfo `json:"tokens"`
	}
	if err := json.Unmarshal(raw, &wrap); err != nil {
		return nil, err
	}
	return wrap.Tokens, nil
}

func (c *Client) CreateToken(ctx context.Context, name string, scopes []string, ttl string) (map[string]any, error) {
	var out map[string]any
	err := c.doJSON(ctx, false, http.MethodPost, "/api/tokens", map[string]any{
		"name":   name,
		"scopes": scopes,
		"ttl":    ttl,
	}, &out)
	return out, err
}

func (c *Client) RevokeToken(ctx context.Context, id string) error {
	return c.doJSON(ctx, false, http.MethodDelete, "/api/tokens", map[string]string{
		"id": id,
	}, nil)
}

type AccountRevocationInfo struct {
	PeerID    string `json:"peer_id"`
	Seq       uint64 `json:"seq"`
	Reason    string `json:"reason"`
	RevokedAt int64  `json:"revoked_at"`
}

type AccountStatus struct {
	HasAccount    bool                    `json:"has_account"`
	Bound         bool                    `json:"bound"`
	NextSeq       uint64                  `json:"next_seq"`
	AccountID     string                  `json:"account_id"`
	AccountPubKey string                  `json:"account_pubkey"`
	DisplayName   string                  `json:"display_name"`
	DevicePeerID  string                  `json:"device_peer_id"`
	DevicePubKey  string                  `json:"device_pubkey"`
	DeviceName    string                  `json:"device_name"`
	CertExpiresAt int64                   `json:"cert_expires_at"`
	Revocations   []AccountRevocationInfo `json:"revocations"`
}

func (c *Client) Account(ctx context.Context) (AccountStatus, error) {
	var st AccountStatus
	err := c.doJSON(ctx, false, http.MethodGet, "/api/account", nil, &st)
	return st, err
}

func (c *Client) AccountCreate(ctx context.Context, displayName, deviceName string) (map[string]any, error) {
	var out map[string]any
	err := c.doJSON(ctx, false, http.MethodPost, "/api/account/create", map[string]string{
		"display_name": displayName,
		"device_name":  deviceName,
	}, &out)
	return out, err
}

func (c *Client) AccountRecover(ctx context.Context, recoveryCode, displayName, deviceName string) (map[string]any, error) {
	var out map[string]any
	err := c.doJSON(ctx, false, http.MethodPost, "/api/account/recover", map[string]string{
		"recovery_code": recoveryCode,
		"display_name":  displayName,
		"device_name":   deviceName,
	}, &out)
	return out, err
}

func (c *Client) AccountIssueDevice(ctx context.Context, devicePubKey, deviceName string, validDays int) (map[string]any, error) {
	var out map[string]any
	err := c.doJSON(ctx, false, http.MethodPost, "/api/account/device/issue", map[string]any{
		"device_pubkey": devicePubKey,
		"device_name":   deviceName,
		"valid_days":    validDays,
	}, &out)
	return out, err
}

func (c *Client) AccountBindDevice(ctx context.Context, rawCertJSON string) (map[string]any, error) {
	var cert json.RawMessage
	if err := json.Unmarshal([]byte(rawCertJSON), &cert); err != nil {
		return nil, err
	}
	var out map[string]any
	err := c.doJSON(ctx, false, http.MethodPost, "/api/account/device/bind", cert, &out)
	return out, err
}

func (c *Client) AccountRevokeDevice(ctx context.Context, peerID, reason string) (map[string]any, error) {
	var out map[string]any
	err := c.doJSON(ctx, false, http.MethodPost, "/api/account/device/revoke", map[string]string{
		"peer_id": peerID,
		"reason":  reason,
	}, &out)
	return out, err
}
