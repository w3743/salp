package tui

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
)

// Client talks to a local Salp node HTTP API over loopback.
type Client struct {
	baseURL *url.URL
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
	if err != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || !net.ParseIP(u.Hostname()).IsLoopback() {
		return nil, fmt.Errorf("API URL must use an HTTP numeric loopback address")
	}
	if token == "" {
		token = strings.TrimSpace(os.Getenv("SALP_TOKEN"))
	}
	tr := &http.Transport{Proxy: nil}
	return &Client{
		baseURL: u,
		token:   token,
		http:    &http.Client{Timeout: 8 * time.Second, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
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

func (c *Client) doJSON(ctx context.Context, method, path string, payload any, out any) error {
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
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if c.token == "" && c.csrf != "" {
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
		msg := strings.TrimSpace(terminalText(string(raw)))
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		return errors.New(msg)
	}
	if out != nil && len(raw) > 0 {
		return decodeTerminalJSON(raw, out)
	}
	return nil
}

// Terminal controls must not be interpreted when rendering peer or plugin text.
func terminalText(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
}

func decodeTerminalJSON(raw []byte, out any) error {
	var data any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&data); err != nil {
		return err
	}
	var clean func(any) any
	clean = func(v any) any {
		switch v := v.(type) {
		case string:
			return terminalText(v)
		case []any:
			for i := range v {
				v[i] = clean(v[i])
			}
		case map[string]any:
			safe := make(map[string]any, len(v))
			for k, item := range v {
				safe[terminalText(k)] = clean(item)
			}
			return safe
		}
		return v
	}
	safe, err := json.Marshal(clean(data))
	if err != nil {
		return err
	}
	return json.Unmarshal(safe, out)
}

// FetchCSRF retrieves the local desktop CSRF token so write APIs work seamlessly.
func (c *Client) FetchCSRF(ctx context.Context) error {
	reqURL := strings.TrimRight(c.baseURL.String(), "/") + "/api/settings"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Salp-Terminal", "1")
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

type PublicPeer struct {
	PeerID     string `json:"peer_id"`
	FabricIPv4 string `json:"fabric_ipv4,omitempty"`
	LANAddr    string `json:"lan_addr,omitempty"`
	AccountID  string `json:"account_id,omitempty"`
	Online     bool   `json:"online"`
	SeenAt     int64  `json:"seen_at,omitempty"`
}

type UpdateStatus struct {
	Enabled        bool   `json:"enabled"`
	CurrentVersion string `json:"current_version"`
	CoreSequence   uint64 `json:"core_sequence"`
	Checking       bool   `json:"checking"`
	StagedVersion  string `json:"staged_version,omitempty"`
	StagedSequence uint64 `json:"staged_sequence,omitempty"`
	StagedPath     string `json:"staged_path,omitempty"`
	MirrorUsed     string `json:"mirror_used,omitempty"`
	AppliedVersion string `json:"applied_version,omitempty"`
	BackupPath     string `json:"backup_path,omitempty"`
	NeedsRestart   bool   `json:"needs_restart"`
	LastCheckedAt  int64  `json:"last_checked_at,omitempty"`
	LastError      string `json:"last_error,omitempty"`
}

type NodeStatus struct {
	Version             string        `json:"version,omitempty"`
	Update              *UpdateStatus `json:"update,omitempty"`
	PeerID              string        `json:"peer_id"`
	AccountID           string        `json:"account_id"`
	DeviceName          string        `json:"device_name"`
	PublicNetwork       bool          `json:"public_network"`
	PublicGroup         string        `json:"public_group"`
	PublicGroupMembers  []string      `json:"public_group_members"`
	PublicPeers         []PublicPeer  `json:"public_peers,omitempty"`
	Joined              bool          `json:"joined"`
	Network             string        `json:"network"`
	NetworkOwner        bool          `json:"network_owner"`
	FabricReady         bool          `json:"fabric_ready"`
	FabricIPv4          string        `json:"fabric_ipv4"`
	FabricListenPort    uint16        `json:"fabric_listen_port,omitempty"`
	PrivateNetwork      bool          `json:"private_network"`
	NetworkStartFailed  bool          `json:"network_start_failed"`
	NetworkStartFailure string        `json:"network_start_failure"`
}

type NearbyCandidate struct {
	Iface       string `json:"iface"`
	CandidateID string `json:"candidate_id"`
	Label       string `json:"label,omitempty"`
	Addr        string `json:"addr"`
	Port        uint16 `json:"port"`
	LastSeen    int64  `json:"last_seen"`
}

type NearbyResponse struct {
	ListenPort uint16            `json:"listen_port"`
	Candidates []NearbyCandidate `json:"candidates"`
}

func (c *Client) NearbyCandidates(ctx context.Context) (NearbyResponse, error) {
	var out NearbyResponse
	err := c.doJSON(ctx, http.MethodGet, "/api/network/nearby", nil, &out)
	return out, err
}

type NetworkPathStatus struct {
	Mode         string `json:"mode"`
	ActiveAddr   string `json:"active_addr,omitempty"`
	IsPrimary    bool   `json:"is_primary,omitempty"`
	LastSwitchAt int64  `json:"last_switch_at,omitempty"`
	ListenPort   uint16 `json:"listen_port,omitempty"`
}

func (c *Client) NetworkPath(ctx context.Context) (NetworkPathStatus, error) {
	var out NetworkPathStatus
	err := c.doJSON(ctx, http.MethodGet, "/api/network/path", nil, &out)
	return out, err
}

type PairingSessionView struct {
	ID              string `json:"session_id"`
	RequesterPeerID string `json:"requester_peer_id"`
	SAS             string `json:"sas"`
	State           string `json:"state"`
	CreatedAt       int64  `json:"created_at"`
	ExpiresAt       int64  `json:"expires_at"`
}

func (c *Client) PairingSessions(ctx context.Context) ([]PairingSessionView, error) {
	var out struct {
		Sessions []PairingSessionView `json:"sessions"`
	}
	err := c.doJSON(ctx, http.MethodGet, "/api/pairing/sessions", nil, &out)
	return out.Sessions, err
}

func (c *Client) PairingApprove(ctx context.Context, sessionID, sas string) (PairingSessionView, error) {
	var out struct {
		Session PairingSessionView `json:"session"`
	}
	err := c.doJSON(ctx, http.MethodPost, "/api/pairing/approve", map[string]string{
		"session_id": sessionID,
		"sas":        sas,
	}, &out)
	return out.Session, err
}

func (c *Client) PairingReject(ctx context.Context, sessionID string) (PairingSessionView, error) {
	var out struct {
		Session PairingSessionView `json:"session"`
	}
	err := c.doJSON(ctx, http.MethodPost, "/api/pairing/reject", map[string]string{
		"session_id": sessionID,
	}, &out)
	return out.Session, err
}

func (c *Client) PairingCancel(ctx context.Context, sessionID string) (PairingSessionView, error) {
	var out struct {
		Session PairingSessionView `json:"session"`
	}
	err := c.doJSON(ctx, http.MethodPost, "/api/pairing/cancel", map[string]string{
		"session_id": sessionID,
	}, &out)
	return out.Session, err
}

func (c *Client) Status(ctx context.Context) (NodeStatus, error) {
	var st NodeStatus
	err := c.doJSON(ctx, http.MethodGet, "/api/status", nil, &st)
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

type IMImage struct {
	ID       string `json:"id,omitempty"`
	FileName string `json:"file_name,omitempty"`
	MimeType string `json:"mime_type,omitempty"`
	Width    int    `json:"width,omitempty"`
	Height   int    `json:"height,omitempty"`
	Size     int    `json:"size,omitempty"`
}

type IMMessage struct {
	PeerID    string   `json:"peer_id,omitempty"`
	From      string   `json:"from,omitempty"`
	Sender    string   `json:"sender,omitempty"`
	Text      string   `json:"text"`
	Image     *IMImage `json:"image,omitempty"`
	SentAt    int64    `json:"sent_at"`
	Deposited bool     `json:"-"`
}

func (m IMMessage) Author() string {
	if m.From != "" {
		return m.From
	}
	return m.Sender
}

func (c *Client) IMBootstrap(ctx context.Context) (IMBootstrap, error) {
	var out IMBootstrap
	err := c.doJSON(ctx, http.MethodGet, "/api/desktop/im/bootstrap", nil, &out)
	return out, err
}

func (c *Client) SendOfflineDM(ctx context.Context, peerID, text string) error {
	return c.doJSON(ctx, http.MethodPost, "/api/im/offline/send", map[string]string{
		"peer_id": peerID,
		"text":    text,
	}, nil)
}

func (c *Client) SyncOffline(ctx context.Context) (int, error) {
	var res struct {
		Received int `json:"received"`
	}
	err := c.doJSON(ctx, http.MethodPost, "/api/im/offline/sync", map[string]any{}, &res)
	return res.Received, err
}

func (c *Client) CreateGroup(ctx context.Context, name string) (string, error) {
	var b [16]byte
	_, _ = rand.Read(b[:])
	id := hex.EncodeToString(b[:])
	err := c.doJSON(ctx, http.MethodPost, "/api/desktop/im/groups/create", map[string]string{
		"group_id": id,
		"name":     name,
	}, nil)
	return id, err
}

func (c *Client) SendGroupMessage(ctx context.Context, groupID, text string) error {
	return c.doJSON(ctx, http.MethodPost, "/api/desktop/im/groups/send", map[string]string{
		"group_id": groupID,
		"text":     text,
	}, nil)
}

const maxClientImageBytes = 2 << 20

func (c *Client) SendGroupImage(ctx context.Context, groupID, localPath, caption string) error {
	raw, err := os.ReadFile(localPath)
	if err != nil {
		return err
	}
	if len(raw) == 0 || len(raw) > maxClientImageBytes {
		return fmt.Errorf("image must be between 1 byte and 2 MiB (got %d bytes)", len(raw))
	}
	return c.doJSON(ctx, http.MethodPost, "/api/desktop/im/groups/send-image", map[string]string{
		"group_id":    groupID,
		"file_name":   filepath.Base(localPath),
		"caption":     strings.TrimSpace(caption),
		"data_base64": base64.StdEncoding.EncodeToString(raw),
	}, nil)
}

func (c *Client) IMMedia(ctx context.Context, id string) ([]byte, error) {
	reqURL := strings.TrimRight(c.baseURL.String(), "/") + "/api/desktop/im/media/" + url.PathEscape(id)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if c.token == "" && c.csrf != "" {
		req.Header.Set("X-Salp-CSRF", c.csrf)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("media HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxClientImageBytes+1024))
}

type DriveFile struct {
	FileID         string   `json:"file_id"`
	GroupID        string   `json:"group_id,omitempty"`
	Name           string   `json:"name"`
	Size           int64    `json:"size"`
	SHA256         string   `json:"sha256,omitempty"`
	ChunkHashes    []string `json:"chunk_hashes"`
	LocalSaved     bool     `json:"local_saved,omitempty"`
	ConfirmedPeers []string `json:"confirmed_peers,omitempty"`
	CreatedAt      int64    `json:"created_at,omitempty"`
}

func (c *Client) DriveFiles(ctx context.Context) ([]DriveFile, error) {
	var out struct {
		Files []DriveFile `json:"files"`
	}
	err := c.doJSON(ctx, http.MethodGet, "/api/desktop/drive/api/files", nil, &out)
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
	err = c.doJSON(ctx, http.MethodPost, "/api/desktop/drive/api/upload", map[string]any{
		"group_id":    groupID,
		"name":        filepath.Base(localPath),
		"data_base64": base64.StdEncoding.EncodeToString(raw),
		"replicas":    2,
	}, &out)
	return out.File, err
}

func (c *Client) DriveDownload(ctx context.Context, fileID, destPath string) (DriveFile, error) {
	return c.DriveDownloadInGroup(ctx, "", fileID, destPath)
}

func (c *Client) DriveDownloadInGroup(ctx context.Context, groupID, fileID, destPath string) (DriveFile, error) {
	var out struct {
		File       DriveFile `json:"file"`
		DataBase64 string    `json:"data_base64"`
	}
	q := "/api/desktop/drive/api/download?file_id=" + url.QueryEscape(fileID)
	if strings.TrimSpace(groupID) != "" {
		q += "&group_id=" + url.QueryEscape(strings.TrimSpace(groupID))
	}
	err := c.doJSON(ctx, http.MethodGet, q, nil, &out)
	if err != nil {
		return DriveFile{}, err
	}
	raw, err := base64.StdEncoding.DecodeString(out.DataBase64)
	if err != nil {
		return DriveFile{}, fmt.Errorf("invalid base64 payload: %w", err)
	}
	if dir := filepath.Dir(destPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return DriveFile{}, err
		}
	}
	if err := os.WriteFile(destPath, raw, 0o600); err != nil {
		return DriveFile{}, err
	}
	return out.File, nil
}

// DriveRefresh pulls the peer's group file table through the group-drive
// refresh entry (list-first design) and returns the number of newly merged
// entries. Content stays local until a download is clicked.
func (c *Client) DriveRefresh(ctx context.Context, groupID string) (int, error) {
	var out struct {
		OK    bool   `json:"ok"`
		Added int    `json:"added"`
		Error string `json:"error"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/api/desktop/drive/api/refresh", map[string]string{"group_id": groupID}, &out); err != nil {
		return 0, err
	}
	if !out.OK && out.Error != "" {
		return 0, errors.New(out.Error)
	}
	return out.Added, nil
}

func (c *Client) DriveConfirmReplica(ctx context.Context, fileID, peerID string) error {
	return c.doJSON(ctx, http.MethodPost, "/api/desktop/drive/api/confirm_replica", map[string]string{
		"file_id": fileID,
		"peer_id": peerID,
	}, nil)
}

func (c *Client) DriveRevokeReplica(ctx context.Context, fileID, peerID string) error {
	return c.doJSON(ctx, http.MethodPost, "/api/desktop/drive/api/revoke_replica", map[string]string{
		"file_id": fileID,
		"peer_id": peerID,
	}, nil)
}

func (c *Client) DriveDelete(ctx context.Context, fileID string) error {
	return c.doJSON(ctx, http.MethodPost, "/api/desktop/drive/api/delete", map[string]string{
		"file_id": fileID,
	}, nil)
}

type VoiceParticipant struct {
	SignPub     string `json:"sign_pub"`
	Alias       string `json:"alias"`
	Role        string `json:"role"`
	Muted       bool   `json:"muted"`
	ServerMuted bool   `json:"server_muted,omitempty"`
}

type VoiceRoom struct {
	GroupID      string             `json:"group_id"`
	Joined       bool               `json:"joined,omitempty"`
	MyMuted      bool               `json:"my_muted,omitempty"`
	ServerMuted  bool               `json:"server_muted,omitempty"`
	LatestSeq    uint64             `json:"latest_seq"`
	Participants []VoiceParticipant `json:"participants"`
}

func (c *Client) VoiceRooms(ctx context.Context) ([]VoiceRoom, error) {
	var out struct {
		Rooms []VoiceRoom `json:"rooms"`
	}
	err := c.doJSON(ctx, http.MethodGet, "/api/desktop/voice/api/rooms", nil, &out)
	return out.Rooms, err
}

func (c *Client) VoiceJoin(ctx context.Context, groupID, signPub, alias string) error {
	if signPub == "" {
		signPub = "local-tui"
	}
	if alias == "" {
		alias = "me"
	}
	return c.doJSON(ctx, http.MethodPost, "/api/desktop/voice/api/join", map[string]string{
		"group_id": groupID,
		"sign_pub": signPub,
		"alias":    alias,
		"role":     "speaker",
	}, nil)
}

func (c *Client) VoiceLeave(ctx context.Context, groupID, signPub string) error {
	return c.doJSON(ctx, http.MethodPost, "/api/desktop/voice/api/leave", map[string]string{
		"group_id": groupID,
		"sign_pub": signPub,
	}, nil)
}

func (c *Client) VoiceSetMute(ctx context.Context, groupID, signPub string, muted bool) error {
	return c.doJSON(ctx, http.MethodPost, "/api/desktop/voice/api/mute", map[string]any{
		"group_id": groupID,
		"sign_pub": signPub,
		"muted":    muted,
	}, nil)
}

func (c *Client) LedgerBalance(ctx context.Context, peer string) (int64, error) {
	var out struct {
		Balance int64 `json:"balance"`
	}
	err := c.doJSON(ctx, http.MethodGet, "/api/desktop/ledger/api/balance?peer="+url.QueryEscape(peer), nil, &out)
	return out.Balance, err
}

func (c *Client) LedgerCredit(ctx context.Context, peer string, amount int64) (int64, error) {
	var out struct {
		Balance int64 `json:"balance"`
	}
	err := c.doJSON(ctx, http.MethodPost, "/api/desktop/ledger/api/credit", map[string]any{
		"peer":   peer,
		"amount": amount,
	}, &out)
	return out.Balance, err
}

func (c *Client) LedgerTransfer(ctx context.Context, from, to string, amount int64) (fromBal, toBal int64, err error) {
	var out struct {
		FromBalance int64 `json:"from_balance"`
		ToBalance   int64 `json:"to_balance"`
	}
	err = c.doJSON(ctx, http.MethodPost, "/api/desktop/ledger/api/transfer", map[string]any{
		"from":   from,
		"to":     to,
		"amount": amount,
	}, &out)
	return out.FromBalance, out.ToBalance, err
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
	if err := c.doJSON(ctx, http.MethodGet, "/api/plugins", nil, &raw); err != nil {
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
	return c.doJSON(ctx, http.MethodPost, "/api/plugins/action", map[string]string{
		"id":     id,
		"action": action,
	}, nil)
}

func (c *Client) PluginInstall(ctx context.Context, path string) error {
	return c.doJSON(ctx, http.MethodPost, "/api/plugins/install", map[string]string{
		"path": path,
	}, nil)
}

func (c *Client) PluginInvoke(ctx context.Context, id, tool string, args map[string]any) (map[string]any, error) {
	if args == nil {
		args = map[string]any{}
	}
	var out map[string]any
	err := c.doJSON(ctx, http.MethodPost, "/api/plugins/invoke", map[string]any{
		"id":        id,
		"tool":      tool,
		"arguments": args,
	}, &out)
	return out, err
}

func (c *Client) NetworkPost(ctx context.Context, endpoint string, payload map[string]string) (map[string]any, error) {
	var out map[string]any
	err := c.doJSON(ctx, http.MethodPost, endpoint, payload, &out)
	return out, err
}

func (c *Client) Traffic(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.doJSON(ctx, http.MethodGet, "/api/traffic", nil, &out)
	return out, err
}

func (c *Client) SetTrafficRatio(ctx context.Context, ratio float64) error {
	return c.doJSON(ctx, http.MethodPost, "/api/traffic", map[string]any{
		"max_relay_ratio": ratio,
	}, nil)
}

func (c *Client) Netgrade(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.doJSON(ctx, http.MethodGet, "/api/netgrade", nil, &out)
	return out, err
}

func (c *Client) CheckUpdate(ctx context.Context) (UpdateStatus, error) {
	var out UpdateStatus
	err := c.doJSON(ctx, http.MethodPost, "/api/update/check", map[string]any{}, &out)
	return out, err
}

func (c *Client) ApplyUpdate(ctx context.Context) (UpdateStatus, error) {
	var out UpdateStatus
	err := c.doJSON(ctx, http.MethodPost, "/api/update/apply", map[string]any{}, &out)
	return out, err
}

func (c *Client) RollbackUpdate(ctx context.Context) (UpdateStatus, error) {
	var out UpdateStatus
	err := c.doJSON(ctx, http.MethodPost, "/api/update/rollback", map[string]any{}, &out)
	return out, err
}

func (c *Client) RestartForUpdate(ctx context.Context) error {
	return c.doJSON(ctx, http.MethodPost, "/api/update/restart", map[string]any{}, nil)
}

type TokenInfo struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Scopes    []string `json:"scopes"`
	ExpiresAt string   `json:"expires_at"`
}

func (c *Client) Tokens(ctx context.Context) ([]TokenInfo, error) {
	var raw json.RawMessage
	if err := c.doJSON(ctx, http.MethodGet, "/api/tokens", nil, &raw); err != nil {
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
	err := c.doJSON(ctx, http.MethodPost, "/api/tokens", map[string]any{
		"name":   name,
		"scopes": scopes,
		"ttl":    ttl,
	}, &out)
	return out, err
}

func (c *Client) RevokeToken(ctx context.Context, id string) error {
	return c.doJSON(ctx, http.MethodDelete, "/api/tokens", map[string]string{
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
	err := c.doJSON(ctx, http.MethodGet, "/api/account", nil, &st)
	return st, err
}

func (c *Client) AccountCreate(ctx context.Context, displayName, deviceName string) (map[string]any, error) {
	var out map[string]any
	err := c.doJSON(ctx, http.MethodPost, "/api/account/create", map[string]string{
		"display_name": displayName,
		"device_name":  deviceName,
	}, &out)
	return out, err
}

func (c *Client) AccountRecover(ctx context.Context, recoveryCode, displayName, deviceName string) (map[string]any, error) {
	var out map[string]any
	err := c.doJSON(ctx, http.MethodPost, "/api/account/recover", map[string]string{
		"recovery_code": recoveryCode,
		"display_name":  displayName,
		"device_name":   deviceName,
	}, &out)
	return out, err
}

func (c *Client) AccountIssueDevice(ctx context.Context, devicePubKey, deviceName string, validDays int) (map[string]any, error) {
	var out map[string]any
	err := c.doJSON(ctx, http.MethodPost, "/api/account/device/issue", map[string]any{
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
	err := c.doJSON(ctx, http.MethodPost, "/api/account/device/bind", cert, &out)
	return out, err
}

func (c *Client) AccountRevokeDevice(ctx context.Context, peerID, reason string) (map[string]any, error) {
	var out map[string]any
	err := c.doJSON(ctx, http.MethodPost, "/api/account/device/revoke", map[string]string{
		"peer_id": peerID,
		"reason":  reason,
	}, &out)
	return out, err
}
