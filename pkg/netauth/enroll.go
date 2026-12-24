package netauth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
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
	"sync"
	"time"
)

const (
	DefaultMemberCertTTLSecs int64 = 30 * 86400
	EnrollJoinDomain               = "ENROLL_JOIN_V1"
	EnrollBundleDomain             = "ENROLL_BUNDLE_V1"
)

// CompatVoucher matches the wire format of VCH1 so enrollment-issued certificates
// remain verifiable by legacy AdmissionCert checkers until N08 completes full cutover.
type CompatVoucher struct {
	Version       int         `json:"v"`
	VoucherID     string      `json:"vid"`
	SponsorPubB64 string      `json:"sp"`
	SponsorAlias  string      `json:"sa,omitempty"`
	DeptTag       string      `json:"dept,omitempty"`
	MaxUses       int         `json:"mu"`
	MaxCertDays   int         `json:"mcd"`
	IssuedAt      int64       `json:"iat"`
	ExpiresAt     int64       `json:"exp"`
	RootSigB64    string      `json:"rsig"`
	Cosigs        []RootCosig `json:"cosigs,omitempty"`
}

// CompatAdmissionCert matches the wire schema of AdmissionCert (Role strictly "peer").
type CompatAdmissionCert struct {
	Version    int            `json:"v"`
	Alias      string         `json:"alias"`
	Role       string         `json:"role"`
	SignPubB64 string         `json:"dev_sp"`
	KEMPubB64  string         `json:"dev_ke"`
	DHPubB64   string         `json:"dev_dh"`
	IssuedAt   int64          `json:"iat"`
	ExpiresAt  int64          `json:"exp"`
	DeptTag    string         `json:"dept,omitempty"`
	InvitedBy  string         `json:"inv_by,omitempty"`
	VoucherID  string         `json:"vid,omitempty"`
	Delegation *CompatVoucher `json:"del,omitempty"`
	SigB64     string         `json:"sig"`
}

func CanonicalCompatVoucherBytes(v CompatVoucher) []byte {
	buf := []byte("VCH1")
	buf = appendUint64(buf, uint64(v.Version))
	buf = appendLenField(buf, v.VoucherID)
	buf = appendLenField(buf, v.SponsorPubB64)
	buf = appendLenField(buf, v.SponsorAlias)
	buf = appendLenField(buf, v.DeptTag)
	buf = appendUint64(buf, uint64(v.MaxUses))
	buf = appendUint64(buf, uint64(v.MaxCertDays))
	buf = appendUint64(buf, uint64(v.IssuedAt))
	buf = appendUint64(buf, uint64(v.ExpiresAt))
	return buf
}

func canonicalCompatCertBytes(c CompatAdmissionCert) []byte {
	buf := []byte("CERT3")
	buf = appendUint64(buf, uint64(c.Version))
	buf = appendLenField(buf, c.Alias)
	buf = appendLenField(buf, c.Role)
	buf = appendLenField(buf, c.SignPubB64)
	buf = appendLenField(buf, c.KEMPubB64)
	buf = appendLenField(buf, c.DHPubB64)
	buf = appendUint64(buf, uint64(c.IssuedAt))
	buf = appendUint64(buf, uint64(c.ExpiresAt))
	if c.Version >= 4 {
		buf = appendLenField(buf, c.DeptTag)
		buf = appendLenField(buf, c.InvitedBy)
		buf = appendLenField(buf, c.VoucherID)
	}
	return buf
}

// EnrollJoinRequest is sent from a joining device to the online enrollment service.
// It carries NO role or admin fields and proves device private-key possession via DeviceSigB64.
type EnrollJoinRequest struct {
	Version       int    `json:"v"`
	InviteID      string `json:"invite_id"`
	NetworkID     string `json:"network_id"`
	Token         string `json:"token"`
	TokenHash     string `json:"token_hash"`
	DeviceSignPub string `json:"device_sign_pub"`
	DeviceKEMPub  string `json:"device_kem_pub"`
	DeviceDHPub   string `json:"device_dh_pub"`
	Alias         string `json:"alias,omitempty"`
	Timestamp     int64  `json:"ts"`
	Nonce         string `json:"nonce"`
	DeviceSigB64  string `json:"device_sig"`
}

func CanonicalEnrollRequestBytes(req EnrollJoinRequest) []byte {
	buf := []byte("ENREQ1\x00")
	buf = appendUint64(buf, uint64(req.Version))
	buf = appendLenField(buf, req.InviteID)
	buf = appendLenField(buf, req.NetworkID)
	buf = appendLenField(buf, req.TokenHash)
	buf = appendLenField(buf, req.DeviceSignPub)
	buf = appendLenField(buf, req.DeviceKEMPub)
	buf = appendLenField(buf, req.DeviceDHPub)
	buf = appendLenField(buf, req.Alias)
	buf = appendUint64(buf, uint64(req.Timestamp))
	buf = appendLenField(buf, req.Nonce)
	return buf
}

// MemberCertBundle is signed by the authorized EnrollmentServiceGrant key and strictly grants role="member".
type MemberCertBundle struct {
	Version               int      `json:"v"`
	NetworkID             string   `json:"network_id"`
	NetworkName           string   `json:"network_name"`
	SegmentPub            string   `json:"segment_pub"`
	DeviceSignPub         string   `json:"device_sign_pub"`
	DeviceKEMPub          string   `json:"device_kem_pub"`
	DeviceDHPub           string   `json:"device_dh_pub"`
	Alias                 string   `json:"alias"`
	Role                  string   `json:"role"` // MUST be "member"
	IssuedAt              int64    `json:"issued_at"`
	ExpiresAt             int64    `json:"expires_at"`
	InviteID              string   `json:"invite_id"`
	DropSecret            string   `json:"drop_secret,omitempty"`
	Peers                 []string `json:"peers,omitempty"`
	ReleasePubFingerprint string   `json:"release_pub_fp,omitempty"`
	MinReleaseSeq         uint64   `json:"min_release_seq,omitempty"`
	ServiceSignPub        string   `json:"service_sign_pub"`
	ServiceSigB64         string   `json:"service_sig"`
}

func CanonicalMemberCertBundleBytes(b MemberCertBundle) []byte {
	buf := []byte("MCB1\x00")
	buf = appendUint64(buf, uint64(b.Version))
	buf = appendLenField(buf, b.NetworkID)
	buf = appendLenField(buf, b.NetworkName)
	buf = appendLenField(buf, b.SegmentPub)
	buf = appendLenField(buf, b.DeviceSignPub)
	buf = appendLenField(buf, b.DeviceKEMPub)
	buf = appendLenField(buf, b.DeviceDHPub)
	buf = appendLenField(buf, b.Alias)
	buf = appendLenField(buf, b.Role)
	buf = appendUint64(buf, uint64(b.IssuedAt))
	buf = appendUint64(buf, uint64(b.ExpiresAt))
	buf = appendLenField(buf, b.InviteID)
	buf = appendLenField(buf, b.DropSecret)
	buf = appendUint64(buf, uint64(len(b.Peers)))
	for _, p := range b.Peers {
		buf = appendLenField(buf, p)
	}
	buf = appendLenField(buf, b.ReleasePubFingerprint)
	buf = appendUint64(buf, b.MinReleaseSeq)
	buf = appendLenField(buf, b.ServiceSignPub)
	return buf
}

// EnrollJoinResponse is returned by the online enrollment service.
type EnrollJoinResponse struct {
	Version               int                    `json:"v"`
	Status                string                 `json:"status"` // "joined"
	IdempotentReplay      bool                   `json:"idempotent_replay,omitempty"`
	EnrollGrant           EnrollmentServiceGrant `json:"enroll_grant"`
	MemberBundle          MemberCertBundle       `json:"member_bundle"`
	AdmissionCertJSON     json.RawMessage        `json:"admission_cert,omitempty"`
	RevocationList        *AdminRevocationList   `json:"revocation_list,omitempty"`
	ReleasePubFingerprint string                 `json:"release_pub_fp,omitempty"`
	MinReleaseSeq         uint64                 `json:"min_release_seq,omitempty"`
}

// EnrollError provides deterministic machine codes and Chinese recovery guidance.
type EnrollError struct {
	Code         string `json:"error_code"`
	Message      string `json:"error"`
	RecoveryHint string `json:"recovery_hint,omitempty"`
}

func (e *EnrollError) Error() string {
	return e.Code + ": " + e.Message
}

// ValidateEnrollEndpointURL validates an enrollment service base URL without allowing
// non-HTTP(S) schemes, credentials in URLs, or metadata IPs.
func ValidateEnrollEndpointURL(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("缺少入网服务地址")
	}
	if len(s) > 512 || strings.ContainsAny(s, " \t\r\n") {
		return "", errors.New("入网服务地址格式无效")
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil {
		return "", errors.New("入网服务地址解析失败")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", errors.New("入网服务仅支持 http 或 https 协议")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("入网服务地址不得包含查询参数")
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); ip != nil && ip.IsLinkLocalUnicast() {
		return "", errors.New("拒绝访问链路本地元数据地址")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

// VerifyInviteReleaseAnchor checks optional non-Microsoft release fingerprint and minimum sequence
// anchors against local binary trust identity. Empty/zero anchors stay backward compatible.
func VerifyInviteReleaseAnchor(invReleaseFP string, invMinSeq uint64, localReleaseFP string, localSeq uint64) error {
	fp := strings.TrimSpace(invReleaseFP)
	lfp := strings.TrimSpace(localReleaseFP)
	if fp != "" && lfp != "" && !strings.EqualFold(fp, lfp) {
		return fmt.Errorf("当前安装包发布公钥指纹 (%s) 与邀请码受信任指纹 (%s) 不一致", lfp, fp)
	}
	if invMinSeq > 0 && localSeq > 0 && localSeq < invMinSeq {
		return fmt.Errorf("当前安装包版本序号 (%d) 低于邀请码要求的安全基线 (%d)", localSeq, invMinSeq)
	}
	return nil
}

// VerifyEnrollJoinResponse verifies the full cryptographic chain returned by the enrollment service.
func VerifyEnrollJoinResponse(expectedNet *TrustedNetwork, inv JoinInvite, deviceSignPub, deviceKEMPub, deviceDHPub string, resp EnrollJoinResponse, knownMinRevSeq uint64, nowUnix, skewSecs int64) error {
	nowUnix, skewSecs = resolveNowAndSkew(nowUnix, skewSecs)
	if resp.Version != 1 || resp.Status != "joined" {
		return errors.New("入网服务返回状态异常")
	}
	netAnchor := TrustedNetwork{
		NetworkID:   inv.NetworkID,
		SegmentPub:  inv.SegmentPub,
		DisplayName: inv.NetworkName,
	}
	if expectedNet != nil {
		expID, err := NetworkIDFromSegmentPub(expectedNet.SegmentPub)
		if err != nil || !strings.EqualFold(expID, inv.NetworkID) {
			return errors.New("响应网络根与本地已固定网络不匹配")
		}
		netAnchor = *expectedNet
	}

	// Verify revocation list first if included, and verify EnrollmentServiceGrant against it.
	revState := RevocationState{Status: RevocationStatusUnknown, KnownMinSeq: knownMinRevSeq}
	if resp.RevocationList != nil {
		if code, err := VerifyAdminRevocationList(netAnchor, *resp.RevocationList, knownMinRevSeq, nowUnix, skewSecs); err != nil {
			return fmt.Errorf("入网服务返回的撤销表校验失败 (%s): %w", code, err)
		}
		seq := resp.RevocationList.RevocationSeq
		if knownMinRevSeq > seq {
			seq = knownMinRevSeq
		}
		revState = RevocationState{
			Status:      RevocationStatusSynced,
			KnownMinSeq: seq,
			List:        resp.RevocationList,
		}
	}

	if err := VerifyEnrollmentServiceGrant(netAnchor, resp.EnrollGrant, revState, nowUnix, skewSecs); err != nil {
		return fmt.Errorf("入网服务授权校验失败: %w", err)
	}
	if strings.TrimSpace(inv.ServiceSignPub) != "" && strings.TrimSpace(resp.EnrollGrant.ServiceSignPub) != strings.TrimSpace(inv.ServiceSignPub) {
		return errors.New("入网服务公钥与邀请码指定服务不一致")
	}

	mb := resp.MemberBundle
	if mb.Version != 1 || mb.Role != string(PrincipalMember) {
		return errors.New("入网服务签发角色非普通成员，已拒绝")
	}
	if !strings.EqualFold(strings.TrimSpace(mb.NetworkID), inv.NetworkID) || strings.TrimSpace(mb.SegmentPub) != strings.TrimSpace(inv.SegmentPub) {
		return errors.New("成员凭证网络根与邀请码不匹配")
	}
	if strings.TrimSpace(mb.InviteID) != strings.TrimSpace(inv.InviteID) {
		return errors.New("成员凭证未绑定当前邀请码")
	}
	if strings.TrimSpace(mb.DeviceSignPub) != strings.TrimSpace(deviceSignPub) ||
		strings.TrimSpace(mb.DeviceKEMPub) != strings.TrimSpace(deviceKEMPub) ||
		strings.TrimSpace(mb.DeviceDHPub) != strings.TrimSpace(deviceDHPub) {
		return errors.New("成员凭证与本机生成的设备密钥不匹配")
	}
	if strings.TrimSpace(mb.ServiceSignPub) != strings.TrimSpace(resp.EnrollGrant.ServiceSignPub) {
		return errors.New("成员凭证签发服务公钥不一致")
	}
	if mb.IssuedAt <= 0 || mb.ExpiresAt <= mb.IssuedAt || nowUnix-skewSecs > mb.ExpiresAt {
		return errors.New("签发的成员凭证时间窗无效或已过期")
	}
	if err := VerifyDeviceOperationSignature(mb.ServiceSignPub, EnrollBundleDomain, CanonicalMemberCertBundleBytes(mb), mb.ServiceSigB64); err != nil {
		return fmt.Errorf("入网服务成员凭证签名无效: %w", err)
	}

	// Cross-check optional release anchors between INV3, signed MemberCertBundle, and response
	mbFP := strings.TrimSpace(mb.ReleasePubFingerprint)
	respFP := strings.TrimSpace(resp.ReleasePubFingerprint)
	invFP := strings.TrimSpace(inv.ReleasePubFingerprint)
	if mbFP != "" && respFP != "" && !strings.EqualFold(mbFP, respFP) {
		return errors.New("入网响应与成员凭证中的发布公钥指纹不一致")
	}
	effectiveRespFP := respFP
	if effectiveRespFP == "" {
		effectiveRespFP = mbFP
	}
	if invFP != "" && effectiveRespFP != "" && !strings.EqualFold(invFP, effectiveRespFP) {
		return errors.New("入网响应发布公钥指纹与邀请码锚定指纹冲突")
	}
	effectiveRespSeq := resp.MinReleaseSeq
	if mb.MinReleaseSeq > effectiveRespSeq {
		if resp.MinReleaseSeq > 0 && resp.MinReleaseSeq != mb.MinReleaseSeq {
			return errors.New("入网响应与成员凭证中的最低版本序号不一致")
		}
		effectiveRespSeq = mb.MinReleaseSeq
	} else if mb.MinReleaseSeq > 0 && resp.MinReleaseSeq > mb.MinReleaseSeq {
		return errors.New("入网响应与成员凭证中的最低版本序号不一致")
	}
	if inv.MinReleaseSeq > 0 && effectiveRespSeq > 0 && effectiveRespSeq < inv.MinReleaseSeq {
		return errors.New("入网响应最低版本序号低于邀请码锚定基线")
	}
	return nil
}

// EnrollInviteRecord stores non-secret server-side state for an issued INV3 invite.
// Raw invite Token is NEVER persisted on disk.
type EnrollInviteRecord struct {
	InviteID      string                        `json:"invite_id"`
	NetworkID     string                        `json:"network_id"`
	TokenHash     string                        `json:"token_hash"`
	MaxUses       int                           `json:"max_uses"`
	IssuedAt      int64                         `json:"issued_at"`
	ExpiresAt     int64                         `json:"expires_at"`
	Revoked       bool                          `json:"revoked,omitempty"`
	RevokedReason string                        `json:"revoked_reason,omitempty"`
	ReleasePubFP  string                        `json:"release_pub_fp,omitempty"`
	MinReleaseSeq uint64                        `json:"min_release_seq,omitempty"`
	Bindings      map[string]EnrollJoinResponse `json:"bindings,omitempty"`
}

// EnrollServiceConfig configures an online member-only enrollment service.
// Notice it holds ONLY ServiceSignPriv (never the network root private key).
type EnrollServiceConfig struct {
	Network               TrustedNetwork
	ServiceSignPub        string
	ServiceSignPriv       string
	Grant                 EnrollmentServiceGrant
	CompatVoucher         *CompatVoucher
	Revocation            *AdminRevocationList
	DropSecret            string
	Peers                 []string
	ReleasePubFingerprint string
	MinReleaseSeq         uint64
	MemberCertTTLSecs     int64
	StorePath             string
	MetaReloadPath        string
}

type enrollPersistState struct {
	Version int                            `json:"v"`
	Invites map[string]*EnrollInviteRecord `json:"invites"`
}

// EnrollService executes atomic, idempotent, member-only online enrollment.
type EnrollService struct {
	mu      sync.Mutex
	cfg     EnrollServiceConfig
	invites map[string]*EnrollInviteRecord
	nowFn   func() time.Time
}

func NewEnrollService(cfg EnrollServiceConfig) (*EnrollService, error) {
	if strings.TrimSpace(cfg.Network.SegmentPub) == "" {
		return nil, errors.New("enrollment service missing network segment_pub")
	}
	if cfg.Revocation == nil {
		// SALP-M9: never silent — grant verification fails closed on
		// unknown revocation state, so operators must know the list is absent.
		fmt.Fprintln(os.Stderr, "enroll: revocation list missing at startup; enrollment grant verification fails closed until a list is synced")
	}
	netID, err := NetworkIDFromSegmentPub(cfg.Network.SegmentPub)
	if err != nil {
		return nil, err
	}
	cfg.Network.NetworkID = netID
	sk, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(cfg.ServiceSignPriv))
	if err != nil || len(sk) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid enrollment service signing private key")
	}
	pub := ed25519.PrivateKey(sk).Public().(ed25519.PublicKey)
	derivedPub := base64.RawURLEncoding.EncodeToString(pub)
	clear(sk)
	if cfg.ServiceSignPub == "" {
		cfg.ServiceSignPub = derivedPub
	} else if strings.TrimSpace(cfg.ServiceSignPub) != derivedPub {
		return nil, errors.New("enrollment service public/private key mismatch")
	}
	if cfg.MemberCertTTLSecs <= 0 {
		cfg.MemberCertTTLSecs = DefaultMemberCertTTLSecs
	}
	svc := &EnrollService{
		cfg:     cfg,
		invites: map[string]*EnrollInviteRecord{},
		nowFn:   time.Now,
	}
	if err := svc.loadStoreLocked(); err != nil {
		return nil, err
	}
	_ = svc.reloadMetaLocked()
	return svc, nil
}

func (s *EnrollService) SetClockForTest(fn func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if fn == nil {
		s.nowFn = time.Now
	} else {
		s.nowFn = fn
	}
}

func (s *EnrollService) nowUnix() int64 {
	if s.nowFn != nil {
		return s.nowFn().Unix()
	}
	return time.Now().Unix()
}

func (s *EnrollService) loadStoreLocked() error {
	if strings.TrimSpace(s.cfg.StorePath) == "" {
		return nil
	}
	raw, err := os.ReadFile(s.cfg.StorePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var ps enrollPersistState
	if err := json.Unmarshal(raw, &ps); err != nil {
		return err
	}
	if ps.Invites != nil {
		s.invites = ps.Invites
	}
	return nil
}

func (s *EnrollService) saveStoreLocked() error {
	if strings.TrimSpace(s.cfg.StorePath) == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.cfg.StorePath), 0700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(enrollPersistState{Version: 1, Invites: s.invites}, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.cfg.StorePath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, s.cfg.StorePath)
}

func (s *EnrollService) reloadMetaLocked() error {
	if strings.TrimSpace(s.cfg.MetaReloadPath) == "" {
		return nil
	}
	raw, err := os.ReadFile(s.cfg.MetaReloadPath)
	if err != nil {
		return err
	}
	var metas []struct {
		InviteID      string `json:"invite_id"`
		NetworkID     string `json:"network_id"`
		TokenHash     string `json:"token_hash"`
		MaxUses       int    `json:"max_uses"`
		IssuedAt      int64  `json:"issued_at"`
		ExpiresAt     int64  `json:"expires_at"`
		ReleasePubFP  string `json:"release_pub_fp,omitempty"`
		MinReleaseSeq uint64 `json:"min_release_seq,omitempty"`
	}
	if err := json.Unmarshal(raw, &metas); err != nil {
		return err
	}
	for _, m := range metas {
		if m.InviteID == "" || !strings.EqualFold(m.NetworkID, s.cfg.Network.NetworkID) {
			continue
		}
		if _, exists := s.invites[m.InviteID]; !exists {
			s.invites[m.InviteID] = &EnrollInviteRecord{
				InviteID:      m.InviteID,
				NetworkID:     m.NetworkID,
				TokenHash:     m.TokenHash,
				MaxUses:       m.MaxUses,
				IssuedAt:      m.IssuedAt,
				ExpiresAt:     m.ExpiresAt,
				ReleasePubFP:  m.ReleasePubFP,
				MinReleaseSeq: m.MinReleaseSeq,
				Bindings:      map[string]EnrollJoinResponse{},
			}
		}
	}
	return nil
}

// RegisterInvite registers a non-secret invite record (token hash only) with the enrollment service.
func (s *EnrollService) RegisterInvite(rec EnrollInviteRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.TrimSpace(rec.InviteID) == "" || strings.TrimSpace(rec.TokenHash) == "" {
		return errors.New("invite_id and token_hash required")
	}
	if !strings.EqualFold(strings.TrimSpace(rec.NetworkID), s.cfg.Network.NetworkID) {
		return errors.New("invite network_id mismatch")
	}
	if rec.MaxUses <= 0 {
		rec.MaxUses = 1
	}
	if rec.Bindings == nil {
		rec.Bindings = map[string]EnrollJoinResponse{}
	}
	cp := rec
	s.invites[rec.InviteID] = &cp
	return s.saveStoreLocked()
}

// RevokeInvite marks an invite as revoked so subsequent join attempts are blocked immediately.
func (s *EnrollService) RevokeInvite(inviteID, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.reloadMetaLocked()
	rec, ok := s.invites[strings.TrimSpace(inviteID)]
	if !ok {
		return errors.New("invite not found")
	}
	rec.Revoked = true
	rec.RevokedReason = strings.TrimSpace(reason)
	return s.saveStoreLocked()
}

// UpdateRevocationList updates the service's signed AdminRevocationList (anti-rollback enforced).
func (s *EnrollService) UpdateRevocationList(rev AdminRevocationList) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var minSeq uint64
	if s.cfg.Revocation != nil {
		minSeq = s.cfg.Revocation.RevocationSeq
	}
	if _, err := VerifyAdminRevocationList(s.cfg.Network, rev, minSeq, s.nowUnix(), DefaultClockSkewSeconds); err != nil {
		return err
	}
	cp := rev
	s.cfg.Revocation = &cp
	return nil
}

func (s *EnrollService) revocationStateLocked(nowUnix int64) RevocationState {
	if s.cfg.Revocation == nil {
		return RevocationState{Status: RevocationStatusUnknown}
	}
	code, err := VerifyAdminRevocationList(s.cfg.Network, *s.cfg.Revocation, s.cfg.Revocation.RevocationSeq, nowUnix, DefaultClockSkewSeconds)
	if err != nil {
		if code == ErrCodeRevocationStale {
			return RevocationState{Status: RevocationStatusStale, KnownMinSeq: s.cfg.Revocation.RevocationSeq, List: s.cfg.Revocation}
		}
		return RevocationState{Status: RevocationStatusUnknown, KnownMinSeq: s.cfg.Revocation.RevocationSeq}
	}
	return RevocationState{Status: RevocationStatusSynced, KnownMinSeq: s.cfg.Revocation.RevocationSeq, List: s.cfg.Revocation}
}

// HandleJoin atomically validates the invite, device proof, and service grant, consuming one invite slot
// on first bind or returning the exact same response on idempotent retry from the same device.
func (s *EnrollService) HandleJoin(req EnrollJoinRequest, nowOverride int64) (int, EnrollJoinResponse, *EnrollError) {
	s.mu.Lock()
	defer s.mu.Unlock()

	nowUnix := nowOverride
	if nowUnix <= 0 {
		nowUnix = s.nowUnix()
	}

	if req.Version != 1 || strings.TrimSpace(req.InviteID) == "" || strings.TrimSpace(req.Token) == "" || strings.TrimSpace(req.TokenHash) == "" || strings.TrimSpace(req.Nonce) == "" {
		return http.StatusBadRequest, EnrollJoinResponse{}, &EnrollError{
			Code:         "invalid_request",
			Message:      "入网请求缺少必要字段",
			RecoveryHint: "请核对邀请码是否完整后重试",
		}
	}
	if !strings.EqualFold(strings.TrimSpace(req.NetworkID), s.cfg.Network.NetworkID) {
		return http.StatusBadRequest, EnrollJoinResponse{}, &EnrollError{
			Code:         "network_mismatch",
			Message:      "邀请码所属网络与当前入网服务不匹配",
			RecoveryHint: "请向网络管理员确认最新的网络邀请码",
		}
	}
	if req.Timestamp <= 0 || req.Timestamp < nowUnix-MaxClockSkewSeconds || req.Timestamp > nowUnix+MaxClockSkewSeconds {
		return http.StatusBadRequest, EnrollJoinResponse{}, &EnrollError{
			Code:         "clock_skew",
			Message:      "入网请求时间戳超出允许范围",
			RecoveryHint: "请校准本机系统时间后重试",
		}
	}
	computedHash := HashInviteToken(req.Token)
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(strings.TrimSpace(req.TokenHash))), []byte(computedHash)) != 1 {
		return http.StatusForbidden, EnrollJoinResponse{}, &EnrollError{
			Code:         "invite_invalid",
			Message:      "邀请码校验失败",
			RecoveryHint: "请检查邀请码是否粘贴完整",
		}
	}
	devPub := strings.TrimSpace(req.DeviceSignPub)
	if devPub == "" || devPub == s.cfg.ServiceSignPub {
		return http.StatusBadRequest, EnrollJoinResponse{}, &EnrollError{
			Code:         "invalid_device_key",
			Message:      "设备公钥无效",
			RecoveryHint: "请重新发起入网以生成本机设备密钥",
		}
	}
	if strings.TrimSpace(req.DeviceKEMPub) == "" || strings.TrimSpace(req.DeviceDHPub) == "" {
		return http.StatusBadRequest, EnrollJoinResponse{}, &EnrollError{
			Code:         "invalid_device_key",
			Message:      "设备加密公钥不完整",
			RecoveryHint: "请重新发起入网",
		}
	}
	if err := VerifyDeviceOperationSignature(devPub, EnrollJoinDomain, CanonicalEnrollRequestBytes(req), req.DeviceSigB64); err != nil {
		return http.StatusForbidden, EnrollJoinResponse{}, &EnrollError{
			Code:         "device_proof_invalid",
			Message:      "设备私钥持有证明校验失败",
			RecoveryHint: "请在本机直接点击加入网络重试",
		}
	}

	revState := s.revocationStateLocked(nowUnix)
	if err := VerifyEnrollmentServiceGrant(s.cfg.Network, s.cfg.Grant, revState, nowUnix, DefaultClockSkewSeconds); err != nil {
		code := "service_grant_invalid"
		msg := "当前在线入网服务授权已失效或被撤销"
		if strings.Contains(err.Error(), "revoked") {
			code = "service_revoked"
			msg = "当前在线入网服务已被网络根撤销"
		}
		return http.StatusForbidden, EnrollJoinResponse{}, &EnrollError{
			Code:         code,
			Message:      msg,
			RecoveryHint: "请联系根管理员重新签发入网服务授权后再试",
		}
	}

	_ = s.reloadMetaLocked()
	rec, ok := s.invites[strings.TrimSpace(req.InviteID)]
	if !ok {
		return http.StatusNotFound, EnrollJoinResponse{}, &EnrollError{
			Code:         "invite_not_found",
			Message:      "未找到该邀请码记录",
			RecoveryHint: "请联系管理员重新生成有效邀请码",
		}
	}
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(strings.TrimSpace(rec.TokenHash))), []byte(computedHash)) != 1 {
		return http.StatusForbidden, EnrollJoinResponse{}, &EnrollError{
			Code:         "invite_invalid",
			Message:      "邀请码口令无效",
			RecoveryHint: "请确认输入的邀请码未被截断或修改",
		}
	}
	if rec.Revoked {
		return http.StatusForbidden, EnrollJoinResponse{}, &EnrollError{
			Code:         "invite_revoked",
			Message:      "该邀请码已被撤销",
			RecoveryHint: "请向管理员申请新的邀请码",
		}
	}
	if nowUnix-DefaultClockSkewSeconds > rec.ExpiresAt {
		return http.StatusGone, EnrollJoinResponse{}, &EnrollError{
			Code:         "invite_expired",
			Message:      "该邀请码已过期",
			RecoveryHint: "请向管理员申请新的短期邀请码（默认 10 分钟有效）",
		}
	}

	if rec.Bindings == nil {
		rec.Bindings = map[string]EnrollJoinResponse{}
	}
	if existing, bound := rec.Bindings[devPub]; bound {
		if existing.MemberBundle.DeviceKEMPub != strings.TrimSpace(req.DeviceKEMPub) ||
			existing.MemberBundle.DeviceDHPub != strings.TrimSpace(req.DeviceDHPub) {
			return http.StatusConflict, EnrollJoinResponse{}, &EnrollError{
				Code:         "device_key_mismatch",
				Message:      "同设备公钥与首次入网密钥参数不一致",
				RecoveryHint: "请勿手动修改本地设备密钥后重试",
			}
		}
		replay := existing
		replay.IdempotentReplay = true
		return http.StatusOK, replay, nil
	}
	if len(rec.Bindings) >= rec.MaxUses {
		return http.StatusConflict, EnrollJoinResponse{}, &EnrollError{
			Code:         "invite_exhausted",
			Message:      "该邀请码已达到使用次数上限并绑定其他设备",
			RecoveryHint: "一次性邀请码仅限一台设备使用，请向管理员获取新邀请码",
		}
	}

	alias := sanitizeEnrollAlias(req.Alias)
	if alias == "" {
		alias = "member-" + DeviceKeyFingerprint(devPub)[:6]
	}
	relFP := s.cfg.ReleasePubFingerprint
	if rec.ReleasePubFP != "" {
		relFP = rec.ReleasePubFP
	}
	minRelSeq := s.cfg.MinReleaseSeq
	if rec.MinReleaseSeq > minRelSeq {
		minRelSeq = rec.MinReleaseSeq
	}

	mb := MemberCertBundle{
		Version:               1,
		NetworkID:             s.cfg.Network.NetworkID,
		NetworkName:           s.cfg.Network.DisplayName,
		SegmentPub:            s.cfg.Network.SegmentPub,
		DeviceSignPub:         devPub,
		DeviceKEMPub:          strings.TrimSpace(req.DeviceKEMPub),
		DeviceDHPub:           strings.TrimSpace(req.DeviceDHPub),
		Alias:                 alias,
		Role:                  string(PrincipalMember),
		IssuedAt:              nowUnix,
		ExpiresAt:             nowUnix + s.cfg.MemberCertTTLSecs,
		InviteID:              rec.InviteID,
		DropSecret:            s.cfg.DropSecret,
		Peers:                 append([]string(nil), s.cfg.Peers...),
		ReleasePubFingerprint: relFP,
		MinReleaseSeq:         minRelSeq,
		ServiceSignPub:        s.cfg.ServiceSignPub,
	}
	bundleSig, err := SignDeviceOperation(s.cfg.ServiceSignPriv, EnrollBundleDomain, CanonicalMemberCertBundleBytes(mb))
	if err != nil {
		return http.StatusInternalServerError, EnrollJoinResponse{}, &EnrollError{
			Code:         "signing_failed",
			Message:      "入网服务签发成员凭证失败",
			RecoveryHint: "请稍后重试",
		}
	}
	mb.ServiceSigB64 = bundleSig

	var admCertJSON json.RawMessage
	if s.cfg.CompatVoucher != nil {
		sk, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(s.cfg.ServiceSignPriv))
		if err == nil && len(sk) == ed25519.PrivateKeySize {
			certExp := mb.ExpiresAt
			maxVchExp := mb.IssuedAt + int64(s.cfg.CompatVoucher.MaxCertDays)*86400
			if certExp > maxVchExp {
				certExp = maxVchExp
			}
			vCopy := *s.cfg.CompatVoucher
			c := CompatAdmissionCert{
				Version:    4,
				Alias:      alias,
				Role:       "peer",
				SignPubB64: devPub,
				KEMPubB64:  mb.DeviceKEMPub,
				DHPubB64:   mb.DeviceDHPub,
				IssuedAt:   mb.IssuedAt,
				ExpiresAt:  certExp,
				DeptTag:    vCopy.DeptTag,
				InvitedBy:  s.cfg.ServiceSignPub,
				VoucherID:  vCopy.VoucherID,
				Delegation: &vCopy,
			}
			sig := ed25519.Sign(ed25519.PrivateKey(sk), canonicalCompatCertBytes(c))
			clear(sk)
			c.SigB64 = base64.RawURLEncoding.EncodeToString(sig)
			admCertJSON, _ = json.Marshal(c)
		}
	}

	resp := EnrollJoinResponse{
		Version:               1,
		Status:                "joined",
		EnrollGrant:           s.cfg.Grant,
		MemberBundle:          mb,
		AdmissionCertJSON:     admCertJSON,
		RevocationList:        s.cfg.Revocation,
		ReleasePubFingerprint: relFP,
		MinReleaseSeq:         minRelSeq,
	}
	rec.Bindings[devPub] = resp
	if err := s.saveStoreLocked(); err != nil {
		delete(rec.Bindings, devPub)
		return http.StatusInternalServerError, EnrollJoinResponse{}, &EnrollError{
			Code:         "persist_failed",
			Message:      "入网服务持久化绑定状态失败",
			RecoveryHint: "请稍后重试",
		}
	}
	return http.StatusOK, resp, nil
}

// Handler returns an HTTP handler exposing POST /enroll/join, GET /enroll/revocation, and GET /enroll/health.
// Invite secrets are strictly forbidden from URL query parameters and never logged.
func (s *EnrollService) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/enroll/health", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s.mu.Lock()
		var revSeq uint64
		if s.cfg.Revocation != nil {
			revSeq = s.cfg.Revocation.RevocationSeq
		}
		out := map[string]any{
			"ok":               true,
			"network_id":       s.cfg.Network.NetworkID,
			"network_name":     s.cfg.Network.DisplayName,
			"service_sign_pub": s.cfg.ServiceSignPub,
			"grant_expires_at": s.cfg.Grant.ExpiresAt,
			"revocation_seq":   revSeq,
		}
		s.mu.Unlock()
		writeEnrollJSON(w, http.StatusOK, out)
	})
	mux.HandleFunc("/enroll/revocation", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		qNet := strings.TrimSpace(r.URL.Query().Get("network_id"))
		s.mu.Lock()
		netID := s.cfg.Network.NetworkID
		rev := s.cfg.Revocation
		s.mu.Unlock()
		if qNet != "" && !strings.EqualFold(qNet, netID) {
			writeEnrollJSON(w, http.StatusNotFound, &EnrollError{Code: "network_mismatch", Message: "网络标识不匹配"})
			return
		}
		if rev == nil {
			writeEnrollJSON(w, http.StatusNotFound, &EnrollError{Code: "revocation_unavailable", Message: "暂无可用的撤销表"})
			return
		}
		enc, _ := EncodeAdminRevocation(*rev)
		writeEnrollJSON(w, http.StatusOK, map[string]any{
			"ok":              true,
			"network_id":      netID,
			"revocation_list": rev,
			"encoded":         enc,
		})
	})
	mux.HandleFunc("/enroll/join", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.URL.RawQuery != "" {
			writeEnrollJSON(w, http.StatusBadRequest, &EnrollError{
				Code:         "invite_in_url_forbidden",
				Message:      "禁止在 URL 参数中传递邀请码或令牌",
				RecoveryHint: "请通过标准客户端界面重新提交",
			})
			return
		}
		bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		if err != nil {
			writeEnrollJSON(w, http.StatusBadRequest, &EnrollError{
				Code:    "invalid_request",
				Message: "读取入网请求失败",
			})
			return
		}
		var req EnrollJoinRequest
		dec := json.NewDecoder(bytes.NewReader(bodyBytes))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeEnrollJSON(w, http.StatusBadRequest, &EnrollError{
				Code:         "unknown_or_invalid_fields",
				Message:      "入网请求包含不允许的字段或格式错误",
				RecoveryHint: "仅允许使用受信任客户端自动入网",
			})
			return
		}
		if err := dec.Decode(&struct{}{}); err != io.EOF {
			writeEnrollJSON(w, http.StatusBadRequest, &EnrollError{
				Code:    "invalid_request",
				Message: "入网请求体包含多余数据",
			})
			return
		}
		code, resp, eErr := s.HandleJoin(req, 0)
		if eErr != nil {
			writeEnrollJSON(w, code, eErr)
			return
		}
		writeEnrollJSON(w, code, resp)
	})
	return mux
}

func writeEnrollJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func sanitizeEnrollAlias(s string) string {
	var b strings.Builder
	count := 0
	for _, r := range strings.TrimSpace(s) {
		if r < 32 || r == 127 || strings.ContainsRune(`<>&"'|/\`, r) {
			continue
		}
		b.WriteRune(r)
		count++
		if count >= 32 {
			break
		}
	}
	return b.String()
}
