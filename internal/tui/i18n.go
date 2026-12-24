package tui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// Lang identifies a supported TUI display language.
type Lang string

const (
	LangZH Lang = "zh"
	LangEN Lang = "en"
)

// Messages holds all localized strings for the TUI.
// Defining translations as a Go struct ensures compile-time completeness with zero external files.
type Messages struct {
	AppTitle         string
	TabChat          string
	TabOverview      string
	TabNetwork       string
	TabDrive         string
	TabVoice         string
	TabLedger        string
	TabPlugins       string
	TabOps           string
	LangBadge        string
	Online           string
	Offline          string
	DisconnectedHint string

	// Groups view (Messages + Drive + Voice)
	Conversations   string
	NoConversations string
	WelcomeTitle    string
	NoMessages      string
	GroupTag        string
	PublicGroupName string
	SubTabMsg       string
	SubTabDrive     string
	SubTabVoice     string
	SelfLabel       string
	Delivered       string
	Today           string
	Yesterday       string
	ChatPlaceholder string
	CmdPlaceholder  string
	GroupReadOnly   string
	DMNotReady      string
	MsgSent         string
	SyncedFmt       string
	GroupCreatedFmt string

	// Overview & Network
	NodeStatus       string
	PeerIDLabel      string
	PublicNetLabel   string
	PublicNetAuto    string
	PrivateGroupsFmt string
	DevicesTitleFmt  string
	DeviceSelfTag    string
	DevicePeerTag    string
	NoDevices        string
	NetworkLabel     string
	FabricLabel      string
	RoleOwner        string
	RoleMember       string
	Ready            string
	NotReady         string
	Joined           string
	NotJoined        string
	NetworkGuide     string
	NetOnboardTitle  string
	LastOutput       string

	// Drive, Voice, Ledger, Plugins, Ops
	DriveTitle        string
	DriveEmpty        string
	ColName           string
	ColSize           string
	ColChunks         string
	ColID             string
	UploadedFmt       string
	VoiceTitle        string
	VoiceEmpty        string
	VoiceParticipants string
	VoiceJoinedFmt    string
	LedgerTitle       string
	LedgerEmpty       string
	ColPeer           string
	ColBalance        string
	BalanceFmt        string
	CreditedFmt       string
	PluginsTitle      string
	PluginsEmpty      string
	ColStatus         string
	ColTrust          string
	PluginActionFmt   string
	OpsTitle          string
	NetgradeLabel     string
	TrafficLabel      string
	TokensLabel       string
	TokensEmpty       string

	// Visual actions & modal forms
	PaletteTitle    string
	PaletteHint     string
	FormHint        string
	FieldRequired   string
	ActMenu         string
	ActNewGroup     string
	ActSync         string
	ActRefresh      string
	ActSwitchLang   string
	ActNetRelay     string
	ActNetCreate    string
	ActNetDevice    string
	ActNetJoin      string
	ActNetInvite    string
	ActNetProbe     string
	ActNetNearby    string
	ActUpload       string
	DriveActRefresh string
	ActVoiceJoin    string
	ActBalance      string
	ActCredit       string
	ActStart        string
	ActStop         string
	ActEnable       string
	ActDisable      string
	ActInstall      string
	ActInvoke       string
	ActSetRatio     string
	ActCreateToken  string
	ActRevokeToken  string
	ActCopyID       string
	ActCopyLastMsg  string
	ActCopyOutput   string
	ActToggleMouse  string
	MouseOnBadge    string
	MouseOffBadge   string
	CopiedFmt       string
	NothingToCopy   string
	FieldGroupName  string
	FieldRelayURI   string
	FieldIPv4Opt    string
	FieldNetName    string
	FieldInvite     string
	FieldDeviceCode string
	FieldFilePath   string
	FieldRoomID     string
	FieldAlias      string
	FieldAmount     string
	FieldPluginPath string
	FieldToolName   string
	FieldToolArgs   string
	FieldRatio      string
	FieldScopes     string
	FieldTTL        string

	// Footer & Help
	FooterDefault   string
	FooterChat      string
	HelpTitle       string
	HelpClose       string
	HelpKeysSection string
	HelpCmdsSection string
	LangSwitched    string
	Refreshed       string
	UnknownCmd      string
	ErrPrefix       string

	// Slash command descriptions
	CmdDescHelp     string
	CmdDescLang     string
	CmdDescChat     string
	CmdDescOverview string
	CmdDescNet      string
	CmdDescDrive    string
	CmdDescVoice    string
	CmdDescLedger   string
	CmdDescPlugins  string
	CmdDescOps      string
	CmdDescSync     string
	CmdDescNewGroup string
	CmdDescUpload   string
	CmdDescVJoin    string
	CmdDescBalance  string
	CmdDescCredit   string
	CmdDescRefresh  string
	CmdDescQuit     string
}

var catalogs = map[Lang]Messages{
	LangZH: {
		AppTitle:         "樽海鞘 Salp",
		TabChat:          "群",
		TabOverview:      "概览",
		TabNetwork:       "网络",
		TabDrive:         "网盘",
		TabVoice:         "语音",
		TabLedger:        "贡献",
		TabPlugins:       "插件",
		TabOps:           "运维",
		LangBadge:        "中文",
		Online:           "已连接",
		Offline:          "未连接",
		DisconnectedHint: "未连接到本地节点（先启动 salp serve / salp desktop，再按 Ctrl+R）",

		Conversations:   "群列表",
		NoConversations: "暂无群",
		WelcomeTitle:    "未选择群",
		NoMessages:      "暂无消息",
		GroupTag:        "私群",
		PublicGroupName: "公共群",
		SubTabMsg:       "消息",
		SubTabDrive:     "网盘",
		SubTabVoice:     "语音",
		SelfLabel:       "我",
		Delivered:       "✓ 已投递",
		Today:           "今天",
		Yesterday:       "昨天",
		ChatPlaceholder: "输入消息或 / 命令…",
		CmdPlaceholder:  "输入 / 快捷命令（Tab 自动补全）",
		GroupReadOnly:   "本机群暂未开放网络投递",
		DMNotReady:      "该联系人未配置离线信箱，暂不可投递",
		MsgSent:         "消息已投递到离线信箱",
		SyncedFmt:       "离线信箱已同步 · 新消息 %d 条",
		GroupCreatedFmt: "已创建私群：%s",

		NodeStatus:       "网络详情",
		PeerIDLabel:      "节点 ID",
		PublicNetLabel:   "公共网络",
		PublicNetAuto:    "已自动接入",
		PrivateGroupsFmt: "%d 个私群",
		DevicesTitleFmt:  "入网设备 (%d)",
		DeviceSelfTag:    "本机",
		DevicePeerTag:    "成员设备",
		NoDevices:        "暂无已入网设备",
		NetworkLabel:     "私群网络",
		FabricLabel:      "底网中继",
		RoleOwner:        "建网人",
		RoleMember:       "成员",
		Ready:            "已就绪",
		NotReady:         "未配置",
		Joined:           "已入网",
		NotJoined:        "未入网",
		NetworkGuide:     "网络操作",
		NetOnboardTitle:  "入网入口",
		LastOutput:       "最近输出",

		DriveTitle:        "加密云盘",
		DriveEmpty:        "暂无文件",
		ColName:           "名称",
		ColSize:           "大小",
		ColChunks:         "分块",
		ColID:             "标识",
		UploadedFmt:       "已上传：%s（%s）",
		VoiceTitle:        "群语音",
		VoiceEmpty:        "暂无活跃房间",
		VoiceParticipants: "成员",
		VoiceJoinedFmt:    "已加入语音房间：%s",
		LedgerTitle:       "算力与带宽贡献",
		LedgerEmpty:       "暂无贡献记录，选择下方「增加贡献」或「查询贡献」",
		ColPeer:           "节点 PeerID",
		ColBalance:        "贡献值",
		BalanceFmt:        "节点 %s 贡献值：%d",
		CreditedFmt:       "已为 %s 增加 %d 贡献（当前 %d）",
		PluginsTitle:      "插件与扩展",
		PluginsEmpty:      "暂无已安装插件",
		ColStatus:         "状态",
		ColTrust:          "信任级别",
		PluginActionFmt:   "插件 %s 已执行 %s",
		OpsTitle:          "更新与令牌",
		NetgradeLabel:     "网级检测",
		TrafficLabel:      "流量配比",
		TokensLabel:       "API 令牌",
		TokensEmpty:       "暂无令牌",

		PaletteTitle:    "可视化操作菜单",
		PaletteHint:     "↑/↓ 选择操作 · Enter 执行/打开表单 · Esc 关闭",
		FormHint:        "↑/↓ 或 Tab 切换输入框",
		FieldRequired:   "请填写必填项：",
		ActMenu:         "操作菜单",
		ActNewGroup:     "新建私群",
		ActSync:         "同步信箱",
		ActRefresh:      "刷新状态",
		ActSwitchLang:   "切换中/英文",
		ActNetRelay:     "更改公共网络",
		ActNetCreate:    "创建私群",
		ActNetDevice:    "生成设备码",
		ActNetJoin:      "加入私群",
		ActNetInvite:    "生成邀请码",
		ActNetProbe:     "探测连通",
		ActNetNearby:    "发现附近设备",
		ActUpload:       "上传本地文件",
		DriveActRefresh: "刷新群网盘列表",
		ActVoiceJoin:    "加入语音房间",
		ActBalance:      "查询贡献",
		ActCredit:       "增加贡献",
		ActStart:        "启动选中插件",
		ActStop:         "停止选中插件",
		ActEnable:       "启用选中插件",
		ActDisable:      "禁用选中插件",
		ActInstall:      "安装本地插件",
		ActInvoke:       "调用插件工具",
		ActSetRatio:     "设置中继配比",
		ActCreateToken:  "创建 API Token",
		ActRevokeToken:  "撤销选中 Token",
		ActCopyID:       "复制节点 ID",
		ActCopyLastMsg:  "复制最新消息",
		ActCopyOutput:   "复制输出内容",
		ActToggleMouse:  "切换鼠标/自由选字",
		MouseOnBadge:    "鼠标模式",
		MouseOffBadge:   "选字模式",
		CopiedFmt:       "已复制到剪贴板：%s",
		NothingToCopy:   "当前没有可复制的内容",
		FieldGroupName:  "群组名称",
		FieldRelayURI:   "中继 URI",
		FieldIPv4Opt:    "虚拟 IPv4（可选）",
		FieldNetName:    "私有网络名称",
		FieldInvite:     "邀请码",
		FieldDeviceCode: "对方设备码",
		FieldFilePath:   "本地文件路径",
		FieldRoomID:     "语音房间 ID",
		FieldAlias:      "显示昵称（可选）",
		FieldAmount:     "贡献值数量",
		FieldPluginPath: "插件包路径",
		FieldToolName:   "工具名称",
		FieldToolArgs:   "JSON 参数对象",
		FieldRatio:      "最大中继配比（0.05~0.80）",
		FieldScopes:     "权限范围（逗号分隔）",
		FieldTTL:        "有效期（如 24h）",

		FooterDefault:   "↑↓ 切换层级/选行 · ←→ 切换页签/按钮 · Enter 确认 · 鼠标点击 · Ctrl+C 退出",
		FooterChat:      "↑↓ 切换层级/滚动 · ←→ 切换页签/按钮 · Enter 确认 · 鼠标点击 · Ctrl+C 退出",
		HelpTitle:       "操作指南",
		HelpClose:       "按 Esc 或点击空白处关闭",
		HelpKeysSection: "基础操作（仅方向键 + Enter + 鼠标）",
		HelpCmdsSection: "斜杠命令（可选，输入 / 自动补全）",
		LangSwitched:    "界面语言已切换为简体中文",
		Refreshed:       "已刷新节点与插件数据",
		UnknownCmd:      "未知命令，输入 /help 查看可用命令",
		ErrPrefix:       "错误：",

		CmdDescHelp:     "打开/关闭帮助面板",
		CmdDescLang:     "切换界面语言（/lang zh 或 /lang en）",
		CmdDescChat:     "切换到聊天视图",
		CmdDescOverview: "切换到节点概览",
		CmdDescNet:      "切换到私有网络向导",
		CmdDescDrive:    "切换到加密云盘",
		CmdDescVoice:    "切换到低延迟语音",
		CmdDescLedger:   "切换到贡献页",
		CmdDescPlugins:  "切换到插件与扩展",
		CmdDescOps:      "切换到更新与令牌",
		CmdDescSync:     "同步离线信箱新消息",
		CmdDescNewGroup: "新建本机群组",
		CmdDescUpload:   "上传本地文件到云盘",
		CmdDescVJoin:    "加入或创建语音房间",
		CmdDescBalance:  "查询节点贡献值",
		CmdDescCredit:   "为节点增加贡献值",
		CmdDescRefresh:  "立即刷新全部数据",
		CmdDescQuit:     "退出终端界面",
	},
	LangEN: {
		AppTitle:         "Salp",
		TabChat:          "Groups",
		TabOverview:      "Overview",
		TabNetwork:       "Network",
		TabDrive:         "Drive",
		TabVoice:         "Voice",
		TabLedger:        "Contrib",
		TabPlugins:       "Plugins",
		TabOps:           "Ops",
		LangBadge:        "EN",
		Online:           "Online",
		Offline:          "Offline",
		DisconnectedHint: "Local node unreachable (start salp serve / salp desktop, then Ctrl+R)",

		Conversations:   "Groups",
		NoConversations: "No groups",
		WelcomeTitle:    "No Group Selected",
		NoMessages:      "No messages",
		GroupTag:        "Private",
		PublicGroupName: "Public",
		SubTabMsg:       "Messages",
		SubTabDrive:     "Drive",
		SubTabVoice:     "Voice",
		SelfLabel:       "Me",
		Delivered:       "✓ Sent",
		Today:           "Today",
		Yesterday:       "Yesterday",
		ChatPlaceholder: "Type a message or / command…",
		CmdPlaceholder:  "Type / for commands (Tab to complete)",
		GroupReadOnly:   "Local group network send is not enabled yet",
		DMNotReady:      "Offline mailbox is not configured for this peer",
		MsgSent:         "Message deposited to offline mailbox",
		SyncedFmt:       "Mailbox synced · %d new message(s)",
		GroupCreatedFmt: "Created private group: %s",

		NodeStatus:       "Network Details",
		PeerIDLabel:      "Peer ID",
		PublicNetLabel:   "Public Net",
		PublicNetAuto:    "Auto-joined",
		PrivateGroupsFmt: "%d private groups",
		DevicesTitleFmt:  "Joined Devices (%d)",
		DeviceSelfTag:    "This device",
		DevicePeerTag:    "Peer",
		NoDevices:        "No joined devices",
		NetworkLabel:     "Private Net",
		FabricLabel:      "Relay Fabric",
		RoleOwner:        "Owner",
		RoleMember:       "Member",
		Ready:            "Ready",
		NotReady:         "Not set",
		Joined:           "Joined",
		NotJoined:        "Not joined",
		NetworkGuide:     "Network Actions",
		NetOnboardTitle:  "Join / Setup Network",
		LastOutput:       "Last Output",

		DriveTitle:        "Encrypted Drive",
		DriveEmpty:        "No files",
		ColName:           "Name",
		ColSize:           "Size",
		ColChunks:         "Chunks",
		ColID:             "ID",
		UploadedFmt:       "Uploaded: %s (%s)",
		VoiceTitle:        "Voice Rooms",
		VoiceEmpty:        "No active rooms",
		VoiceParticipants: "Participants",
		VoiceJoinedFmt:    "Joined voice room: %s",
		LedgerTitle:       "Contributions",
		LedgerEmpty:       "No contribution records yet — select Add Points or Query Points below.",
		ColPeer:           "Peer ID",
		ColBalance:        "Points",
		BalanceFmt:        "Peer %s points: %d",
		CreditedFmt:       "Added %d points to %s (total %d)",
		PluginsTitle:      "Plugins & Extensions",
		PluginsEmpty:      "No plugins installed",
		ColStatus:         "Status",
		ColTrust:          "Trust",
		PluginActionFmt:   "Plugin %s: %s completed",
		OpsTitle:          "Updates & Tokens",
		NetgradeLabel:     "Netgrade",
		TrafficLabel:      "Traffic",
		TokensLabel:       "API Tokens",
		TokensEmpty:       "No tokens",

		PaletteTitle:    "Action Menu",
		PaletteHint:     "↑/↓ Select · Enter Run/Form · Esc Close",
		FormHint:        "↑/↓ or Tab Switch field",
		FieldRequired:   "Required field: ",
		ActMenu:         "Actions",
		ActNewGroup:     "New Private Group",
		ActSync:         "Sync Mailbox",
		ActRefresh:      "Refresh",
		ActSwitchLang:   "Switch ZH/EN",
		ActNetRelay:     "Change Public Net",
		ActNetCreate:    "Create Private Group",
		ActNetDevice:    "Device Code",
		ActNetJoin:      "Join Private Group",
		ActNetInvite:    "Invite Device",
		ActNetProbe:     "Probe Link",
		ActNetNearby:    "Discover Nearby Devices",
		ActUpload:       "Upload File",
		DriveActRefresh: "Refresh group drive list",
		ActVoiceJoin:    "Join Voice Room",
		ActBalance:      "Query Points",
		ActCredit:       "Add Points",
		ActStart:        "Start Selected",
		ActStop:         "Stop Selected",
		ActEnable:       "Enable Selected",
		ActDisable:      "Disable Selected",
		ActInstall:      "Install Plugin",
		ActInvoke:       "Invoke Tool",
		ActSetRatio:     "Set Relay Ratio",
		ActCreateToken:  "Create Token",
		ActRevokeToken:  "Revoke Selected",
		ActCopyID:       "Copy Peer ID",
		ActCopyLastMsg:  "Copy Last Msg",
		ActCopyOutput:   "Copy Output",
		ActToggleMouse:  "Toggle Mouse/Select",
		MouseOnBadge:    "Mouse",
		MouseOffBadge:   "Select",
		CopiedFmt:       "Copied to clipboard: %s",
		NothingToCopy:   "Nothing to copy yet",
		FieldGroupName:  "Group Name",
		FieldRelayURI:   "Relay URI",
		FieldIPv4Opt:    "Virtual IPv4 (optional)",
		FieldNetName:    "Network Name",
		FieldInvite:     "Invite Code",
		FieldDeviceCode: "Peer Device Code",
		FieldFilePath:   "Local File Path",
		FieldRoomID:     "Room ID",
		FieldAlias:      "Display Alias (optional)",
		FieldAmount:     "Amount",
		FieldPluginPath: "Plugin Package Path",
		FieldToolName:   "Tool Name",
		FieldToolArgs:   "JSON Arguments",
		FieldRatio:      "Max Relay Ratio (0.05..0.80)",
		FieldScopes:     "Scopes (comma-separated)",
		FieldTTL:        "TTL (e.g. 24h)",

		FooterDefault:   "↑↓ Layer/Row · ←→ Tabs/Buttons · Enter Confirm · Click · Ctrl+C Quit",
		FooterChat:      "↑↓ Layer/Scroll · ←→ Tabs/Buttons · Enter Confirm · Click · Ctrl+C Quit",
		HelpTitle:       "Usage Guide",
		HelpClose:       "Press Esc or click outside to close",
		HelpKeysSection: "Navigation (Arrows + Enter + Mouse)",
		HelpCmdsSection: "Slash Commands (optional, type / for autocomplete)",
		LangSwitched:    "Language switched to English",
		Refreshed:       "Node & plugin data refreshed",
		UnknownCmd:      "Unknown command. Type /help for available commands.",
		ErrPrefix:       "Error: ",

		CmdDescHelp:     "Toggle help overlay",
		CmdDescLang:     "Switch UI language (/lang zh or /lang en)",
		CmdDescChat:     "Switch to Chat view",
		CmdDescOverview: "Switch to Node Overview",
		CmdDescNet:      "Switch to Network Wizard",
		CmdDescDrive:    "Switch to Encrypted Drive",
		CmdDescVoice:    "Switch to Voice Rooms",
		CmdDescLedger:   "Switch to Contributions",
		CmdDescPlugins:  "Switch to Plugins & Extensions",
		CmdDescOps:      "Switch to Updates & Tokens",
		CmdDescSync:     "Sync offline mailbox",
		CmdDescNewGroup: "Create a local group",
		CmdDescUpload:   "Upload a local file to Drive",
		CmdDescVJoin:    "Join or create a voice room",
		CmdDescBalance:  "Query peer points",
		CmdDescCredit:   "Add points to peer",
		CmdDescRefresh:  "Refresh all state",
		CmdDescQuit:     "Exit terminal UI",
	},
}

// ParseLang normalizes a language tag into LangZH or LangEN.
func ParseLang(s string) (Lang, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	switch {
	case s == "zh" || strings.HasPrefix(s, "zh-") || strings.HasPrefix(s, "zh_"):
		return LangZH, true
	case s == "en" || strings.HasPrefix(s, "en-") || strings.HasPrefix(s, "en_"):
		return LangEN, true
	default:
		return "", false
	}
}

// DetectLang resolves initial language from flag > env > saved config > system locale > default zh.
func DetectLang(explicit string) Lang {
	if l, ok := ParseLang(explicit); ok {
		return l
	}
	if l, ok := ParseLang(os.Getenv("SALP_LANG")); ok {
		return l
	}
	if saved, ok := loadSavedLang(); ok {
		return saved
	}
	for _, k := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		if l, ok := ParseLang(os.Getenv(k)); ok {
			return l
		}
	}
	return LangZH
}

// Toggle returns the alternate language.
func (l Lang) Toggle() Lang {
	if l == LangZH {
		return LangEN
	}
	return LangZH
}

// Catalog returns the message struct for l.
func (l Lang) Catalog() Messages {
	if m, ok := catalogs[l]; ok {
		return m
	}
	return catalogs[LangZH]
}

type tuiPrefs struct {
	Lang Lang `json:"lang"`
}

func prefsPath() string {
	dir, err := os.UserConfigDir()
	if err != nil || dir == "" {
		return ""
	}
	return filepath.Join(dir, "salp", "tui.json")
}

func loadSavedLang() (Lang, bool) {
	p := prefsPath()
	if p == "" {
		return "", false
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return "", false
	}
	var pref tuiPrefs
	if json.Unmarshal(raw, &pref) != nil {
		return "", false
	}
	return ParseLang(string(pref.Lang))
}

func saveLang(l Lang) {
	p := prefsPath()
	if p == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(p), 0700)
	raw, err := json.Marshal(tuiPrefs{Lang: l})
	if err != nil {
		return
	}
	_ = os.WriteFile(p, raw, 0600)
}
