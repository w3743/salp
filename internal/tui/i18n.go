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

	// Chat view
	Conversations   string
	NoConversations string
	WelcomeTitle    string
	WelcomeDesc     string
	WelcomeMyID     string
	WelcomeTips     string
	NoMessages      string
	GroupTag        string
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
	NodeStatus      string
	PeerIDLabel     string
	NetworkLabel    string
	FabricLabel     string
	RoleOwner       string
	RoleMember      string
	Ready           string
	NotReady        string
	Joined          string
	NotJoined       string
	NetworkGuide    string
	VisualActionTip string
	LastOutput      string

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
	ActUpload       string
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
		TabChat:          "聊天",
		TabOverview:      "概览",
		TabNetwork:       "网络",
		TabDrive:         "网盘",
		TabVoice:         "语音",
		TabLedger:        "账本",
		TabPlugins:       "插件",
		TabOps:           "运维",
		LangBadge:        "中文",
		Online:           "已连接",
		Offline:          "未连接",
		DisconnectedHint: "未连接到本地 Salp 节点。请先运行 salp serve 或 salp desktop，再按 Ctrl+R 重连。",

		Conversations:   "会话列表",
		NoConversations: "暂无会话（按 Ctrl+K 新建群组）",
		WelcomeTitle:    "欢迎使用 Salp 终端工作台",
		WelcomeDesc:     "端到端加密聊天、私有组网、插件与节点运维一站式可视操作。",
		WelcomeMyID:     "本机节点 ID",
		WelcomeTips:     "↑/↓ 选会话 · 直接打字发消息 · Ctrl+K 打开可视化操作菜单 · Alt+1..8 切页 · F2 切语言",
		NoMessages:      "暂无消息，直接在下方输入文字按 Enter 发送",
		GroupTag:        "群组",
		SelfLabel:       "我",
		Delivered:       "✓ 已投递",
		Today:           "今天",
		Yesterday:       "昨天",
		ChatPlaceholder: "输入消息按 Enter 发送；按 Ctrl+K 打开操作菜单，或输入 / 命令…",
		CmdPlaceholder:  "按上方字母键或 Ctrl+K 可视化操作；也可输入 / 命令…",
		GroupReadOnly:   "本机群组暂未开放网络投递（按 Ctrl+K 或 / 仍可操作）",
		DMNotReady:      "该联系人未配置离线信箱，暂不可投递",
		MsgSent:         "消息已投递到离线信箱",
		SyncedFmt:       "离线信箱已同步 · 新消息 %d 条",
		GroupCreatedFmt: "已创建群组：%s",

		NodeStatus:      "节点状态",
		PeerIDLabel:     "节点 ID",
		NetworkLabel:    "私有网络",
		FabricLabel:     "底网中继",
		RoleOwner:       "建网人",
		RoleMember:      "成员",
		Ready:           "已就绪",
		NotReady:        "未配置",
		Joined:          "已入网",
		NotJoined:       "未入网",
		NetworkGuide:    "私有网络向导",
		VisualActionTip: "无需记命令：按下方操作栏对应字母键，或按 Ctrl+K / Enter 打开可视化操作菜单与弹窗表单。",
		LastOutput:      "最近输出（可复制）",

		DriveTitle:        "加密云盘（/p/drive）",
		DriveEmpty:        "暂无托管文件。按 [u] 或 Ctrl+K 打开上传表单。",
		ColName:           "名称",
		ColSize:           "大小",
		ColChunks:         "分块",
		ColID:             "标识",
		UploadedFmt:       "已上传：%s（%s）",
		VoiceTitle:        "低延迟群语音（/p/voice）",
		VoiceEmpty:        "当前没有活跃语音房间。按 [j] 或 Ctrl+K 打开加入表单。",
		VoiceParticipants: "成员",
		VoiceJoinedFmt:    "已加入语音房间：%s",
		LedgerTitle:       "贡献值账本（/p/ledger）",
		LedgerEmpty:       "按 [b] 查询余额，按 [c] 增加贡献值，或按 Ctrl+K 打开菜单。",
		ColPeer:           "节点 PeerID",
		ColBalance:        "余额",
		BalanceFmt:        "余额：%s = %d",
		CreditedFmt:       "已为 %s 增加 %d，当前余额 %d",
		PluginsTitle:      "插件与扩展（↑/↓ 选中后直接按操作键）",
		PluginsEmpty:      "暂无已安装插件。按 [i] 安装本地插件。",
		ColStatus:         "状态",
		ColTrust:          "信任级别",
		PluginActionFmt:   "插件 %s 已执行 %s",
		OpsTitle:          "网络运维与系统设置",
		NetgradeLabel:     "网级检测",
		TrafficLabel:      "流量配比",
		TokensLabel:       "API Token 列表（↑/↓ 选中后可按 [d] 撤销）",
		TokensEmpty:       "暂无 Token，按 [c] 创建新 Token。",

		PaletteTitle:    "可视化操作菜单",
		PaletteHint:     "↑/↓ 选择操作 · Enter 执行/打开表单 · Esc 关闭",
		FormHint:        "Tab/↓ 下一项 · ↑ 上一项 · Enter 确认提交 · Esc 取消",
		FieldRequired:   "请填写必填项：",
		ActMenu:         "操作菜单",
		ActNewGroup:     "新建群组",
		ActSync:         "同步离线信箱",
		ActRefresh:      "刷新状态",
		ActSwitchLang:   "切换中/英文",
		ActNetRelay:     "配置底网中继",
		ActNetCreate:    "创建私有网络",
		ActNetDevice:    "生成本机设备码",
		ActNetJoin:      "加入私有网络",
		ActNetInvite:    "邀请新设备",
		ActNetProbe:     "测试建网连接",
		ActUpload:       "上传本地文件",
		ActVoiceJoin:    "加入语音房间",
		ActBalance:      "查询节点余额",
		ActCredit:       "增加贡献值",
		ActStart:        "启动选中插件",
		ActStop:         "停止选中插件",
		ActEnable:       "启用选中插件",
		ActDisable:      "禁用选中插件",
		ActInstall:      "安装本地插件",
		ActInvoke:       "调用插件工具",
		ActSetRatio:     "设置中继配比",
		ActCreateToken:  "创建 API Token",
		ActRevokeToken:  "撤销选中 Token",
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

		FooterDefault:   "Ctrl+K 操作菜单 · Tab/1-8 切页 · ↑/↓ 选择 · F2 中/EN · ? 帮助 · Ctrl+C 退出",
		FooterChat:      "↑/↓ 选会话 · Enter 发送 · Ctrl+K 操作菜单 · / 命令 · F2 中/EN · Ctrl+C 退出",
		HelpTitle:       "快捷键与操作指南",
		HelpClose:       "按 Esc 或 ? 关闭",
		HelpKeysSection: "全局可视化快捷键",
		HelpCmdsSection: "斜杠命令（可选快捷方式，输入 / 自动补全）",
		LangSwitched:    "界面语言已切换为简体中文",
		Refreshed:       "已刷新节点与插件数据",
		UnknownCmd:      "未知命令，按 Ctrl+K 打开可视化菜单或输入 /help",
		ErrPrefix:       "错误：",

		CmdDescHelp:     "打开/关闭帮助面板",
		CmdDescLang:     "切换界面语言（/lang zh 或 /lang en）",
		CmdDescChat:     "切换到聊天视图",
		CmdDescOverview: "切换到节点概览",
		CmdDescNet:      "切换到私有网络向导",
		CmdDescDrive:    "切换到加密云盘",
		CmdDescVoice:    "切换到低延迟语音",
		CmdDescLedger:   "切换到贡献值账本",
		CmdDescPlugins:  "切换到插件与扩展",
		CmdDescOps:      "切换到网络运维与 Token",
		CmdDescSync:     "同步离线信箱新消息",
		CmdDescNewGroup: "新建本机群组",
		CmdDescUpload:   "上传本地文件到云盘",
		CmdDescVJoin:    "加入或创建语音房间",
		CmdDescBalance:  "查询节点账本余额",
		CmdDescCredit:   "为节点增加贡献值",
		CmdDescRefresh:  "立即刷新全部数据",
		CmdDescQuit:     "退出终端界面",
	},
	LangEN: {
		AppTitle:         "Salp",
		TabChat:          "Chat",
		TabOverview:      "Overview",
		TabNetwork:       "Network",
		TabDrive:         "Drive",
		TabVoice:         "Voice",
		TabLedger:        "Ledger",
		TabPlugins:       "Plugins",
		TabOps:           "Ops",
		LangBadge:        "EN",
		Online:           "Online",
		Offline:          "Offline",
		DisconnectedHint: "Cannot reach local Salp node. Start salp serve or salp desktop, then press Ctrl+R.",

		Conversations:   "Conversations",
		NoConversations: "No chats yet (Ctrl+K to create group)",
		WelcomeTitle:    "Welcome to Salp Terminal",
		WelcomeDesc:     "Encrypted P2P chat, private mesh setup, plugins, and node ops with visual menus.",
		WelcomeMyID:     "Local Peer ID",
		WelcomeTips:     "↑/↓ Select chat · Type to send · Ctrl+K Action Menu · Alt+1..8 Views · F2 ZH/EN",
		NoMessages:      "No messages yet. Type below and press Enter to send.",
		GroupTag:        "Group",
		SelfLabel:       "Me",
		Delivered:       "✓ Sent",
		Today:           "Today",
		Yesterday:       "Yesterday",
		ChatPlaceholder: "Type a message (Enter to send); Ctrl+K for Action Menu or / for commands…",
		CmdPlaceholder:  "Press action hotkeys above or Ctrl+K for visual menu; / also works…",
		GroupReadOnly:   "Local group network send is not enabled yet (Ctrl+K and / still work)",
		DMNotReady:      "Offline mailbox is not configured for this peer",
		MsgSent:         "Message deposited to offline mailbox",
		SyncedFmt:       "Mailbox synced · %d new message(s)",
		GroupCreatedFmt: "Created group: %s",

		NodeStatus:      "Node Status",
		PeerIDLabel:     "Peer ID",
		NetworkLabel:    "Private Net",
		FabricLabel:     "Relay Fabric",
		RoleOwner:       "Owner",
		RoleMember:      "Member",
		Ready:           "Ready",
		NotReady:        "Not set",
		Joined:          "Joined",
		NotJoined:       "Not joined",
		NetworkGuide:    "Private Network Wizard",
		VisualActionTip: "No commands to memorize: press any hotkey on the action bar below or Ctrl+K / Enter to open modal forms.",
		LastOutput:      "Last Output",

		DriveTitle:        "Encrypted Drive (/p/drive)",
		DriveEmpty:        "No files yet. Press [u] or Ctrl+K to upload a local file.",
		ColName:           "Name",
		ColSize:           "Size",
		ColChunks:         "Chunks",
		ColID:             "ID",
		UploadedFmt:       "Uploaded: %s (%s)",
		VoiceTitle:        "Low-Latency Voice (/p/voice)",
		VoiceEmpty:        "No active voice rooms. Press [j] or Ctrl+K to join.",
		VoiceParticipants: "Participants",
		VoiceJoinedFmt:    "Joined voice room: %s",
		LedgerTitle:       "Contribution Ledger (/p/ledger)",
		LedgerEmpty:       "Press [b] to query balance, [c] to credit, or Ctrl+K for menu.",
		ColPeer:           "Peer ID",
		ColBalance:        "Balance",
		BalanceFmt:        "Balance: %s = %d",
		CreditedFmt:       "Credited %s +%d (balance: %d)",
		PluginsTitle:      "Plugins & Extensions (↑/↓ select, then press action key)",
		PluginsEmpty:      "No plugins installed. Press [i] to install a local plugin.",
		ColStatus:         "Status",
		ColTrust:          "Trust",
		PluginActionFmt:   "Plugin %s: %s completed",
		OpsTitle:          "Network Ops & Settings",
		NetgradeLabel:     "Netgrade",
		TrafficLabel:      "Traffic",
		TokensLabel:       "API Tokens (↑/↓ select, [d] revoke)",
		TokensEmpty:       "No tokens found. Press [c] to create one.",

		PaletteTitle:    "Action Menu",
		PaletteHint:     "↑/↓ Select · Enter Run/Form · Esc Close",
		FormHint:        "Tab/↓ Next · ↑ Prev · Enter Submit · Esc Cancel",
		FieldRequired:   "Required field: ",
		ActMenu:         "Actions",
		ActNewGroup:     "New Group",
		ActSync:         "Sync Mailbox",
		ActRefresh:      "Refresh",
		ActSwitchLang:   "Switch ZH/EN",
		ActNetRelay:     "Configure Relay",
		ActNetCreate:    "Create Network",
		ActNetDevice:    "Device Code",
		ActNetJoin:      "Join Network",
		ActNetInvite:    "Invite Device",
		ActNetProbe:     "Probe Link",
		ActUpload:       "Upload File",
		ActVoiceJoin:    "Join Voice Room",
		ActBalance:      "Query Balance",
		ActCredit:       "Credit Peer",
		ActStart:        "Start Selected",
		ActStop:         "Stop Selected",
		ActEnable:       "Enable Selected",
		ActDisable:      "Disable Selected",
		ActInstall:      "Install Plugin",
		ActInvoke:       "Invoke Tool",
		ActSetRatio:     "Set Relay Ratio",
		ActCreateToken:  "Create Token",
		ActRevokeToken:  "Revoke Selected",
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

		FooterDefault:   "Ctrl+K Actions · Tab/1-8 Views · ↑/↓ Select · F2 ZH/EN · ? Help · Ctrl+C Quit",
		FooterChat:      "↑/↓ Chats · Enter Send · Ctrl+K Actions · / Cmds · F2 ZH/EN · Ctrl+C Quit",
		HelpTitle:       "Shortcuts & Guide",
		HelpClose:       "Press Esc or ? to close",
		HelpKeysSection: "Global Visual Shortcuts",
		HelpCmdsSection: "Slash Commands (optional, type / for autocomplete)",
		LangSwitched:    "Language switched to English",
		Refreshed:       "Node & plugin data refreshed",
		UnknownCmd:      "Unknown command. Press Ctrl+K for Action Menu or /help.",
		ErrPrefix:       "Error: ",

		CmdDescHelp:     "Toggle help overlay",
		CmdDescLang:     "Switch UI language (/lang zh or /lang en)",
		CmdDescChat:     "Switch to Chat view",
		CmdDescOverview: "Switch to Node Overview",
		CmdDescNet:      "Switch to Network Wizard",
		CmdDescDrive:    "Switch to Encrypted Drive",
		CmdDescVoice:    "Switch to Voice Rooms",
		CmdDescLedger:   "Switch to Contribution Ledger",
		CmdDescPlugins:  "Switch to Plugins & Extensions",
		CmdDescOps:      "Switch to Ops & Tokens",
		CmdDescSync:     "Sync offline mailbox",
		CmdDescNewGroup: "Create a local group",
		CmdDescUpload:   "Upload a local file to Drive",
		CmdDescVJoin:    "Join or create a voice room",
		CmdDescBalance:  "Query peer balance",
		CmdDescCredit:   "Credit peer balance",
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
