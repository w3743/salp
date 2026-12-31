package tui

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/w3743/salp/pkg/desktop"
	"github.com/w3743/salp/pkg/node"
	"github.com/w3743/salp/pkg/updater"
)

// ANSI styling constants (256-color safe across Windows Terminal, macOS, Linux, SSH).
const (
	ansiReset     = "\x1b[0m"
	ansiBold      = "\x1b[1m"
	ansiAccent    = "\x1b[38;5;39m"
	ansiAccentBg  = "\x1b[48;5;24m\x1b[38;5;255m"
	ansiGreen     = "\x1b[38;5;77m"
	ansiYellow    = "\x1b[38;5;221m"
	ansiRed       = "\x1b[38;5;203m"
	ansiMuted     = "\x1b[38;5;245m"
	ansiSelBg     = "\x1b[48;5;237m\x1b[38;5;255m"
	ansiBarBg     = "\x1b[48;5;235m\x1b[38;5;252m"
	ansiKeyBadge  = "\x1b[48;5;238m\x1b[38;5;81m"
	ansiClearLine = "\x1b[K"
	ansiSyncStart = "\x1b[?2026h"
	ansiSyncEnd   = "\x1b[?2026l"
	ansiAltEnter  = "\x1b[?1049h"
	ansiAltExit   = "\x1b[?1049l"
	ansiMouseOn   = "\x1b[?1000h\x1b[?1006h"
	ansiMouseOff  = "\x1b[?1006l\x1b[?1000l"
	ansiHome      = "\x1b[H"
	ansiClearAll  = "\x1b[2J"
)

type hitZone struct {
	row   int // 1-based terminal row
	x1    int // 1-based inclusive column start
	x2    int // 1-based inclusive column end
	onHit func(ctx context.Context)
}

type Conversation struct {
	Key      string
	ID       string
	Kind     string // "dm" or "group"
	Name     string
	Epoch    uint64
	Members  []string
	Online   bool
	Messages []IMMessage
}

type SlashCmd struct {
	Name  string
	Usage string
	Desc  func(Messages) string
}

// App holds the full interactive state of the extensible, mouse-enabled Salp TUI.
type App struct {
	client   *Client
	out      io.Writer
	lang     Lang
	registry *Registry
	active   int
	selIdx   map[string]int
	width    int
	height   int

	connected        bool
	status           NodeStatus
	imState          IMBootstrap
	convs            []Conversation
	sentLocal        map[string][]IMMessage
	imgBytes         map[string][]byte
	imgOrder         []string
	imgLines         map[string][]string
	msgScroll        int
	chatFocus        chatPane
	layer            uiLayer
	topSel           int
	driveSel         int
	driveSort        int // 0=Name, 1=Size desc, 2=Time desc
	deleteConfirmID  string
	deleteConfirmAt  time.Time
	voiceSel         int
	settingsSub      int // 0=account, 1=devices, 2=ops
	accountScroll    int
	driveFiles       []DriveFile
	voiceRooms       []VoiceRoom
	plugins          []PluginInfo
	balances         map[string]int64
	traffic          map[string]any
	netgrade         map[string]any
	networkPath      NetworkPathStatus
	tokens           []TokenInfo
	account          AccountStatus
	lastRecoveryCode string
	lastAccountOut   string
	lastOutput       string

	input        []rune
	cursor       int
	showHelp     bool
	palette      *paletteState
	form         *modalForm
	groupMgr     *groupMgrState
	deviceFilter int // 0=all, 1=online, 2=offline
	cmdSel       int
	actSel       int
	groupTab     int // 0=Messages, 1=Drive, 2=Voice
	hits         []hitZone
	ts           *termState
	mouseOn      bool
	toast        string
	toastErr     bool
	toastAt      time.Time
	quit         bool
}

// Run is the CLI entry point for `salp tui`.
func Run(args []string) int {
	fs := flag.NewFlagSet("salp tui", flag.ContinueOnError)
	apiURL := fs.String("api", "", "local node API URL (default auto-discover or http://127.0.0.1:8848)")
	token := fs.String("token", "", "optional local API bearer token")
	langFlag := fs.String("lang", "", "UI language: zh or en")
	noAutoNode := fs.Bool("no-autostart", false, "do not auto-start an embedded local node when none is running")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	client, err := NewClient(*apiURL, *token)
	if err != nil {
		fmt.Fprintln(os.Stderr, "salp tui:", err)
		return 2
	}
	if *apiURL == "" && !*noAutoNode {
		probeCtx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
		st, probeErr := client.Status(probeCtx)
		cancel()
		needStart := probeErr != nil
		if probeErr == nil && updater.IsNewerVersion(releaseVersion, st.Version) {
			// A newer salp executable was launched while an older local daemon still owns
			// the port: ask the old daemon to exit cleanly so we can launch the new version.
			rctx, rcancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = client.FetchCSRF(rctx)
			restartErr := client.RestartForUpdate(rctx)
			rcancel()
			if restartErr == nil {
				deadline := time.Now().Add(4 * time.Second)
				for time.Now().Before(deadline) {
					time.Sleep(150 * time.Millisecond)
					pctx, pcancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
					_, err := client.Status(pctx)
					pcancel()
					if err != nil {
						needStart = true
						break
					}
				}
			}
		}
		if needStart {
			if embeddedURL, stopNode, startErr := startEmbeddedNode(); startErr == nil {
				defer stopNode()
				if c2, cErr := NewClient(embeddedURL, *token); cErr == nil {
					client = c2
				}
			}
		}
	}
	app := NewApp(client, os.Stdout, DetectLang(*langFlag))
	if err := app.RunLoop(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, "salp tui:", err)
		return 1
	}
	return 0
}

var (
	releaseVersion     string
	releaseUpdateRoots string
)

// SetReleaseInfo configures the running version and embedded release update
// root public keys used when `salp tui` starts an embedded local node.
func SetReleaseInfo(version, updateRoots string) {
	releaseVersion = strings.TrimSpace(version)
	releaseUpdateRoots = strings.TrimSpace(updateRoots)
}

func startEmbeddedNode() (string, func(), error) {
	cfg, err := node.LoadConfig("")
	if err != nil {
		return "", nil, err
	}
	cfg.Mode = "desktop"
	cfg.DataDir = filepath.Join(filepath.Dir(cfg.DataDir), "desktop")
	cfg.Role = "leaf"
	cfg.AutoPublicFabric = true
	if !cfg.DisableAutoApplyUpdate {
		cfg.AutoApplyUpdate = true
	}
	if releaseVersion != "" {
		cfg.RunningVersion = releaseVersion
	}
	if len(cfg.UpdateRootPublicKeys) == 0 && releaseUpdateRoots != "" {
		for _, part := range strings.Split(releaseUpdateRoots, ",") {
			if k := strings.TrimSpace(part); k != "" {
				cfg.UpdateRootPublicKeys = append(cfg.UpdateRootPublicKeys, k)
			}
		}
	}
	addr := cfg.Listen
	if addr == "" {
		addr = fmt.Sprintf("127.0.0.1:%d", cfg.APIPort)
	}
	ln, instance, err := desktop.Prepare(cfg.DataDir, addr, true)
	if err != nil {
		return "", nil, err
	}
	if ln == nil {
		return instance.URL(), func() {}, nil
	}
	lock, err := desktop.LockProfile(cfg.DataDir)
	if err != nil {
		_ = ln.Close()
		return "", nil, err
	}
	cfg.Listen = ln.Addr().String()
	d, err := node.New(cfg)
	if err != nil {
		_ = lock.Close()
		_ = ln.Close()
		return "", nil, err
	}
	if err := instance.Save(cfg.DataDir); err != nil {
		_ = d.Close(context.Background())
		_ = lock.Close()
		_ = ln.Close()
		return "", nil, err
	}
	cleanupLog, _ := desktop.RedirectLogToFile(cfg.DataDir)
	nodeCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			if r := recover(); r != nil {
				desktop.LogRecoveredPanic("node", r)
			}
		}()
		_ = d.RunListener(nodeCtx, ln, nil)
	}()
	stop := func() {
		cancel()
		_ = d.Close(context.Background())
		_ = ln.Close()
		_ = lock.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
		cleanupLog()
	}
	return instance.URL(), stop, nil
}

// NewApp constructs a testable, extensible TUI App with all built-in modules registered.
func NewApp(client *Client, out io.Writer, lang Lang) *App {
	reg := NewRegistry()
	RegisterBuiltinModules(reg)
	return &App{
		client:    client,
		out:       out,
		lang:      lang,
		registry:  reg,
		selIdx:    make(map[string]int),
		width:     100,
		height:    30,
		mouseOn:   true,
		sentLocal: make(map[string][]IMMessage),
		imgBytes:  make(map[string][]byte),
		imgLines:  make(map[string][]string),
		balances:  make(map[string]int64),
	}
}

// Registry returns the module registry so callers or plugins can register additional Modules.
func (a *App) Registry() *Registry { return a.registry }

func (a *App) activeModule() Module { return a.registry.At(a.active) }
func (a *App) selectedIndex(modID string) int {
	return a.selIdx[modID]
}

// addHit records a clickable rectangle in 1-based terminal coordinates.
func (a *App) addHit(row, x1, x2 int, fn func(ctx context.Context)) {
	if row < 1 || x2 < x1 || fn == nil {
		return
	}
	a.hits = append(a.hits, hitZone{row: row, x1: x1, x2: x2, onHit: fn})
}

// addBodyHit records a clickable rectangle relative to the body region (body starts at terminal row 3).
func (a *App) addBodyHit(bodyLineIdx, x1, x2 int, fn func(ctx context.Context)) {
	a.addHit(3+bodyLineIdx, x1, x2, fn)
}

// RunLoop enters raw alternate-screen terminal mode with SGR mouse enabled.
func (a *App) RunLoop(parentCtx context.Context) (retErr error) {
	ctx, stop := signal.NotifyContext(parentCtx, syscall.SIGTERM)
	defer stop()

	ts, err := enterRawMode()
	if err != nil {
		return fmt.Errorf("terminal raw mode unavailable (run inside an interactive terminal): %w", err)
	}
	a.ts = ts
	a.mouseOn = true
	defer func() {
		r := recover()
		_, _ = io.WriteString(a.out, ansiReset+ansiMouseOff+ansiAltExit)
		ts.restore()
		a.ts = nil
		if r != nil {
			desktop.LogRecoveredPanic("tui", r)
			retErr = fmt.Errorf("tui panic recovered: %v", r)
		}
	}()
	_, _ = io.WriteString(a.out, ansiAltEnter+ansiMouseOn+ansiClearAll)

	a.width, a.height = termSize()
	a.Refresh(ctx)
	a.Render()

	keyCh := make(chan KeyEvent, 64)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				desktop.LogRecoveredPanic("tui-stdin", r)
			}
			close(keyCh)
		}()
		buf := make([]byte, 256)
		for {
			n, err := os.Stdin.Read(buf)
			if err != nil || n == 0 {
				return
			}
			for _, ev := range decodeKeys(buf[:n]) {
				keyCh <- ev
			}
		}
	}()

	ticker := time.NewTicker(4 * time.Second)
	defer ticker.Stop()
	resizeTick := time.NewTicker(350 * time.Millisecond)
	defer resizeTick.Stop()

	for !a.quit {
		select {
		case <-ctx.Done():
			return nil
		case ev, ok := <-keyCh:
			if !ok {
				return nil
			}
			a.HandleKey(ctx, ev)
			a.Render()
		case <-ticker.C:
			a.Refresh(ctx)
			a.Render()
		case <-resizeTick.C:
			w, h := termSize()
			if w != a.width || h != a.height {
				a.width, a.height = w, h
				a.Render()
			}
		}
	}
	return nil
}

func (a *App) setToast(msg string, isErr bool) {
	a.toast = msg
	a.toastErr = isErr
	a.toastAt = time.Now()
}

// Refresh pulls fresh state for all registered modules.
func (a *App) Refresh(ctx context.Context) {
	cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	_ = a.client.FetchCSRF(cctx)
	for _, mod := range a.registry.All() {
		mod.Refresh(cctx, a)
	}
	a.rebuildConversations()
}

func (a *App) refreshIM(ctx context.Context) {
	cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	boot, err := a.client.IMBootstrap(cctx)
	if err != nil {
		return
	}
	a.imState = boot
	a.fetchMissingImages(cctx)
	a.rebuildConversations()
}

const (
	maxCachedImages       = 48
	maxCachedImageRenders = 96
)

func (a *App) fetchMissingImages(ctx context.Context) {
	if a.client == nil {
		return
	}
	if a.imgBytes == nil {
		a.imgBytes = make(map[string][]byte)
	}
	fetched := 0
	const maxPerRefresh = 4
	tryFetch := func(img *IMImage) {
		if img == nil || img.ID == "" || fetched >= maxPerRefresh {
			return
		}
		if _, ok := a.imgBytes[img.ID]; ok {
			return
		}
		data, err := a.client.IMMedia(ctx, img.ID)
		if err != nil || len(data) == 0 {
			return
		}
		a.imgBytes[img.ID] = data
		a.imgOrder = append(a.imgOrder, img.ID)
		for len(a.imgOrder) > maxCachedImages {
			evict := a.imgOrder[0]
			a.imgOrder = a.imgOrder[1:]
			delete(a.imgBytes, evict)
			prefix := evict + ":"
			for k := range a.imgLines {
				if strings.HasPrefix(k, prefix) {
					delete(a.imgLines, k)
				}
			}
		}
		fetched++
	}
	for _, g := range a.imState.Groups {
		for i := len(g.Messages) - 1; i >= 0; i-- {
			tryFetch(g.Messages[i].Image)
		}
	}
	for i := len(a.imState.DMs) - 1; i >= 0; i-- {
		tryFetch(a.imState.DMs[i].Image)
	}
}

func (a *App) rebuildConversations() {
	prevKey := ""
	if c := a.activeConv(); c != nil {
		prevKey = c.Key
	}
	peerSet := make(map[string]bool, len(a.imState.Peers))
	for _, p := range a.imState.Peers {
		peerSet[p] = true
	}
	dmMap := make(map[string]*Conversation)
	getDM := func(id string) *Conversation {
		if c, ok := dmMap[id]; ok {
			return c
		}
		name := id
		if len(name) > 12 {
			name = name[:12]
		}
		c := &Conversation{Key: "dm:" + id, ID: id, Kind: "dm", Name: name, Online: peerSet[id]}
		dmMap[id] = c
		return c
	}
	for _, id := range a.imState.Peers {
		getDM(id)
	}
	seenDM := make(map[string]bool, len(a.imState.DMs))
	for _, m := range a.imState.DMs {
		getDM(m.PeerID).Messages = append(getDM(m.PeerID).Messages, m)
		seenDM[fmt.Sprintf("%s\x00%s\x00%s\x00%d", m.PeerID, m.Author(), m.Text, m.SentAt)] = true
	}
	for id, msgs := range a.sentLocal {
		for _, m := range msgs {
			key := fmt.Sprintf("%s\x00%s\x00%s\x00%d", id, m.Author(), m.Text, m.SentAt)
			if seenDM[key] {
				continue
			}
			getDM(id).Messages = append(getDM(id).Messages, m)
		}
	}

	convs := make([]Conversation, 0, len(dmMap)+len(a.imState.Groups)+2)
	hasPublic := false
	hasNetGroup := false
	mergePublicMembers := func(base []string) []string {
		seen := make(map[string]bool, len(base)+len(a.status.PublicGroupMembers)+len(a.status.PublicPeers))
		merged := make([]string, 0, len(base)+len(a.status.PublicGroupMembers)+len(a.status.PublicPeers))
		add := func(id string) {
			if id != "" && !seen[id] {
				seen[id] = true
				merged = append(merged, id)
			}
		}
		for _, id := range base {
			add(id)
		}
		for _, id := range a.status.PublicGroupMembers {
			add(id)
		}
		for _, pp := range a.status.PublicPeers {
			add(pp.PeerID)
		}
		sort.Strings(merged)
		return merged
	}
	for _, g := range a.imState.Groups {
		members := g.Members
		if g.GroupID == "public" {
			hasPublic = true
			if len(a.status.PublicGroupMembers) > 0 || len(a.status.PublicPeers) > 0 {
				members = mergePublicMembers(members)
			}
		}
		if a.status.Network != "" && (g.GroupID == a.status.Network || g.Name == a.status.Network) {
			hasNetGroup = true
		}
		msgs := append([]IMMessage{}, g.Messages...)
		sort.Slice(msgs, func(i, j int) bool { return msgs[i].SentAt < msgs[j].SentAt })
		convs = append(convs, Conversation{
			Key: "group:" + g.GroupID, ID: g.GroupID, Kind: "group",
			Name: g.Name, Epoch: g.Epoch, Members: members, Online: a.connected, Messages: msgs,
		})
	}
	if !hasPublic {
		convs = append(convs, Conversation{
			Key: "group:public", ID: "public", Kind: "group",
			Name: "Public", Epoch: 1, Members: mergePublicMembers(nil), Online: a.connected,
		})
	}
	if a.status.Joined && a.status.Network != "" && !hasNetGroup {
		convs = append(convs, Conversation{
			Key: "group:" + a.status.Network, ID: a.status.Network, Kind: "group",
			Name: a.status.Network, Epoch: 1, Online: a.connected,
		})
	}
	for _, c := range dmMap {
		sort.Slice(c.Messages, func(i, j int) bool { return c.Messages[i].SentAt < c.Messages[j].SentAt })
		convs = append(convs, *c)
	}
	convRank := func(c Conversation) int {
		if c.Kind == "group" && c.ID == "public" {
			return 0
		}
		if c.Kind == "group" {
			return 1
		}
		return 2
	}
	sort.Slice(convs, func(i, j int) bool {
		ri, rj := convRank(convs[i]), convRank(convs[j])
		if ri != rj {
			return ri < rj
		}
		var ti, tj int64
		if len(convs[i].Messages) > 0 {
			ti = convs[i].Messages[len(convs[i].Messages)-1].SentAt
		}
		if len(convs[j].Messages) > 0 {
			tj = convs[j].Messages[len(convs[j].Messages)-1].SentAt
		}
		if ti != tj {
			return ti > tj
		}
		return convs[i].Name < convs[j].Name
	})
	a.convs = convs
	if prevKey != "" {
		for i, c := range a.convs {
			if c.Key == prevKey {
				a.selIdx["chat"] = i
				return
			}
		}
	}
	if a.selIdx["chat"] >= len(a.convs) {
		a.selIdx["chat"] = 0
	}
}

func (a *App) activeConv() *Conversation {
	sel := a.selectedIndex("chat")
	if sel >= 0 && sel < len(a.convs) {
		return &a.convs[sel]
	}
	return nil
}

func (a *App) allSlashCommands() []SlashCmd {
	cmds := []SlashCmd{
		{Name: "/help", Usage: "/help", Desc: func(m Messages) string { return m.CmdDescHelp }},
		{Name: "/lang", Usage: "/lang [zh|en]", Desc: func(m Messages) string { return m.CmdDescLang }},
		{Name: "/refresh", Usage: "/refresh", Desc: func(m Messages) string { return m.CmdDescRefresh }},
		{Name: "/quit", Usage: "/quit", Desc: func(m Messages) string { return m.CmdDescQuit }},
	}
	seen := map[string]bool{"/help": true, "/lang": true, "/refresh": true, "/quit": true}
	for _, mod := range a.registry.All() {
		sn := mod.SlashName()
		if sn != "" && !seen[sn] {
			seen[sn] = true
			modCopy := mod
			cmds = append(cmds, SlashCmd{Name: sn, Usage: sn, Desc: func(m Messages) string { return modCopy.Title(m) }})
		}
		for _, act := range mod.Actions(a) {
			if act.Slash != "" && !seen[act.Slash] {
				seen[act.Slash] = true
				actCopy := act
				cmds = append(cmds, SlashCmd{Name: actCopy.Slash, Usage: actCopy.Usage, Desc: actCopy.Desc})
			}
		}
	}
	return cmds
}

func (a *App) matchingCommands() []SlashCmd {
	txt := string(a.input)
	if !strings.HasPrefix(txt, "/") || strings.ContainsRune(txt, ' ') {
		return nil
	}
	prefix := strings.ToLower(txt)
	var out []SlashCmd
	for _, c := range a.allSlashCommands() {
		if strings.HasPrefix(c.Name, prefix) {
			out = append(out, c)
		}
	}
	return out
}

func (a *App) openPalette() {
	m := a.lang.Catalog()
	mod := a.activeModule()
	var acts []Action
	if mod != nil {
		acts = append(acts, mod.Actions(a)...)
	}
	acts = append(acts,
		Action{
			ID: "global.lang", Label: func(m Messages) string { return m.ActSwitchLang },
			Desc: func(m Messages) string { return m.CmdDescLang },
			Run: func(_ context.Context, app *App, _ map[string]string) error {
				app.switchLang(app.lang.Toggle())
				return nil
			},
		},
		Action{
			ID: "global.mouse", Label: func(m Messages) string { return m.ActToggleMouse },
			Desc: func(m Messages) string { return m.ActToggleMouse },
			Run: func(_ context.Context, app *App, _ map[string]string) error {
				app.toggleMouse()
				return nil
			},
		},
		Action{
			ID: "global.refresh", Label: func(m Messages) string { return m.ActRefresh },
			Desc: func(m Messages) string { return m.CmdDescRefresh },
			Run: func(ctx context.Context, app *App, _ map[string]string) error {
				app.Refresh(ctx)
				app.setToast(app.lang.Catalog().Refreshed, false)
				return nil
			},
		},
		Action{
			ID: "global.help", Label: func(m Messages) string { return m.HelpTitle },
			Desc: func(m Messages) string { return m.CmdDescHelp },
			Run:  func(_ context.Context, app *App, _ map[string]string) error { app.showHelp = true; return nil },
		},
	)
	title := m.PaletteTitle
	if mod != nil {
		title += " · " + mod.Title(m)
	}
	a.palette = &paletteState{title: title, actions: acts}
}

func (a *App) triggerAction(ctx context.Context, act Action) {
	m := a.lang.Catalog()
	if len(act.Fields) > 0 {
		a.form = newModalForm(act.Label(m), act)
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if err := act.Run(cctx, a, map[string]string{}); err != nil {
		a.setToast(m.ErrPrefix+err.Error(), true)
	}
}

func (a *App) submitForm(ctx context.Context) {
	f := a.form
	if f == nil {
		return
	}
	m := a.lang.Catalog()
	vals := f.valueMap()
	for i, field := range f.fields {
		if field.Required && vals[field.Key] == "" {
			f.focused = i
			f.errMsg = m.FieldRequired + field.Label(m)
			return
		}
	}
	act := f.action
	a.form = nil
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if err := act.Run(cctx, a, vals); err != nil {
		a.setToast(m.ErrPrefix+err.Error(), true)
	}
}

func (a *App) handleMouse(ctx context.Context, ev KeyEvent) {
	switch ev.Kind {
	case KeyMouseLeft:
		// Check hit zones in reverse order so topmost elements win.
		for i := len(a.hits) - 1; i >= 0; i-- {
			hz := a.hits[i]
			if ev.Y == hz.row && ev.X >= hz.x1 && ev.X <= hz.x2 {
				hz.onHit(ctx)
				return
			}
		}
		// Clicking outside overlays dismisses help or palette.
		if a.showHelp {
			a.showHelp = false
		} else if a.palette != nil {
			a.palette = nil
		}
	case KeyMouseWheelUp, KeyMouseWheelDown:
		delta := 1
		if ev.Kind == KeyMouseWheelUp {
			delta = -1
		}
		if a.form != nil || a.showHelp {
			return
		}
		if a.groupMgr != nil {
			a.groupMgr.scroll = max(0, a.groupMgr.scroll+delta)
			return
		}
		if a.palette != nil {
			a.palette.sel = moveIndex(a.palette.sel, delta, len(a.palette.actions))
			return
		}
		if a.onSettingsSub("account") {
			a.accountScroll = max(0, a.accountScroll+3*delta)
			return
		}
		if a.onModule("chat") {
			if ev.X <= a.chatSidebarWidth()+1 {
				a.chatFocus = chatConversations
				a.moveConversation(delta)
			} else {
				a.chatFocus = chatContent
				switch a.groupTab {
				case 1:
					old := a.driveSel
					a.driveSel = moveIndex(a.driveSel, delta, len(activeDriveFiles(a)))
					if a.driveSel != old {
						a.deleteConfirmID = ""
					}
				case 2:
					if rm := activeVoiceRoom(a); rm != nil {
						a.voiceSel = moveIndex(a.voiceSel, delta, len(rm.Participants))
					}
				default:
					a.scrollChat(3 * delta)
				}
			}
			return
		}
		if mod := a.activeModule(); mod != nil && mod.ItemCount(a) > 0 {
			a.selIdx[mod.ID()] = moveIndex(a.selIdx[mod.ID()], delta, mod.ItemCount(a))
		}

	}
}

// HandleKey processes one normalized keyboard or mouse event.
func (a *App) HandleKey(ctx context.Context, ev KeyEvent) {
	if ev.Kind == KeyMouseLeft || ev.Kind == KeyMouseWheelUp || ev.Kind == KeyMouseWheelDown {
		a.handleMouse(ctx, ev)
		return
	}
	if ev.Kind == KeyCtrlC {
		a.quit = true
		return
	}
	if a.form != nil {
		a.handleFormKey(ctx, ev)
		return
	}
	if a.groupMgr != nil {
		a.handleGroupMgrKey(ctx, ev)
		return
	}
	if a.palette != nil {
		a.handlePaletteKey(ctx, ev)
		return
	}
	if a.showHelp {
		if ev.Kind == KeyEsc || ev.Kind == KeyEnter {
			a.showHelp = false
		}
		return
	}

	mod := a.activeModule()
	isChat := mod != nil && mod.ID() == "chat"
	matches := a.matchingCommands()
	if !isChat && len(a.input) == 0 {
		if a.layer == layerTopBar {
			a.handleTopBarKey(ctx, ev, false)
			return
		}
		if a.layer == layerActionBar {
			acts := a.visibleBarActions(mod)
			switch ev.Kind {
			case KeyLeft, KeyRight:
				delta := 1
				if ev.Kind == KeyLeft {
					delta = -1
				}
				if len(acts) > 0 {
					a.actSel = moveIndex(a.actSel, delta, len(acts))
				}
				return
			case KeyUp, KeyEsc:
				a.layer = layerBody
				return
			case KeyEnter:
				if len(acts) > 0 {
					idx := moveIndex(a.actSel, 0, len(acts))
					a.triggerAction(ctx, acts[idx])
				}
				return
			case KeyDown:
				return
			}
		}
	}
	if mod != nil && mod.ID() == "settings" && len(a.input) == 0 && a.handleSettingsNavigation(ctx, ev) {
		return
	}
	if a.onSettingsSub("account") && len(a.input) == 0 && a.handleAccountNavigation(ctx, ev) {
		return
	}
	if isChat && len(matches) == 0 && a.handleChatNavigation(ctx, ev) {
		return
	}

	switch ev.Kind {
	case KeyEsc:
		if len(a.input) > 0 {
			a.input = nil
			a.cursor = 0
			a.cmdSel = 0
		}
	case KeyCtrlV:
		a.handlePaste(ctx)
		return
	case KeyCtrlU:
		a.input = nil
		a.cursor = 0
		a.cmdSel = 0
	case KeyCtrlW:
		a.deleteWordBeforeCursor()
	case KeyTab:
		if len(matches) > 0 {
			if a.cmdSel >= len(matches) {
				a.cmdSel = 0
			}
			a.input = []rune(matches[a.cmdSel].Name + " ")
			a.cursor = len(a.input)
			a.cmdSel = 0
		} else if a.registry.Count() > 0 {
			a.active = (a.active + 1) % a.registry.Count()
			a.actSel = 0
		}
	case KeyShiftTab:
		if n := a.registry.Count(); n > 0 {
			a.active = (a.active + n - 1) % n
			a.actSel = 0
		}
	case KeyUp:
		if len(matches) > 0 {
			a.cmdSel = (a.cmdSel + len(matches) - 1) % len(matches)
		} else if mod != nil {
			cnt := mod.ItemCount(a)
			if cnt == 0 || a.selectedIndex(mod.ID()) == 0 {
				a.layer = layerTopBar
				a.topSel = a.active
			} else {
				a.selIdx[mod.ID()] = moveIndex(a.selIdx[mod.ID()], -1, cnt)
			}
		}
	case KeyDown:
		if len(matches) > 0 {
			a.cmdSel = (a.cmdSel + 1) % len(matches)
		} else if mod != nil {
			cnt := mod.ItemCount(a)
			if cnt == 0 || a.selectedIndex(mod.ID()) >= cnt-1 {
				if acts := a.visibleBarActions(mod); len(acts) > 0 {
					a.layer = layerActionBar
					a.actSel = moveIndex(a.actSel, 0, len(acts))
					return
				}
			}
			if cnt > 0 {
				a.selIdx[mod.ID()] = moveIndex(a.selIdx[mod.ID()], 1, cnt)
			}
		}
	case KeyPgUp:
		a.msgScroll += 5
	case KeyPgDn:
		if a.msgScroll >= 5 {
			a.msgScroll -= 5
		} else {
			a.msgScroll = 0
		}
	case KeyLeft:
		if len(a.input) == 0 {
			if n := a.registry.Count(); n > 0 {
				a.active = (a.active + n - 1) % n
				a.actSel = 0
			}
		} else if a.cursor > 0 {
			a.cursor--
		}
	case KeyRight:
		if len(a.input) == 0 {
			if n := a.registry.Count(); n > 0 {
				a.active = (a.active + 1) % n
				a.actSel = 0
			}
		} else if a.cursor < len(a.input) {
			a.cursor++
		}
	case KeyHome:
		a.cursor = 0
	case KeyEnd:
		a.cursor = len(a.input)
	case KeyBackspace:
		if a.cursor > 0 {
			a.input = append(a.input[:a.cursor-1], a.input[a.cursor:]...)
			a.cursor--
			a.cmdSel = 0
		}
	case KeyDelete:
		if a.cursor < len(a.input) {
			a.input = append(a.input[:a.cursor], a.input[a.cursor+1:]...)
			a.cmdSel = 0
		}
	case KeyEnter:
		if len(matches) > 0 && len(a.input) > 0 {
			if a.cmdSel >= len(matches) {
				a.cmdSel = 0
			}
			chosen := matches[a.cmdSel].Name
			a.input = nil
			a.cursor = 0
			a.cmdSel = 0
			a.execSlash(ctx, chosen)
			return
		}
		line := strings.TrimSpace(string(a.input))
		a.input = nil
		a.cursor = 0
		a.cmdSel = 0
		if line == "" {
			if mod != nil && mod.ID() == "network" {
				if nm, ok := mod.(*networkModule); ok {
					acts := nm.menuActions(a)
					if len(acts) > 0 {
						idx := a.selectedIndex("network")
						if idx < 0 || idx >= len(acts) {
							idx = 0
						}
						a.triggerAction(ctx, acts[idx])
						return
					}
				}
			}
			if mod != nil {
				if acts := a.visibleBarActions(mod); len(acts) > 0 {
					if mod.ItemCount(a) == 0 {
						idx := moveIndex(a.actSel, 0, len(acts))
						a.triggerAction(ctx, acts[idx])
					} else {
						a.layer = layerActionBar
						a.actSel = moveIndex(a.actSel, 0, len(acts))
					}
					return
				}
			}
			return
		}
		if strings.HasPrefix(line, "/") {
			a.execSlash(ctx, line)
		} else if isChat && a.groupTab == 0 {
			a.sendChatText(ctx, line)
		} else {
			a.setToast(a.lang.Catalog().UnknownCmd, true)
		}
	case KeyRune:
		// Only accept typed characters in chat compose or when entering a slash command.
		if len(a.input) == 0 && ev.Rune != '/' {
			if !isChat || a.groupTab != 0 || (a.chatFocus != chatCompose && a.chatFocus != chatContent) {
				return
			}
		}
		if isChat && a.groupTab == 0 {
			a.chatFocus = chatCompose
		}
		a.input = append(a.input, 0)
		copy(a.input[a.cursor+1:], a.input[a.cursor:])
		a.input[a.cursor] = ev.Rune
		a.cursor++
		a.cmdSel = 0
	}
}

func (a *App) handlePaletteKey(ctx context.Context, ev KeyEvent) {
	p := a.palette
	switch ev.Kind {
	case KeyEsc:
		a.palette = nil
	case KeyUp:
		if len(p.actions) > 0 {
			p.sel = (p.sel + len(p.actions) - 1) % len(p.actions)
		}
	case KeyDown:
		if len(p.actions) > 0 {
			p.sel = (p.sel + 1) % len(p.actions)
		}
	case KeyEnter:
		if p.sel >= 0 && p.sel < len(p.actions) {
			act := p.actions[p.sel]
			a.palette = nil
			a.triggerAction(ctx, act)
		}
	case KeyRune:
		if ev.Rune == 'q' {
			a.palette = nil
		}
	}
}

func (a *App) handleFormKey(ctx context.Context, ev KeyEvent) {
	f := a.form
	switch ev.Kind {
	case KeyEsc:
		a.form = nil
	case KeyTab, KeyDown:
		f.focused = (f.focused + 1) % len(f.fields)
		f.errMsg = ""
	case KeyShiftTab, KeyUp:
		f.focused = (f.focused + len(f.fields) - 1) % len(f.fields)
		f.errMsg = ""
	case KeyBackspace:
		cur := f.values[f.focused]
		if len(cur) > 0 {
			f.values[f.focused] = cur[:len(cur)-1]
		}
	case KeyCtrlV:
		a.handlePaste(ctx)
		return
	case KeyCtrlU:
		f.values[f.focused] = nil
	case KeyEnter:
		if f.focused < len(f.fields)-1 {
			f.focused++
			return
		}
		a.submitForm(ctx)
	case KeyRune:
		f.values[f.focused] = append(f.values[f.focused], ev.Rune)
		f.errMsg = ""
	}
}

func (a *App) deleteWordBeforeCursor() {
	if a.cursor == 0 {
		return
	}
	i := a.cursor
	for i > 0 && a.input[i-1] == ' ' {
		i--
	}
	for i > 0 && a.input[i-1] != ' ' {
		i--
	}
	a.input = append(a.input[:i], a.input[a.cursor:]...)
	a.cursor = i
}

func (a *App) switchLang(l Lang) {
	a.lang = l
	saveLang(l)
	a.setToast(a.lang.Catalog().LangSwitched, false)
}

func (a *App) toggleMouse() {
	a.mouseOn = !a.mouseOn
	if a.ts != nil {
		_ = a.ts.setMouseEnabled(a.mouseOn)
	}
	if a.mouseOn {
		_, _ = io.WriteString(a.out, ansiMouseOn)
	} else {
		_, _ = io.WriteString(a.out, ansiMouseOff)
	}
}

func (a *App) copyText(text string) {
	m := a.lang.Catalog()
	text = strings.TrimSpace(text)
	if text == "" {
		a.setToast(m.NothingToCopy, true)
		return
	}
	if err := copyToClipboard(a.out, text); err != nil {
		a.setToast(m.ErrPrefix+err.Error(), true)
		return
	}
	a.setToast(fmt.Sprintf(m.CopiedFmt, truncate(strings.ReplaceAll(text, "\n", " "), 36)), false)
}

func (a *App) sendChatText(ctx context.Context, text string) {
	m := a.lang.Catalog()
	c := a.activeConv()
	if c == nil {
		a.setToast(m.NoConversations, true)
		return
	}
	if c.Kind == "group" {
		if a.client == nil {
			a.setToast(m.ErrPrefix+"client unavailable", true)
			return
		}
		cctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		defer cancel()
		if err := a.client.SendGroupMessage(cctx, c.ID, text); err != nil {
			a.setToast(m.ErrPrefix+err.Error(), true)
			return
		}
		a.refreshIM(cctx)
		a.msgScroll = 0
		a.setToast(pickStr(m, "群消息已发送", "Group message sent"), false)
		return
	}
	if !c.Online {
		a.setToast(m.DMNotReady, true)
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	if err := a.client.SendOfflineDM(cctx, c.ID, text); err != nil {
		a.setToast(m.ErrPrefix+err.Error(), true)
		return
	}
	msg := IMMessage{PeerID: c.ID, From: a.imState.Self, Text: text, SentAt: time.Now().Unix(), Deposited: true}
	a.sentLocal[c.ID] = append(a.sentLocal[c.ID], msg)
	a.rebuildConversations()
	a.msgScroll = 0
	a.setToast(m.MsgSent, false)
}

func (a *App) execSlash(ctx context.Context, line string) {
	m := a.lang.Catalog()
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return
	}
	cmd := strings.ToLower(fields[0])
	args := fields[1:]

	switch cmd {
	case "/help", "/h":
		a.showHelp = !a.showHelp
		return
	case "/quit", "/exit", "/q":
		a.quit = true
		return
	case "/lang":
		if len(args) == 0 {
			a.switchLang(a.lang.Toggle())
			return
		}
		if l, ok := ParseLang(args[0]); ok {
			a.switchLang(l)
		} else {
			a.setToast("Usage: /lang zh | /lang en", true)
		}
		return
	case "/refresh":
		a.Refresh(ctx)
		a.setToast(m.Refreshed, false)
		return
	case "/mouse", "/select":
		a.toggleMouse()
		return
	}

	switch cmd {
	case "/overview":
		cmd = "/net"
	case "/groups", "/msg":
		a.groupTab = 0
		cmd = "/chat"
	case "/drive":
		a.groupTab = 1
		cmd = "/chat"
	case "/voice":
		a.groupTab = 2
		cmd = "/chat"
	case "/image":
		cmd = "/img"
	}
	for i, mod := range a.registry.All() {
		if strings.EqualFold(mod.SlashName(), cmd) {
			a.active = i
			a.actSel = 0
			return
		}
	}

	for i, mod := range a.registry.All() {
		for _, act := range mod.Actions(a) {
			if strings.EqualFold(act.Slash, cmd) {
				a.active = i
				if len(act.Fields) == 0 || len(args) == 0 {
					a.triggerAction(ctx, act)
					return
				}
				vals := map[string]string{}
				for idx, f := range act.Fields {
					if idx < len(args) {
						if idx == len(act.Fields)-1 {
							vals[f.Key] = strings.Join(args[idx:], " ")
						} else {
							vals[f.Key] = args[idx]
						}
					}
				}
				cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
				defer cancel()
				if err := act.Run(cctx, a, vals); err != nil {
					a.setToast(m.ErrPrefix+err.Error(), true)
				}
				return
			}
		}
	}
	a.setToast(m.UnknownCmd, true)
}

// Render draws the entire TUI frame and rebuilds exact mouse click hit-zones.
func (a *App) Render() {
	var buf bytes.Buffer
	w, h := a.width, a.height
	if w < 40 {
		w = 40
	}
	if h < 12 {
		h = 12
	}
	m := a.lang.Catalog()
	a.hits = a.hits[:0]

	buf.WriteString(ansiSyncStart)
	buf.WriteString(ansiHome)

	// Row 1: Top bar (clickable tabs + status refresh + language switch)
	a.renderTopBar(&buf, w, m)
	overlay := a.form != nil || a.groupMgr != nil || a.palette != nil || a.showHelp
	if overlay {
		a.hits = a.hits[:0]
	}

	// Row 2: Divider
	buf.WriteString(ansiMuted + strings.Repeat("─", w) + ansiReset + ansiClearLine + "\r\n")

	mod := a.activeModule()
	isChat := mod != nil && mod.ID() == "chat"
	hideBottomInput := isChat && a.groupTab == 0 && !overlay
	barActs := a.visibleBarActions(mod)
	hideBar := !overlay && len(barActs) == 0 && hideBottomInput

	matches := a.matchingCommands()
	popupH := len(matches)
	if overlay {
		popupH = 0
	} else if popupH > 6 {
		popupH = 6
	}
	// Layout rows: topBar(1) + topDivider(1) + body + popup + optional actionBar(1) + optional bottomInput(2) + footer(1)
	chromeH := 3 + popupH // topBar + topDivider + footer + popup
	if !hideBar {
		chromeH++ // actionBar row
	}
	if !hideBottomInput {
		chromeH += 2 // divider + bottom ❯ input row
	}
	bodyH := h - chromeH
	if bodyH < 3 {
		bodyH = 3
		popupH = 0
	}

	var bodyLines []string
	switch {
	case a.form != nil:
		bodyLines = a.buildFormLines(w, bodyH, m)
	case a.groupMgr != nil:
		bodyLines = a.buildGroupMgrLines(w, bodyH, m)
	case a.palette != nil:
		bodyLines = a.buildPaletteLines(w, bodyH, m)
	case a.showHelp:
		bodyLines = a.buildHelpLines(w, bodyH, m)
	default:
		if mod != nil {
			bodyLines = mod.Render(a, w, bodyH)
		}
	}
	for i := 0; i < bodyH; i++ {
		if i < len(bodyLines) {
			buf.WriteString(bodyLines[i])
		}
		buf.WriteString(ansiReset + ansiClearLine + "\r\n")
	}

	// Clickable slash-command autocomplete popup
	popupStartRow := 3 + bodyH
	if popupH > 0 {
		start := 0
		if a.cmdSel >= popupH {
			start = a.cmdSel - popupH + 1
		}
		for i := 0; i < popupH; i++ {
			idx := start + i
			c := matches[idx]
			cmdName := c.Name
			a.addHit(popupStartRow+i, 1, w, func(ctx context.Context) {
				a.input = nil
				a.cursor = 0
				a.cmdSel = 0
				a.execSlash(ctx, cmdName)
			})
			prefix, style := "  ", ansiMuted
			if idx == a.cmdSel {
				prefix, style = "▸ ", ansiSelBg
			}
			line := fmt.Sprintf("%s%-14s %s", prefix, c.Name, c.Desc(m))
			buf.WriteString(style + padRight(line, w) + ansiReset + ansiClearLine + "\r\n")
		}
	}

	// Clickable Visual Action Bar
	if !hideBar {
		actionRow := 3 + bodyH + popupH
		if overlay {
			buf.WriteString(ansiClearLine + "\r\n")
		} else {
			a.renderActionBar(&buf, actionRow, w, m)
		}
	}

	// Pi-style bottom input prompt (hidden in Group Messages view, which already has its own single compose box).
	if !hideBottomInput {
		buf.WriteString(ansiMuted + strings.Repeat("─", w) + ansiReset + ansiClearLine + "\r\n")
		prompt := "❯ "
		inputStr := string(a.input)
		promptStyle := ansiAccent + ansiBold
		if isChat && a.chatFocus != chatCompose {
			promptStyle = ansiMuted
		}
		if inputStr == "" {
			ph := m.CmdPlaceholder
			buf.WriteString(promptStyle + prompt + ansiReset + ansiMuted + truncate(ph, w-3) + ansiReset + ansiClearLine + "\r\n")
		} else {
			buf.WriteString(promptStyle + prompt + ansiReset + truncate(inputStr, w-3) + ansiClearLine + "\r\n")
		}
	}

	// Footer status bar
	footer := m.FooterDefault
	if isChat {
		footer = a.chatHint(m)
	} else if p, ok := mod.(footerHintProvider); ok {
		if hint := p.FooterHint(a, m); hint != "" {
			footer = hint
		}
	}
	footerStyle := ansiBarBg
	if a.toast != "" && time.Since(a.toastAt) < 4*time.Second {
		footer = a.toast
		if a.toastErr {
			footerStyle = ansiRed + ansiBold
		} else {
			footerStyle = ansiGreen
		}
	} else if !a.connected && !isChat && !a.onSettingsSub("account") {
		footer = m.DisconnectedHint
		footerStyle = ansiYellow
	}
	buf.WriteString(footerStyle + padRight(" "+footer, w) + ansiReset + ansiClearLine)

	if !hideBottomInput {
		cursorCol := 3 + displayWidth(string(a.input[:a.cursor]))
		if cursorCol > w {
			cursorCol = w
		}
		fmt.Fprintf(&buf, "\x1b[%d;%dH", h-1, cursorCol)
	}
	buf.WriteString(ansiSyncEnd)

	_, _ = a.out.Write(buf.Bytes())
}

func (a *App) renderTopBar(buf *bytes.Buffer, w int, m Messages) {
	var left strings.Builder
	brand := " " + m.AppTitle + " "
	left.WriteString(ansiBold + ansiAccent + brand + ansiReset)
	col := 1 + displayWidth(brand)

	mods := a.registry.All()
	modCount := len(mods)
	topFocused := a.layer == layerTopBar || (a.onModule("chat") && a.chatFocus == chatTopBar)
	tabLabel := func(i int) string {
		if topFocused && a.topSel == i {
			return "▸" + mods[i].Title(m) + " "
		}
		return " " + mods[i].Title(m) + " "
	}
	tabWidth := func(i int) int {
		return displayWidth(tabLabel(i))
	}
	start := 0
	for total, i := col-1, 0; i <= a.active && i < modCount; i++ {
		total += tabWidth(i)
		for total > w && start < i {
			total -= tabWidth(start)
			start++
		}
	}
	for i := start; i < modCount; i++ {
		idx := i
		label := tabLabel(i)
		lw := displayWidth(label)
		if col+lw-1 > w {
			break
		}
		a.addHit(1, col, col+lw-1, func(_ context.Context) {
			a.active = idx
			a.topSel = idx
			a.actSel = 0
			a.layer = layerBody
			if a.onModule("chat") {
				a.chatFocus = chatConversations
			}
		})
		style := ansiMuted
		if i == a.active || (topFocused && a.topSel == i) {
			style = ansiAccentBg
		}
		left.WriteString(style + label + ansiReset)
		col += lw
	}

	stateWord := "○ " + m.Offline
	stateColor := ansiRed
	if a.connected {
		stateWord = "● " + m.Online
		stateColor = ansiGreen
	}
	mouseWord := m.MouseOnBadge
	mouseColor := ansiMuted
	if !a.mouseOn {
		mouseWord = m.MouseOffBadge
		mouseColor = ansiYellow
	}
	langWord := m.LangBadge
	helpWord := pickStr(m, "帮助", "Help")

	type rightItem struct {
		text  string
		color string
		idx   int
		fn    func(context.Context)
	}
	items := []rightItem{
		{stateWord, stateColor, modCount, func(ctx context.Context) {
			a.Refresh(ctx)
			a.setToast(a.lang.Catalog().Refreshed, false)
		}},
		{mouseWord, mouseColor, modCount + 1, func(_ context.Context) { a.toggleMouse() }},
		{langWord, ansiAccent, modCount + 2, func(_ context.Context) { a.switchLang(a.lang.Toggle()) }},
		{helpWord, ansiMuted, modCount + 3, func(_ context.Context) { a.showHelp = true }},
	}

	var rightPlain strings.Builder
	var rightStyled strings.Builder
	rightPlain.WriteString(" ")
	rightStyled.WriteString(" ")
	for i, it := range items {
		if i > 0 {
			rightPlain.WriteString(" │ ")
			rightStyled.WriteString(" │ ")
		}
		lbl := it.text
		if topFocused && a.topSel == it.idx {
			lbl = "▸" + it.text
			rightPlain.WriteString(lbl)
			rightStyled.WriteString(ansiAccentBg + lbl + ansiReset)
		} else {
			rightPlain.WriteString(lbl)
			rightStyled.WriteString(it.color + lbl + ansiReset)
		}
	}
	rightPlain.WriteString(" ")
	rightStyled.WriteString(" ")

	lw := col - 1
	rw := displayWidth(rightPlain.String())
	gap := w - lw - rw
	if gap < 1 {
		buf.WriteString(left.String() + ansiClearLine + "\r\n")
		return
	}
	curX := col + gap + 1
	for i, it := range items {
		lbl := it.text
		if topFocused && a.topSel == it.idx {
			lbl = "▸" + it.text
		}
		iw := displayWidth(lbl)
		fn := it.fn
		a.addHit(1, curX, curX+iw-1, fn)
		curX += iw
		if i < len(items)-1 {
			curX += 3 // " │ "
		}
	}

	buf.WriteString(left.String() + strings.Repeat(" ", gap) + rightStyled.String() + ansiClearLine + "\r\n")
}

func (a *App) renderActionBar(buf *bytes.Buffer, row, w int, m Messages) {
	var b strings.Builder
	b.WriteString(" ")
	col := 2

	if mod := a.activeModule(); mod != nil {
		isChat := mod.ID() == "chat"
		barFocused := (!isChat && a.layer == layerActionBar) || (isChat && a.chatFocus == chatActionBar)
		acts := a.visibleBarActions(mod)
		if a.actSel >= len(acts) {
			a.actSel = 0
		}
		for i, act := range acts {
			actCopy := act
			actIdx := i
			lbl := " " + act.Label(m) + " "
			if barFocused && i == a.actSel {
				lbl = " ▸ " + act.Label(m) + " "
			}
			pw := displayWidth(lbl)
			if col+pw > w {
				break
			}
			a.addHit(row, col, col+pw-1, func(ctx context.Context) {
				a.actSel = actIdx
				if isChat {
					a.chatFocus = chatActionBar
				} else {
					a.layer = layerActionBar
				}
				a.triggerAction(ctx, actCopy)
			})
			if barFocused && i == a.actSel {
				b.WriteString(ansiAccentBg + lbl + ansiReset + " ")
			} else {
				b.WriteString(ansiKeyBadge + lbl + ansiReset + " ")
			}
			col += pw + 1
		}
	}
	buf.WriteString(b.String() + ansiClearLine + "\r\n")
}

func (a *App) visibleBarActions(mod Module) []Action {
	if mod == nil {
		return nil
	}
	if p, ok := mod.(barActionsProvider); ok {
		return p.BarActions(a)
	}
	var out []Action
	for _, act := range mod.Actions(a) {
		if act.Key != 0 {
			out = append(out, act)
		}
	}
	return out
}

func (a *App) buildPaletteLines(w, h int, m Messages) []string {
	p := a.palette
	boxW := 56
	if w-6 < boxW {
		boxW = w - 6
	}
	leftPad := maxInt(2, (w-boxW)/2)
	padL := strings.Repeat(" ", leftPad)
	lines := []string{
		"",
		padL + ansiAccent + "┌─ " + truncate(p.title, boxW-6) + " " + strings.Repeat("─", maxInt(0, boxW-5-displayWidth(truncate(p.title, boxW-6)))) + "┐" + ansiReset,
	}
	rows := max(1, h-5)
	start := viewportStart(p.sel, rows, len(p.actions))
	for i := start; i < min(start+rows, len(p.actions)); i++ {
		act := p.actions[i]
		actCopy := act
		a.addBodyHit(len(lines), leftPad+1, leftPad+boxW, func(ctx context.Context) {
			a.palette = nil
			a.triggerAction(ctx, actCopy)
		})
		prefix, style := "  ", ""
		if i == p.sel {
			prefix, style = "▸ ", ansiSelBg
		}
		content := padRight(prefix+act.Label(m), boxW-2)
		lines = append(lines, padL+ansiAccent+"│"+ansiReset+style+content+ansiReset+ansiAccent+"│"+ansiReset)
	}
	lines = append(lines,
		padL+ansiAccent+"├"+strings.Repeat("─", boxW-2)+"┤"+ansiReset,
		padL+ansiAccent+"│"+ansiReset+ansiMuted+padRight(" "+m.PaletteHint, boxW-2)+ansiReset+ansiAccent+"│"+ansiReset,
		padL+ansiAccent+"└"+strings.Repeat("─", boxW-2)+"┘"+ansiReset,
	)
	return lines
}

func (a *App) buildFormLines(w, h int, m Messages) []string {
	f := a.form
	boxW := 60
	if w-6 < boxW {
		boxW = w - 6
	}
	leftPad := maxInt(2, (w-boxW)/2)
	padL := strings.Repeat(" ", leftPad)
	title := truncate(f.title, boxW-6)
	lines := []string{
		padL + ansiAccent + "┌─ " + title + " " + strings.Repeat("─", maxInt(0, boxW-5-displayWidth(title))) + "┐" + ansiReset,
	}
	rows := max(1, (h-4)/2)
	start := viewportStart(f.focused, rows, len(f.fields))
	for i := start; i < min(start+rows, len(f.fields)); i++ {
		field := f.fields[i]
		idx := i
		lbl := field.Label(m)
		if field.Required {
			lbl += " *"
		}
		lines = append(lines, padL+ansiAccent+"│"+ansiReset+ansiBold+padRight(" "+lbl, boxW-2)+ansiReset+ansiAccent+"│"+ansiReset)
		a.addBodyHit(len(lines), leftPad+2, leftPad+boxW-1, func(_ context.Context) {
			if a.form != nil {
				a.form.focused = idx
				a.form.errMsg = ""
			}
		})
		val := string(f.values[i])
		style := ansiMuted
		display := ""
		if val != "" {
			display = val
			style = ""
		} else if field.Placeholder != nil {
			display = field.Placeholder(m)
		}
		if i == f.focused {
			if val == "" && field.Placeholder != nil {
				ph := truncate(field.Placeholder(m), maxInt(4, boxW-8))
				inner := " ▌ " + ph
				lines = append(lines, padL+ansiAccent+"│"+ansiReset+" "+ansiSelBg+ansiMuted+padRight(inner, boxW-4)+ansiReset+" "+ansiAccent+"│"+ansiReset)
				continue
			}
			style = ansiSelBg
			display = val + "▌"
		}
		lines = append(lines, padL+ansiAccent+"│"+ansiReset+" "+style+padRight(" "+display, boxW-4)+ansiReset+" "+ansiAccent+"│"+ansiReset)
	}
	if f.errMsg != "" {
		lines = append(lines, padL+ansiAccent+"│"+ansiReset+ansiRed+padRight(" "+f.errMsg, boxW-2)+ansiReset+ansiAccent+"│"+ansiReset)
	}
	// Clickable Submit & Cancel buttons inside the form
	okBtn := pickStr(m, "[确认]", "[Submit]")
	cancelBtn := pickStr(m, "[取消]", "[Cancel]")
	btnRowIdx := len(lines)
	okX1 := leftPad + 3
	okX2 := okX1 + displayWidth(okBtn) - 1
	cancelX1 := okX2 + 3
	cancelX2 := cancelX1 + displayWidth(cancelBtn) - 1
	a.addBodyHit(btnRowIdx, okX1, okX2, func(ctx context.Context) { a.submitForm(ctx) })
	a.addBodyHit(btnRowIdx, cancelX1, cancelX2, func(_ context.Context) { a.form = nil })

	btnContent := " " + ansiAccentBg + okBtn + ansiReset + "  " + ansiKeyBadge + cancelBtn + ansiReset
	padAfter := maxInt(0, boxW-2-displayWidth(btnContent))
	lines = append(lines,
		padL+ansiAccent+"│"+ansiReset+btnContent+strings.Repeat(" ", padAfter)+ansiAccent+"│"+ansiReset,
		padL+ansiAccent+"└"+strings.Repeat("─", boxW-2)+"┘"+ansiReset,
	)
	return lines
}

func (a *App) buildHelpLines(w, _ int, m Messages) []string {
	mouseLine := pickStr(m,
		"    鼠标点击         点击顶部页签、会话、列表行、操作栏或弹窗按钮",
		"    Mouse Click      Click tabs, chats, rows, action bar, or modal buttons",
	)
	tabNames := m.TabNetwork + " / " + m.TabChat + " / " + m.TabLedger + " / " + m.TabPlugins + " / " + m.TabOps + " / " + pickStr(m, "账户", "Account")
	lines := []string{
		"",
		ansiBold + ansiAccent + "  " + m.HelpTitle + ansiReset + ansiMuted + "  (" + m.HelpClose + ")" + ansiReset,
		"",
		ansiBold + "  " + m.HelpKeysSection + ansiReset,
		mouseLine,
		"    ↑ / ↓            " + pickStr(m, "切换界面层级（顶栏 / 列表 / 操作栏）或滚动内容", "Move between layers (Top Bar / List / Actions) or scroll"),
		"    ← / →            " + pickStr(m, "在同一层切换页签、子页签或按钮", "Move across tabs, sub-tabs, or buttons in the same layer"),
		"    Enter / Esc      " + pickStr(m, "确认执行 / 返回上一层或关闭弹窗", "Confirm / return to previous layer or close overlay"),
		"    Ctrl+C           " + m.CmdDescQuit,
		"    " + pickStr(m, "页面", "Pages") + "            " + tabNames,
		"",
		ansiBold + "  " + m.HelpCmdsSection + ansiReset,
	}
	cmds := a.allSlashCommands()
	if w >= 76 {
		colW := (w - 6) / 2
		usageW := min(18, maxInt(12, colW/2-1))
		descW := maxInt(8, colW-usageW-1)
		formatCell := func(c SlashCmd) string {
			u := padRight(c.Usage, usageW)
			d := truncate(c.Desc(m), descW)
			return ansiAccent + u + ansiReset + " " + d + strings.Repeat(" ", maxInt(0, colW-displayWidth(u)-1-displayWidth(d)))
		}
		half := (len(cmds) + 1) / 2
		for i := 0; i < half; i++ {
			row := "    " + formatCell(cmds[i])
			if i+half < len(cmds) {
				row += "  " + formatCell(cmds[i+half])
			}
			lines = append(lines, row)
		}
		return lines
	}
	for _, c := range cmds {
		lines = append(lines, fmt.Sprintf("    %s%s%s  %s", ansiAccent, padRight(c.Usage, 24), ansiReset, c.Desc(m)))
	}
	return lines
}

func formatDay(ts int64, m Messages) string {
	t := time.Unix(ts, 0)
	now := time.Now()
	if t.Format("2006-01-02") == now.Format("2006-01-02") {
		return m.Today
	}
	if t.Format("2006-01-02") == now.AddDate(0, 0, -1).Format("2006-01-02") {
		return m.Yesterday
	}
	return t.Format("2006-01-02")
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
