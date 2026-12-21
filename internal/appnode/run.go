package appnode

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/w3743/salp/internal/agentcli"
	"github.com/w3743/salp/internal/tui"
	"github.com/w3743/salp/pkg/desktop"
	"github.com/w3743/salp/pkg/node"
	"github.com/w3743/salp/pkg/selfinstall"
)

// ReleaseUpdateRoots may be set at build time to comma-separated public keys.
var ReleaseUpdateRoots string

func Run(mode string, args []string, embedded string) int {
	f := flag.NewFlagSet("salp "+mode, flag.ContinueOnError)
	config := f.String("config", "", "JSON node configuration")
	dir := f.String("data-dir", "", "data directory")
	role := f.String("role", "", "override network role")
	port := f.Int("api-port", 0, "override API port")
	listen := f.String("listen", "", "numeric loopback API address")
	roots := f.String("root-public-keys", "", "comma-separated base64url trusted roots")
	var autostart bool
	var api, token, lang string
	if mode == "desktop" {
		f.StringVar(&api, "api", "", "connect to an existing node API")
		f.StringVar(&token, "token", "", "optional API bearer token")
		f.StringVar(&lang, "lang", "", "terminal UI language: zh or en")
		f.BoolVar(&autostart, "autostart", false, "start quietly")
	}
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, "salp:", err)
		return 1
	}
	if err := f.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if f.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "unexpected node argument")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	runTUI := func(url string) error {
		c, err := tui.NewClient(url, token)
		if err != nil {
			return err
		}
		if _, err := c.Status(ctx); err != nil {
			return fmt.Errorf("connect to Salp node: %w", err)
		}
		return tui.NewApp(c, os.Stdout, tui.DetectLang(lang)).RunLoop(ctx)
	}
	if mode == "desktop" && !autostart && api == "" {
		selfinstall.EnsureInstalledBestEffort()
		api = strings.TrimSpace(os.Getenv("SALP_API"))
	}
	if api != "" {
		if autostart {
			return fail(fmt.Errorf("--api and --autostart cannot be used together"))
		}
		if err := runTUI(api); err != nil {
			return fail(err)
		}
		return 0
	}
	cfg, err := node.LoadConfig(*config)
	if err != nil {
		return fail(fmt.Errorf("config: %w", err))
	}
	cfg.Mode = mode
	cfg.RunningVersion = agentcli.Version
	if !cfg.DisableAutoApplyUpdate {
		cfg.AutoApplyUpdate = true
	}
	if len(cfg.UpdateRootPublicKeys) == 0 && ReleaseUpdateRoots != "" {
		cfg.UpdateRootPublicKeys = strings.Split(ReleaseUpdateRoots, ",")
	}
	if mode == "desktop" && *config == "" {
		cfg.DataDir = filepath.Join(filepath.Dir(cfg.DataDir), "desktop")
		cfg.Role = "leaf"
		cfg.AutoPublicFabric = true
	}
	if *dir != "" {
		cfg.DataDir = *dir
	}
	if *role != "" {
		cfg.Role = *role
	}
	if *port != 0 {
		cfg.APIPort = *port
		cfg.Listen = ""
	}
	if *listen != "" {
		cfg.Listen = *listen
	}
	if *roots != "" {
		cfg.RootPublicKeys = append(cfg.RootPublicKeys, strings.Split(*roots, ",")...)
	}
	if embedded != "" {
		raw, e := base64.RawURLEncoding.DecodeString(strings.TrimSpace(embedded))
		var doc struct {
			RootPublicKeys []string `json:"root_public_keys"`
		}
		if e != nil || json.Unmarshal(raw, &doc) != nil {
			return fail(fmt.Errorf("invalid embedded trust root"))
		}
		cfg.RootPublicKeys = append(cfg.RootPublicKeys, doc.RootPublicKeys...)
	}
	var ln net.Listener
	var instance desktop.Instance
	if mode == "desktop" {
		explicit := *listen != "" || *port != 0 || *config != ""
		addr := cfg.Listen
		if addr == "" {
			addr = fmt.Sprintf("127.0.0.1:%d", cfg.APIPort)
		}
		ln, instance, err = desktop.Prepare(cfg.DataDir, addr, !explicit)
		if err != nil {
			return fail(err)
		}
		if ln == nil {
			if !autostart {
				if err := runTUI(instance.URL()); err != nil {
					return fail(err)
				}
			}
			return 0
		}
		defer ln.Close()
		lock, err := desktop.LockProfile(cfg.DataDir)
		if err != nil {
			return fail(err)
		}
		defer lock.Close()
		dataAbs, err := filepath.Abs(cfg.DataDir)
		if err != nil {
			return fail(err)
		}
		cfg.DesktopStartupArgs = []string{"--data-dir", dataAbs}
		if *config != "" {
			abs, err := filepath.Abs(*config)
			if err != nil {
				return fail(err)
			}
			cfg.DesktopStartupArgs = append(cfg.DesktopStartupArgs, "--config", abs)
		}
		if *listen != "" || *port != 0 {
			cfg.DesktopStartupArgs = append(cfg.DesktopStartupArgs, "--listen", addr)
		}
		cfg.Listen = ln.Addr().String()
	}
	d, err := node.New(cfg)
	if err != nil {
		return fail(err)
	}
	if ln == nil {
		if err = d.Run(ctx); err != nil {
			return fail(err)
		}
		return 0
	}
	if err = instance.Save(cfg.DataDir); err != nil {
		_ = d.Close(context.Background())
		return fail(err)
	}
	if autostart {
		if err = d.RunListener(ctx, ln, instance.Wrap); err != nil {
			return fail(err)
		}
		return 0
	}
	if cleanupLog, logErr := desktop.RedirectLogToFile(cfg.DataDir); logErr == nil {
		defer cleanupLog()
	}
	done := make(chan error, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				desktop.LogRecoveredPanic("node", r)
				done <- fmt.Errorf("node panic: %v", r)
				stop()
			}
		}()
		done <- d.RunListener(ctx, ln, instance.Wrap)
		stop()
	}()
	var uiErr error
	func() {
		defer func() {
			if r := recover(); r != nil {
				desktop.LogRecoveredPanic("tui", r)
				uiErr = fmt.Errorf("tui panic: %v", r)
			}
		}()
		uiErr = runTUI(instance.URL())
	}()
	stop()
	if err := <-done; err != nil {
		return fail(err)
	}
	if uiErr != nil {
		return fail(uiErr)
	}
	return 0
}
