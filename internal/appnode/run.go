package appnode

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/w3743/salp/internal/agentcli"
	startup "github.com/w3743/salp/pkg/autostart"
	"github.com/w3743/salp/pkg/desktop"
	"github.com/w3743/salp/pkg/node"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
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
	var noBrowser, autostart bool
	if mode == "desktop" {
		f.BoolVar(&noBrowser, "no-browser", false, "do not launch browser")
		f.BoolVar(&autostart, "autostart", false, "start quietly")
	}
	fail := func(err error) int {
		if mode == "desktop" && !autostart {
			desktop.StartupError(err)
		} else {
			fmt.Fprintln(os.Stderr, "salp:", err)
		}
		return 1
	}
	if err := f.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		if mode == "desktop" && !autostart {
			desktop.StartupError(err)
		}
		return 2
	}
	if f.NArg() != 0 {
		if mode == "desktop" && !autostart {
			desktop.StartupError(fmt.Errorf("unexpected node argument"))
		}
		fmt.Fprintln(os.Stderr, "unexpected node argument")
		return 2
	}
	cfg, err := node.LoadConfig(*config)
	if err != nil {
		return fail(fmt.Errorf("config: %w", err))
	}
	cfg.Mode = mode
	cfg.RunningVersion = agentcli.Version
	if len(cfg.UpdateRootPublicKeys) == 0 && ReleaseUpdateRoots != "" {
		cfg.UpdateRootPublicKeys = strings.Split(ReleaseUpdateRoots, ",")
	}
	if mode == "desktop" && *config == "" {
		cfg.DataDir = filepath.Join(filepath.Dir(cfg.DataDir), "desktop")
		cfg.Role = "leaf"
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
			if !noBrowser && !autostart {
				if err = desktop.OpenURL(instance.URL()); err != nil {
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
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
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
	if !noBrowser && !autostart {
		if err = desktop.OpenURL(instance.URL()); err != nil {
			desktop.StartupError(fmt.Errorf("请手动打开控制台 %s：%w", instance.URL(), err))
		}
	}
	if exe, e := os.Executable(); e == nil {
		item := startup.Item{ExecPath: exe, Args: cfg.DesktopStartupArgs}
		done := make(chan struct{})
		defer func() {
			stop()
			timer := time.NewTimer(time.Second)
			defer timer.Stop()
			select {
			case <-done:
			case <-timer.C:
			}
		}()
		go func() {
			defer close(done)
			if e := desktop.RunTray(ctx, instance.URL(), item, stop); e != nil {
				fmt.Fprintln(os.Stderr, "salp: tray:", e)
			}
		}()
	}
	if err = d.RunListener(ctx, ln, instance.Wrap); err != nil {
		return fail(err)
	}
	return 0
}
