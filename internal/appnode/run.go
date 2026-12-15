package appnode

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/w3743/salp/pkg/node"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
)

func Run(mode string, args []string, embedded string) int {
	f := flag.NewFlagSet("salp "+mode, flag.ContinueOnError)
	config := f.String("config", "", "JSON node configuration")
	dir := f.String("data-dir", "", "data directory")
	role := f.String("role", "", "override network role")
	port := f.Int("api-port", 0, "override API port")
	listen := f.String("listen", "", "numeric loopback API address")
	roots := f.String("root-public-keys", "", "comma-separated base64url trusted roots")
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
	cfg, err := node.LoadConfig(*config)
	if err != nil {
		fmt.Fprintln(os.Stderr, "salp: config:", err)
		return 1
	}
	cfg.Mode = mode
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
			fmt.Fprintln(os.Stderr, "salp: invalid embedded trust root")
			return 1
		}
		cfg.RootPublicKeys = append(cfg.RootPublicKeys, doc.RootPublicKeys...)
	}
	d, err := node.New(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "salp: init:", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err = d.Run(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "salp:", err)
		return 1
	}
	return 0
}
