//go:build !windows

package desktop

import (
	"context"
	"github.com/w3743/salp/pkg/autostart"
)

func RunTray(context.Context, string, autostart.Item, func()) error { return nil }
