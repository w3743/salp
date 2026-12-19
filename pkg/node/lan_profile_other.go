//go:build !windows

package node

import (
	"context"
	"errors"
)

func desktopLANLinks(context.Context) ([]desktopLANLink, error) {
	return nil, errors.New("automatic LAN selection is unavailable on this platform")
}
