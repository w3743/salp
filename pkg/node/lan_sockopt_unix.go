//go:build unix

package node

import (
	"net"
	"syscall"
)

func isPlatformAddrInUse(error) bool { return false }

func isPlatformPermissionError(error) bool { return false }

func lanUDPListenConfig() net.ListenConfig {
	return net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			_ = c.Control(func(fd uintptr) {
				_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
				_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
			})
			return nil
		},
	}
}
