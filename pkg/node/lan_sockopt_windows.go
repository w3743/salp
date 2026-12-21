//go:build windows

package node

import (
	"errors"
	"net"
	"syscall"
)

const (
	wsaeAccess    syscall.Errno = 10013
	wsaeAddrInUse syscall.Errno = 10048
)

func isPlatformAddrInUse(err error) bool {
	return errors.Is(err, wsaeAddrInUse)
}

func isPlatformPermissionError(err error) bool {
	return errors.Is(err, wsaeAccess)
}

func lanUDPListenConfig() net.ListenConfig {
	return net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			_ = c.Control(func(fd uintptr) {
				_ = syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
				_ = syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
			})
			return nil
		},
	}
}
