//go:build !windows

package easytier

import (
	"errors"
	"syscall"
)

func listenerOccupied(_ string, err error) bool { return errors.Is(err, syscall.EADDRINUSE) }
