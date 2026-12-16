//go:build !windows && !linux && !darwin

package desktop

import (
	"errors"
	"os"
)

func lockFile(*os.File) error {
	return errors.New("desktop profile locks are not available on this platform")
}
