//go:build linux || darwin

package autostart

import (
	"errors"
	"os"

	"github.com/w3743/salp/pkg/sealer"
)

func readEntry() (string, error) {
	p, err := entryPath()
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	return string(b), err
}
func writeEntry(raw string) error {
	p, err := entryPath()
	if err != nil {
		return err
	}
	return sealer.AtomicWriteFile(p, []byte(raw), 0600)
}
func removeEntry() error {
	p, err := entryPath()
	if err != nil {
		return err
	}
	if err = os.Remove(p); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
