//go:build !windows && !linux && !darwin && !freebsd && !openbsd && !netbsd

package tui

type termState struct{}

func enterRawMode() (*termState, error)         { return &termState{}, nil }
func (s *termState) setMouseEnabled(bool) error { return nil }
func (s *termState) restore()                   {}
func termSize() (int, int)                      { return 100, 30 }
