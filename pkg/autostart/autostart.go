// Package autostart manages a single, opt-in per-user Salp login item.
package autostart

import (
	"errors"
	"path/filepath"
	"strings"
)

type Info struct {
	Supported bool   `json:"supported"`
	Enabled   bool   `json:"enabled"`
	ExecPath  string `json:"exec_path,omitempty"`
	Backend   string `json:"backend,omitempty"`
}

type Item struct {
	ExecPath string
	Args     []string
}

// Status distinguishes an enabled item from an outdated entry for the same app.
func (i Item) Status() (Info, error) {
	want, err := i.command()
	info := Info{Supported: backend != "", ExecPath: i.ExecPath, Backend: backend}
	if !info.Supported {
		return info, nil
	}
	if err != nil {
		return info, err
	}
	found, err := readEntry()
	info.Enabled = err == nil && found == want
	return info, err
}

func (i Item) Set(enabled bool) (Info, error) {
	if backend == "" {
		return Info{}, errors.New("autostart is unavailable on this platform")
	}
	if !enabled {
		if err := removeEntry(); err != nil {
			return Info{}, err
		}
	} else {
		command, err := i.command()
		if err != nil {
			return Info{}, err
		}
		if err = writeEntry(command); err != nil {
			return Info{}, err
		}
	}
	return i.Status()
}

func (i Item) command() (string, error) {
	if !filepath.IsAbs(i.ExecPath) {
		return "", errors.New("autostart requires an absolute executable path")
	}
	args := append([]string{i.ExecPath, "desktop", "--autostart"}, i.Args...)
	for _, s := range args {
		if strings.ContainsAny(s, "\x00\n\r") {
			return "", errors.New("invalid login item path or argument")
		}
	}
	return renderEntry(args), nil
}
