//go:build !linux && !darwin && !windows

package autostart

const backend = ""

func renderEntry(_ []string) string { return "" }
func readEntry() (string, error)    { return "", nil }
func writeEntry(_ string) error     { return nil }
func removeEntry() error            { return nil }
