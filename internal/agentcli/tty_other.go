//go:build !linux && !darwin && !windows

package agentcli

import "io"

func isTerminal(io.Writer) bool { return false }
