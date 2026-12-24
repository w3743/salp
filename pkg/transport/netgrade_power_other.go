//go:build !windows

package transport

// platformOnACPower returns nil off Windows: mains state is unknown and the
// grade falls back to its neutral default (SALP-L19).
func platformOnACPower() *bool { return nil }
