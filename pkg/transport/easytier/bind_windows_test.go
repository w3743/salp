package easytier

import (
	"net/netip"
	"testing"
)

func TestTableHasListener(t *testing.T) {
	ep := netip.MustParseAddrPort("192.168.1.2:11010")
	for _, tc := range []struct {
		name   string
		change func([]byte)
		want   bool
	}{
		{"exact", func([]byte) {}, true},
		{"wildcard", func(b []byte) { clear(b[8:12]) }, true},
		{"other interface", func(b []byte) { b[11]++ }, false},
		{"other port", func(b []byte) { b[13]++ }, false},
		{"established", func(b []byte) { b[4] = 5 }, false},
		{"invalid count", func(b []byte) { b[0] = 2 }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := make([]byte, 24)
			copy(b, []byte{1, 0, 0, 0, 2, 0, 0, 0, 192, 168, 1, 2, 0x2b, 0x02})
			tc.change(b)
			if tableHasListener(b, ep) != tc.want {
				t.Fatal("incorrect collision result")
			}
			for i := 0; i < len(b); i++ {
				if tableHasListener(b[:i], ep) {
					t.Fatal("accepted truncated table")
				}
			}
		})
	}
}
