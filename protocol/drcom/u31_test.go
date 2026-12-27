package drcom

import (
	"crypto/sha256"
	"fmt"
	"net"
	"testing"
)

func authFixture(t testing.TB) *U31Dealer {
	t.Helper()
	d, err := NewU31Dealer(net.HardwareAddr{2, 1, 2, 3, 4, 5}, net.IPv4(127, 0, 0, 1),
		"alice", "test", "127.0.0.1", 61440, "host", "v0.9", 1000)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	d.challenge = []byte{1, 2, 3, 4}
	d.authInfo = []byte("0123456789abcdef")
	return d
}

// These hashes pin the exact login and logout bytes from the original Go client.
func TestU31AuthPackets(t *testing.T) {
	d := authFixture(t)
	for _, tc := range []struct {
		name   string
		packet []byte
		size   int
		sum    string
	}{
		{"login", d.buildLoginPacket(), 330, "7a7f6ea8785dbb42fa7fdf7907c74b2d542576df1a83aa117ae10f504b80dbc8"},
		{"logout", d.buildLogoutPacket(), 80, "1d3b54b8311986752ee775f0c08444f0c3c6d55ac153c9c619e1985f3b175133"},
	} {
		if got := fmt.Sprintf("%x", sha256.Sum256(tc.packet)); got != tc.sum || len(tc.packet) != tc.size {
			t.Errorf("%s packet: length %d, sha256 %s", tc.name, len(tc.packet), got)
		}
	}
}

func BenchmarkU31Login(b *testing.B) {
	d := authFixture(b)
	b.ReportAllocs()
	for b.Loop() {
		if pkt := d.buildLoginPacket(); len(pkt) != 330 {
			b.Fatal("wrong packet size")
		}
	}
}
