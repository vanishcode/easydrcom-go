package eap

import (
	"bytes"
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A local datagram pair exercises the real kernel filter without CAP_NET_RAW.
func TestEAPSocketFilter(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	rx := &packetSocket{packetFD: packetFD{fds[0]}}
	tx := &packetFD{fds[1]}
	defer rx.Close()
	defer tx.Close()

	mac := net.HardwareAddr{2, 1, 2, 3, 4, 5}
	filter := eapFilter(mac)
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if err := unix.SetsockoptSockFprog(rx.fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &prog); err != nil {
		t.Fatal(err)
	}
	want := eapFrame(EAPCodeRequest, 42, EAPTypeIdentity)
	copy(want, mac)
	if err := tx.WritePacketData(want[:EtherHeaderLen-1]); err != nil {
		t.Fatal(err)
	}
	for _, offset := range []int{0, 1, 2, 3, 4, 5, 12, 13} {
		other := bytes.Clone(want)
		other[offset] ^= 0xff
		if err := tx.WritePacketData(other); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.WritePacketData(want); err != nil {
		t.Fatal(err)
	}
	got, err := rx.ReadPacketData(time.Second)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("got frame %x, %v, want %x", got, err, want)
	}
	if got, err := rx.ReadPacketData(time.Millisecond); err != nil || got != nil {
		t.Fatalf("expected empty poll, got %x, %v", got, err)
	}
}
