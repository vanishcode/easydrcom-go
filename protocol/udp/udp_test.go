package udp

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func listen(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return conn
}

func newPair(t *testing.T) (*Dealer, *net.UDPConn) {
	t.Helper()
	server := listen(t)
	d, err := NewDealer("127.0.0.1", server.LocalAddr().(*net.UDPAddr).Port, "127.0.0.1", 1000)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d, server
}

func TestSendReadsOneGatewayDatagram(t *testing.T) {
	d, server := newPair(t)
	other := listen(t)
	client := d.conn.LocalAddr().(*net.UDPAddr)
	full := bytes.Repeat([]byte{0x35}, bufSize)
	for _, reply := range []struct {
		from *net.UDPConn
		body []byte
	}{{other, []byte("unrelated")}, {server, full}, {server, []byte("next")}} {
		if _, err := reply.from.WriteToUDP(reply.body, client); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range [][]byte{full, []byte("next")} {
		got, err := d.Send([]byte("request"))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("got %d bytes, err %v, want %d bytes from gateway", len(got), err, len(want))
		}
	}
}

func TestSendRejectsInvalidSize(t *testing.T) {
	for _, size := range []int{0, bufSize + 1} {
		d, server := newPair(t)
		if _, err := server.WriteToUDP(make([]byte, size), d.conn.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Send([]byte{1}); err == nil {
			t.Errorf("accepted invalid datagram of size %d", size)
		}
	}
}

func TestCancelInterruptedReadAndReuse(t *testing.T) {
	d, server := newPair(t)
	d.timeout = time.Minute
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := d.SendWithRetryContext(ctx, []byte("start"))
		result <- err
	}()
	_, addr, err := server.ReadFromUDP(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v, want cancellation", err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation did not unblock UDP read")
	}
	if _, err := server.WriteToUDP([]byte{4}, addr); err != nil {
		t.Fatal(err)
	}
	d.timeout = time.Second
	if got, err := d.Send([]byte("logout")); err != nil || !bytes.Equal(got, []byte{4}) {
		t.Fatalf("socket unusable after cancellation: response %x, err %v", got, err)
	}
}

func TestNewDealerRejectsInvalidAddress(t *testing.T) {
	for _, tc := range []struct {
		gateway string
		port    int
		local   string
		timeout int
	}{
		{"::1", 1, "127.0.0.1", 1000},
		{"0.0.0.0", 1, "127.0.0.1", 1000},
		{"127.0.0.1", 65536, "127.0.0.1", 1000},
		{"127.0.0.1", 1, "invalid", 1000},
		{"127.0.0.1", 1, "127.0.0.1", 0},
	} {
		if d, err := NewDealer(tc.gateway, tc.port, tc.local, tc.timeout); err == nil {
			d.Close()
			t.Errorf("accepted invalid address or timeout %+v", tc)
		}
	}
}
