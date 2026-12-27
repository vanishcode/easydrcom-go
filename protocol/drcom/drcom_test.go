package drcom

import (
	"bytes"
	"net"
	"strings"
	"testing"
	"time"
)

// Reply from an actual local UDP socket to exercise the dealer and parser together.
func testGateway(t *testing.T) *net.UDPConn {
	t.Helper()
	gw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { gw.Close() })
	return gw
}

func exchangeReplies(t *testing.T, gw *net.UDPConn, send func() error, replies ...[]byte) error {
	t.Helper()
	if err := gw.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- send() }()
	for _, reply := range replies {
		_, peer, err := gw.ReadFromUDP(make([]byte, 512))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := gw.WriteToUDP(reply, peer); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case err := <-done:
		return err
	case <-time.After(time.Second):
		t.Fatal("unexpected extra request")
		return nil
	}
}

func TestU62ValidatesRepliesBeforeAdvancing(t *testing.T) {
	gw := testGateway(t)
	d, err := NewU62Dealer(nil, net.IPv4(127, 0, 0, 1), "127.0.0.1", gw.LocalAddr().(*net.UDPAddr).Port, 1000)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	resp := make([]byte, 20)
	resp[0], resp[5], resp[16] = CodeMisc, MiscStep2, 42
	file := []byte{CodeMisc, 0, 0, 0, 0, MiscFile, 1, 2}
	wrongStep := bytes.Clone(resp)
	wrongStep[5] = MiscStep4
	for _, bad := range [][]byte{nil, {CodeMisc}, file[:6], file[:7], resp[:19], wrongStep, make([]byte, 20)} {
		if err := exchangeReplies(t, gw, d.SendAlivePkt1, bad); err == nil || d.pktID != 0 || d.flux != 0 || d.clientVersion != DefaultClientVersion {
			t.Fatalf("advanced after invalid response %x, err %v", bad, err)
		}
	}
	files := make([][]byte, 11)
	for i := range files {
		files[i] = file
	}
	if err := exchangeReplies(t, gw, d.SendAlivePkt1, files...); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Fatalf("unbounded file retries: %v", err)
	}
	if err := exchangeReplies(t, gw, d.SendAlivePkt1, resp); err != nil || d.pktID != 1 || d.flux != 42 {
		t.Fatalf("first heartbeat: %v", err)
	}
	if err := exchangeReplies(t, gw, d.SendAlivePkt2, file); err == nil || d.pktID != 1 || d.flux != 42 {
		t.Fatalf("accepted file instead of second heartbeat: %v", err)
	}
	resp[5], resp[16] = MiscStep4, 43
	if err := exchangeReplies(t, gw, d.SendAlivePkt2, resp); err != nil || d.pktID != 2 || d.flux != 43 {
		t.Fatalf("second heartbeat: %v", err)
	}
}

func TestU31ClearsChallengeAndBoundsNotifications(t *testing.T) {
	gw := testGateway(t)
	d, err := NewU31Dealer(net.HardwareAddr{2, 1, 2, 3, 4, 5}, net.IPv4(127, 0, 0, 1), "alice", "test", "127.0.0.1", gw.LocalAddr().(*net.UDPAddr).Port, "host", "v0.9", 1000)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	d.challenge = []byte{1, 2, 3, 4}
	notification := []byte{CodeNotification}
	if err := exchangeReplies(t, gw, d.StartRequest, notification, notification, notification); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Fatalf("notification limit: %v", err)
	}
	if _, err := d.SendLoginAuth(); err == nil {
		t.Fatal("reused stale challenge")
	}
	if _, err := d.SendAliveRequest(); err == nil {
		t.Fatal("heartbeat before login")
	}
	if err := d.SendLogoutAuth(); err == nil {
		t.Fatal("logout before login")
	}
}
