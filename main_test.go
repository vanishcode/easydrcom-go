package main

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/vanishcode/easydrcom-go/config"
	"github.com/vanishcode/easydrcom-go/session"
)

func TestCommandsCanStopPendingLogin(t *testing.T) {
	gateway, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer gateway.Close()
	cfg := &config.Config{
		General: config.GeneralConfig{Mode: config.ModeU31, UserName: "test", PassWord: "test", AutoRedial: true},
		Local:   config.LocalConfig{MAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, IP: net.IPv4(127, 0, 0, 1), UDPTimeout: 60000},
		Remote:  config.RemoteConfig{IP: "127.0.0.1", Port: gateway.LocalAddr().(*net.UDPAddr).Port},
	}
	for _, cmd := range []string{"offline\nquit\nonline\n", "quit\noffline\n", ""} {
		s, err := session.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		commandLoop(strings.NewReader("help\nonline\n"), s)
		if err := gateway.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := gateway.ReadFromUDP(make([]byte, 20)); err != nil {
			t.Fatal(err)
		}
		commandLoop(strings.NewReader(cmd), s)
		want := session.StateOnlineProcessing
		if strings.HasPrefix(cmd, "offline") {
			want = session.StateOffline
		}
		if got := s.GetState(); got != want {
			t.Errorf("%q: got %s, want %s", cmd, got, want)
		}
		s.Close()
		if s.GetState() != session.StateOffline {
			t.Fatal("session still active after close")
		}
	}
}
