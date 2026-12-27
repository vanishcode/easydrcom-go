package session

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/vanishcode/easydrcom-go/config"
	"github.com/vanishcode/easydrcom-go/protocol/drcom"
	"github.com/vanishcode/easydrcom-go/protocol/eap"
)

func localSession(t *testing.T, port int) *Session {
	t.Helper()
	cfg := &config.Config{
		General: config.GeneralConfig{Mode: config.ModeU31, UserName: "test", PassWord: "test", AutoRedial: true},
		Local:   config.LocalConfig{NIC: "no-such-device", MAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, IP: net.IPv4(127, 0, 0, 1), UDPTimeout: 1000},
		Remote:  config.RemoteConfig{IP: "127.0.0.1", Port: port},
	}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func TestU31DoesNotOpenEAPInterface(t *testing.T) {
	s := localSession(t, 61440)
	s.Close()
	s.Close()
	if err := s.GoOnline(); err == nil {
		t.Error("closed session reopened")
	}
}

func waitState(t *testing.T, s *Session, want State) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for s.GetState() != want {
		if time.Now().After(deadline) {
			t.Fatalf("got state %s, want %s", s.GetState(), want)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestU31Lifecycle(t *testing.T) {
	gw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	s := localSession(t, gw.LocalAddr().(*net.UDPAddr).Port)
	exchange := func(code byte, size int, response []byte) []byte {
		t.Helper()
		if err := gw.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		req := make([]byte, 512)
		n, addr, err := gw.ReadFromUDP(req)
		if err != nil {
			t.Fatal(err)
		}
		if n != size || req[0] != code {
			t.Fatalf("got code %#x len %d, want %#x len %d", req[0], n, code, size)
		}
		if _, err := gw.WriteToUDP(response, addr); err != nil {
			t.Fatal(err)
		}
		return req[:n]
	}
	start := []byte{drcom.CodeStartResponse, 0, 0, 0, 1, 2, 3, 4}
	login := make([]byte, 39)
	login[0] = drcom.CodeLoginSuccess
	copy(login[23:], "0123456789abcdef")
	alive := make([]byte, 56)
	alive[0] = drcom.CodeMisc
	reply := make([]byte, 20)
	reply[0], reply[5], reply[16] = drcom.CodeMisc, drcom.MiscStep2, 7

	for _, logout := range []byte{drcom.CodeLoginFailure, drcom.CodeLoginSuccess} {
		if err := s.GoOnline(); err != nil {
			t.Fatal(err)
		}
		exchange(drcom.CodeStartRequest, 20, []byte{drcom.CodeNotification})
		exchange(drcom.CodeStartRequest, 20, start)
		auth := exchange(drcom.CodeLoginAuth, 330, login)
		heartbeat := exchange(drcom.CodeAliveRequest, 38, alive)
		if !bytes.Equal(heartbeat[1:17], auth[4:20]) || !bytes.Equal(heartbeat[20:36], login[23:]) {
			t.Fatal("keep-alive did not use login state")
		}
		first := exchange(drcom.CodeMisc, 40, []byte{drcom.CodeMisc, 0, 0, 0, 0, drcom.MiscFile, 0x21, 2})
		if first[1] != 0 || first[5] != drcom.MiscStep1 || first[16] != 0 || first[6] != 0x1f {
			t.Fatal("stale heartbeat state")
		}
		reply[5] = drcom.MiscStep2
		retry := exchange(drcom.CodeMisc, 40, reply)
		if retry[1] != 0 || !bytes.Equal(retry[6:8], []byte{0x21, 2}) {
			t.Fatal("version negotiation failed")
		}
		reply[5] = drcom.MiscStep4
		second := exchange(drcom.CodeMisc, 40, reply)
		if second[1] != 1 || second[5] != drcom.MiscStep3 || second[16] != 7 || !bytes.Equal(second[28:32], []byte{127, 0, 0, 1}) {
			t.Fatal("wrong second heartbeat ID, step, flux or IP")
		}
		waitState(t, s, StateOnline)
		done := make(chan error, 1)
		go func() { done <- s.GoOffline() }()
		exchange(drcom.CodeAliveRequest, 38, alive)
		exchange(drcom.CodeStartRequest, 20, start)
		last := exchange(drcom.CodeLogoutAuth, 80, []byte{logout})
		if !bytes.Equal(last[64:], login[23:]) {
			t.Error("wrong logout auth info")
		}
		if err := <-done; (err == nil) != (logout == drcom.CodeLoginSuccess) {
			t.Fatalf("logout code %#x: %v", logout, err)
		}
		waitState(t, s, StateOffline)
	}
}

type fakeDealer struct {
	heartbeat func(context.Context) error
	closes    int
}

func (d *fakeDealer) KeepAlive(ctx context.Context) error { return d.heartbeat(ctx) }
func (d *fakeDealer) ResetKeepAlive()                     {}
func (d *fakeDealer) Close() error                        { d.closes++; return nil }

type fakeEAP struct {
	attempts  atomic.Int32
	logoffs   [][]byte
	err       error
	logoffErr error
}

func (e *fakeEAP) Authenticate(context.Context, []byte) error { e.attempts.Add(1); return e.err }
func (e *fakeEAP) SendLogoff(mac []byte) error {
	e.logoffs = append(e.logoffs, mac)
	return e.logoffErr
}
func (e *fakeEAP) Close() {}

func TestKeepAliveRedial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var count atomic.Int32
		d := &fakeDealer{heartbeat: func(context.Context) error {
			if count.Add(1) == 2 {
				return errors.New("network down")
			}
			return nil
		}}
		e := &fakeEAP{}
		s := &Session{dealer: d, eap: e, autoRedial: true, gatewayMAC: broadcastMAC, logoffMAC: nearestMAC}
		defer s.Close()
		if err := s.GoOnline(); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if s.GetState() != StateOnline || count.Load() != 1 {
			t.Fatal("missing first keep-alive")
		}
		if err := s.GoOnline(); err == nil {
			t.Fatal("concurrent run accepted")
		}
		time.Sleep(20 * time.Second)
		synctest.Wait()
		if s.GetState() != StateOnlineProcessing || e.attempts.Load() != 1 {
			t.Fatal("lost connection still reported as online")
		}
		time.Sleep(5 * time.Second)
		synctest.Wait()
		if s.GetState() != StateOnline || e.attempts.Load() != 2 || count.Load() != 3 {
			t.Fatal("redial did not restore the session")
		}
		if err := s.GoOffline(); err != nil {
			t.Fatal(err)
		}
		if s.GetState() != StateOffline || len(e.logoffs) != 6 || !bytes.Equal(e.logoffs[4], broadcastMAC) || !bytes.Equal(e.logoffs[5], nearestMAC) {
			t.Error("broadcast logoff sequence incorrect")
		}
	})
}

func TestCloseAndOfflineJoinLateHeartbeat(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		d := &fakeDealer{heartbeat: func(ctx context.Context) error {
			<-ctx.Done()
			<-release
			return nil
		}}
		s := &Session{dealer: d, autoRedial: true}
		if err := s.GoOnline(); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		var wg sync.WaitGroup
		wg.Go(func() {
			if err := s.GoOffline(); err != nil {
				t.Error(err)
			}
		})
		synctest.Wait()
		wg.Go(s.Close)
		synctest.Wait()
		if d.closes != 0 || s.GetState() != StateOfflineProcessing {
			t.Fatal("closed while heartbeat active")
		}
		// Wait cannot observe goroutines blocked on sync.Once's mutex.
		for range 7 {
			wg.Go(s.Close)
		}
		close(release)
		wg.Wait()
		if d.closes != 1 || s.GetState() != StateOffline {
			t.Fatal("incomplete shutdown")
		}
	})
}

func TestRedialInterruptedOrSuppressed(t *testing.T) {
	for _, tc := range []struct {
		err    error
		redial bool
		want   State
	}{
		{errors.New("timeout"), true, StateOnlineProcessing},
		{errors.New("timeout"), false, StateOffline},
		{eap.ErrAuthFailure, true, StateOffline},
		{&drcom.FailureInfo{Reason: drcom.FailWrongPassword}, true, StateOffline},
	} {
		synctest.Test(t, func(t *testing.T) {
			e := &fakeEAP{err: tc.err}
			s := &Session{dealer: &fakeDealer{}, eap: e, autoRedial: tc.redial}
			if err := s.GoOnline(); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			if s.GetState() != tc.want {
				t.Errorf("%v: state %s, want %s", tc.err, s.GetState(), tc.want)
			}
			start := time.Now()
			s.Close()
			if time.Since(start) != 0 || e.attempts.Load() != 1 || s.GetState() != StateOffline {
				t.Error("unexpected retry or blocked shutdown")
			}
		})
	}
}

func TestUnicastLogoffError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mac := []byte{2, 1, 2, 3, 4, 5}
		e := &fakeEAP{logoffErr: errors.New("frame write failed")}
		d := &fakeDealer{heartbeat: func(context.Context) error { return nil }}
		s := &Session{dealer: d, eap: e, gatewayMAC: mac, logoffMAC: mac}
		defer s.Close()
		if err := s.GoOnline(); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if err := s.GoOffline(); !errors.Is(err, e.logoffErr) {
			t.Fatalf("logout error: %v", err)
		}
		if s.GetState() != StateOffline || len(e.logoffs) != 3 || !bytes.Equal(e.logoffs[2], mac) {
			t.Fatal("incorrect unicast logout")
		}
	})
}
