package eap

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"testing"
	"testing/synctest"
	"time"
)

type testHandle struct {
	sent, replies [][]byte
}

func (h *testHandle) WritePacketData(data []byte) error {
	h.sent = append(h.sent, bytes.Clone(data))
	return nil
}

func (h *testHandle) ReadPacketData(timeout time.Duration) ([]byte, error) {
	if len(h.replies) == 0 {
		return nil, io.EOF
	}
	data := h.replies[0]
	h.replies = h.replies[1:]
	if data == nil {
		time.Sleep(timeout)
	}
	return data, nil
}

func (h *testHandle) Close() {}

func TestEAPReadDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, timeout := range []time.Duration{time.Millisecond, pollInterval + 7*time.Millisecond} {
			h := &testHandle{replies: [][]byte{nil, nil}}
			d := &Dealer{handle: h, timeout: timeout}
			start := time.Now()
			_, err := d.receive(t.Context(), nil, EAPCodeRequest, EAPTypeIdentity)
			if !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(start) != timeout {
				t.Fatalf("got %v after %v, want timeout after %v", err, time.Since(start), timeout)
			}
		}
	})
}

func TestEAPHandshake(t *testing.T) {
	mac := []byte{2, 1, 2, 3, 4, 5}
	challenge := eapFrame(EAPCodeRequest, 12, append([]byte{EAPTypeMD5Challenge, 16}, []byte("0123456789abcdef")...)...)
	for _, tc := range []struct {
		name       string
		terminal   []byte
		wantErr    error
		wantWrites int
	}{
		{"success", eapFrame(EAPCodeSuccess, 12), nil, 3},
		{"failure", eapFrame(EAPCodeFailure, 12), ErrAuthFailure, 3},
		{"notification", eapFrame(EAPCodeRequest, 13, EAPTypeNotification, 'x'), ErrAuthFailure, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &testHandle{replies: [][]byte{
				eapFrame(EAPCodeFailure, 1), // stale logoff reply
				eapFrame(EAPCodeRequest, 11, EAPTypeIdentity),
				challenge[:25], challenge,
				eapFrame(EAPCodeSuccess, 11), // wrong response ID
				tc.terminal,
			}}
			d := &Dealer{handle: h, timeout: time.Second, password: []byte("test")}
			if err := d.Authenticate(t.Context(), mac); !errors.Is(err, tc.wantErr) {
				t.Fatalf("Authenticate: %v, want %v", err, tc.wantErr)
			}
			if len(h.replies) != 0 || len(h.sent) != tc.wantWrites {
				t.Fatalf("%d replies left, %d writes", len(h.replies), len(h.sent))
			}
			if h.sent[0][15] != EAPOLTypeStart || h.sent[1][19] != 11 || h.sent[2][19] != 12 {
				t.Error("wrong handshake packet sequence or IDs")
			}
			if tc.wantWrites == 4 && h.sent[3][15] != EAPOLTypeLogoff {
				t.Error("missing logoff after notification")
			}
		})
	}
}

func TestEAPRetryAndCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &testHandle{}
		d := &Dealer{handle: h, timeout: time.Second}
		start := time.Now()
		if err := d.Start(nil); !errors.Is(err, io.EOF) || len(h.sent) != maxRetries+1 {
			t.Fatalf("err %v after %d writes", err, len(h.sent))
		}
		if took := time.Since(start); took != maxRetries*retryDelay {
			t.Errorf("unexpected delay %v after last retry", took)
		}
		for _, replies := range [][][]byte{nil, {nil, nil}} {
			h.replies = replies
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { done <- d.Authenticate(ctx, nil) }()
			synctest.Wait()
			cancel()
			now := time.Now()
			if err := <-done; !errors.Is(err, context.Canceled) || time.Since(now) > pollInterval {
				t.Fatalf("cancel: %v after %v", err, time.Since(now))
			}
		}
	})
}
