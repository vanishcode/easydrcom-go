package session

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/vanishcode/easydrcom-go/config"
	"github.com/vanishcode/easydrcom-go/protocol/drcom"
	"github.com/vanishcode/easydrcom-go/protocol/eap"
	"github.com/vanishcode/easydrcom-go/util"
)

const (
	keepAliveInterval = 20 * time.Second
	redialDelay       = 5 * time.Second
	logoutTimeout     = 5 * time.Second
)

var (
	broadcastMAC = []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	nearestMAC   = []byte{0x01, 0x80, 0xc2, 0x00, 0x00, 0x03}
)

var log = util.NewLogger(util.SectionSYS)

// State represents the session state.
type State int

const (
	StateOffline State = iota
	StateOnlineProcessing
	StateOnline
	StateOfflineProcessing
)

func (s State) String() string {
	switch s {
	case StateOffline:
		return "OFFLINE"
	case StateOnlineProcessing:
		return "ONLINE_PROCESSING"
	case StateOnline:
		return "ONLINE"
	case StateOfflineProcessing:
		return "OFFLINE_PROCESSING"
	default:
		return "UNKNOWN"
	}
}

type eapClient interface {
	Authenticate(context.Context, []byte) error
	SendLogoff([]byte) error
	Close()
}

type drcomClient interface {
	Close() error
	KeepAlive(context.Context) error
	ResetKeepAlive()
}

// Each online run owns the protocol clients until it finishes logging out.
type run struct {
	cancel context.CancelFunc
	done   chan struct{}
	err    error // logout result, readable once done is closed
}

// Session manages the authentication lifecycle.
type Session struct {
	eap        eapClient
	dealer     drcomClient
	u31        *drcom.U31Dealer // only U31 performs DrCOM login/logout
	autoRedial bool
	gatewayMAC []byte
	logoffMAC  []byte

	mu        sync.Mutex
	state     State
	active    *run
	closed    bool
	closeOnce sync.Once
}

func New(cfg *config.Config) (*Session, error) {
	s := &Session{autoRedial: cfg.General.AutoRedial}
	mac := cfg.EffectiveMAC()
	switch cfg.General.Mode {
	case config.ModeEAPU31, config.ModeU31:
		u31, err := drcom.NewU31Dealer(mac, cfg.Local.IP, cfg.EffectiveUserName(), cfg.EffectivePassWord(),
			cfg.Remote.IP, cfg.Remote.Port, cfg.Local.HostName, cfg.Local.KernelVersion, cfg.Local.UDPTimeout)
		if err != nil {
			return nil, fmt.Errorf("u31 dealer: %w", err)
		}
		s.dealer, s.u31 = u31, u31
	case config.ModeEAPU62:
		u62, err := drcom.NewU62Dealer(mac, cfg.Local.IP, cfg.Remote.IP, cfg.Remote.Port, cfg.Local.UDPTimeout)
		if err != nil {
			return nil, fmt.Errorf("u62 dealer: %w", err)
		}
		s.dealer = u62
	default:
		return nil, fmt.Errorf("invalid authentication mode %d", cfg.General.Mode)
	}

	if cfg.General.Mode != config.ModeU31 {
		e, err := eap.NewDealer(cfg.Local.NIC, cfg.Local.MAC, cfg.Local.IP,
			cfg.General.UserName, cfg.General.PassWord, cfg.Local.EAPTimeout)
		if err != nil {
			s.dealer.Close()
			return nil, fmt.Errorf("eap dealer: %w", err)
		}
		s.eap = e
		s.gatewayMAC, s.logoffMAC = cfg.Remote.MAC, cfg.Remote.MAC
		if cfg.Remote.UseBroadcast {
			s.gatewayMAC, s.logoffMAC = broadcastMAC, nearestMAC
		}
	}
	return s, nil
}

// Close prevents future logins and joins any ongoing logout before closing I/O.
func (s *Session) Close() {
	s.closeOnce.Do(func() {
		if err := s.stop(true); err != nil {
			log.Warn("Logout failed on close", "err", err)
		}
		if s.eap != nil {
			s.eap.Close()
		}
		if err := s.dealer.Close(); err != nil {
			log.Warn("Failed to close UDP socket", "err", err)
		}
	})
}

func (s *Session) GetState() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

// GoOnline starts authentication in the background.
func (s *Session) GoOnline() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return fmt.Errorf("session is closed")
	}
	if s.active != nil {
		return fmt.Errorf("cannot go online from state %s", s.state)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &run{cancel: cancel, done: make(chan struct{})}
	s.state, s.active = StateOnlineProcessing, r
	go s.onlineLoop(ctx, r)
	return nil
}

// GoOffline cancels authentication, keep-alive or redial and waits for logout.
func (s *Session) GoOffline() error {
	return s.stop(false)
}

func (s *Session) stop(closing bool) error {
	s.mu.Lock()
	if closing {
		s.closed = true
	}
	r := s.active
	if r == nil {
		s.mu.Unlock()
		if closing {
			return nil
		}
		return fmt.Errorf("already offline")
	}
	s.state = StateOfflineProcessing
	r.cancel()
	s.mu.Unlock()

	<-r.done
	return r.err
}

// Never let a late heartbeat or a retry overwrite a pending stop.
func (s *Session) updateState(st State) {
	s.mu.Lock()
	changed := s.state != StateOfflineProcessing && s.state != st
	if changed {
		s.state = st
	}
	s.mu.Unlock()
	if changed && st == StateOnline {
		log.Info("Online")
	}
}

func (s *Session) onlineLoop(ctx context.Context, r *run) {
	defer func() {
		r.cancel()
		s.mu.Lock()
		s.active, s.state = nil, StateOffline
		close(r.done)
		s.mu.Unlock()
	}()

	if ctx.Err() != nil {
		return // canceled before any protocol exchange
	}
	for ctx.Err() == nil {
		err := s.performOnline(ctx)
		if ctx.Err() != nil {
			break
		}
		log.Error("Connection failed", "err", err)
		if !s.autoRedial || authRejected(err) {
			break
		}
		s.updateState(StateOnlineProcessing)
		log.Info("Retrying connection", "delay", redialDelay)
		select {
		case <-ctx.Done():
		case <-time.After(redialDelay):
		}
	}

	s.updateState(StateOfflineProcessing)
	r.err = s.performOffline()
	if r.err != nil && ctx.Err() == nil {
		log.Warn("Logout failed", "err", r.err)
	}
}

// Retrying unchanged credentials cannot fix an explicit account rejection.
func authRejected(err error) bool {
	if errors.Is(err, eap.ErrAuthFailure) {
		return true
	}
	var failure *drcom.FailureInfo
	if !errors.As(err, &failure) {
		return false
	}
	switch failure.Reason {
	case drcom.FailWrongPassword, drcom.FailWrongMAC, drcom.FailNoMoney:
		return true
	}
	return false
}

func (s *Session) performOnline(ctx context.Context) error {
	if s.eap != nil {
		// Clear stale switch state before sending Start.
		for range 2 {
			if err := s.eap.SendLogoff(s.logoffMAC); err != nil {
				log.Warn("Clearing previous EAP state failed", "err", err)
			}
		}
		if err := s.eap.Authenticate(ctx, s.gatewayMAC); err != nil {
			return err
		}
	}
	if s.u31 != nil {
		if err := s.u31.Login(ctx); err != nil {
			return fmt.Errorf("drcom login: %w", err)
		}
	} else {
		s.dealer.ResetKeepAlive()
	}

	for {
		if err := s.dealer.KeepAlive(ctx); err != nil {
			return fmt.Errorf("keep alive: %w", err)
		}
		s.updateState(StateOnline)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(keepAliveInterval):
		}
	}
}

func (s *Session) performOffline() error {
	var err error
	if s.u31 != nil {
		// The online context has been canceled. Bound the fresh logout exchange.
		ctx, cancel := context.WithTimeout(context.Background(), logoutTimeout)
		err = s.u31.Logout(ctx)
		cancel()
	}
	if s.eap != nil {
		err = errors.Join(err, s.eap.SendLogoff(s.gatewayMAC))
		if !bytes.Equal(s.gatewayMAC, s.logoffMAC) {
			err = errors.Join(err, s.eap.SendLogoff(s.logoffMAC))
		}
	}
	return err
}
