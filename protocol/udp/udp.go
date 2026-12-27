package udp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/vanishcode/easydrcom-go/util"
)

const (
	maxRetries = 2
	retryDelay = 2 * time.Second
	bufSize    = 2048
)

var log = util.NewLogger(util.SectionSYS)

// Dealer handles one outstanding request at a time.
type Dealer struct {
	conn    *net.UDPConn
	gateway netip.AddrPort
	timeout time.Duration
}

// NewDealer binds the socket before EAP, when the gateway may still be unreachable.
func NewDealer(gatewayIP string, gatewayPort int, localIP string, timeoutMs int) (*Dealer, error) {
	gateway, err := netip.ParseAddr(gatewayIP)
	if err != nil || !gateway.Is4() || gateway.IsUnspecified() {
		return nil, fmt.Errorf("invalid gateway IPv4 address %q", gatewayIP)
	}
	if gatewayPort < 1 || gatewayPort > 65535 {
		return nil, fmt.Errorf("invalid gateway port %d", gatewayPort)
	}
	local := net.ParseIP(localIP).To4()
	if local == nil {
		return nil, fmt.Errorf("invalid local IPv4 address %q", localIP)
	}
	if timeoutMs <= 0 || timeoutMs > 1<<31-1 {
		return nil, fmt.Errorf("invalid UDP timeout %d ms", timeoutMs)
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: local})
	if err != nil {
		return nil, fmt.Errorf("udp listen: %w", err)
	}

	return &Dealer{
		conn:    conn,
		gateway: netip.AddrPortFrom(gateway, uint16(gatewayPort)),
		timeout: time.Duration(timeoutMs) * time.Millisecond,
	}, nil
}

func (d *Dealer) Close() error {
	return d.conn.Close()
}

// Send exchanges one datagram with the gateway.
func (d *Dealer) Send(data []byte) ([]byte, error) {
	return d.SendContext(context.Background(), data)
}

// SendContext ignores other senders without extending the original deadline.
func (d *Dealer) SendContext(ctx context.Context, data []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := d.conn.SetDeadline(time.Now().Add(d.timeout)); err != nil {
		return nil, fmt.Errorf("udp deadline: %w", err)
	}
	// Interrupt blocked I/O on cancellation. Join the callback before another
	// request (in particular logout) can set a new deadline on this socket.
	if ctx.Done() != nil {
		done := make(chan struct{})
		stop := context.AfterFunc(ctx, func() {
			d.conn.SetDeadline(time.Now())
			close(done)
		})
		defer func() {
			if !stop() {
				<-done
			}
		}()
	}
	if _, err := d.conn.WriteToUDPAddrPort(data, d.gateway); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("udp send: %w", err)
	}

	// An extra byte distinguishes an exact fit from a truncated datagram.
	buf := make([]byte, bufSize+1)
	for {
		n, from, err := d.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, fmt.Errorf("udp recv: %w", err)
		}
		if from != d.gateway {
			continue
		}
		if n == 0 || n > bufSize {
			return nil, fmt.Errorf("udp recv: invalid datagram size (expected 1-%d bytes)", bufSize)
		}
		return buf[:n], nil
	}
}

func (d *Dealer) SendWithRetry(data []byte) ([]byte, error) {
	return d.SendWithRetryContext(context.Background(), data)
}

// SendWithRetryContext retries transport errors, never malformed replies.
func (d *Dealer) SendWithRetryContext(ctx context.Context, data []byte) ([]byte, error) {
	for attempt := 0; ; attempt++ {
		resp, err := d.SendContext(ctx, data)
		var opErr *net.OpError
		if err == nil || !errors.As(err, &opErr) || errors.Is(err, net.ErrClosed) {
			return resp, err
		}
		if attempt == maxRetries {
			return nil, fmt.Errorf("udp send failed after %d retries: %w", maxRetries, err)
		}
		log.Warn("UDP send failed, retrying", "attempt", attempt+1, "err", err)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(retryDelay):
		}
	}
}
