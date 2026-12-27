package eap

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/vanishcode/easydrcom-go/util"
)

const (
	snapLen    = 1518
	maxRetries = 2
	retryDelay = 2 * time.Second
	// Bound cancellation latency even with a long configured timeout.
	pollInterval = 100 * time.Millisecond
)

var (
	ErrAuthFailure = errors.New("eap: authentication failure")
	log            = util.NewLogger(util.SectionEAP)
)

type packetHandle interface {
	WritePacketData([]byte) error
	// ReadPacketData returns nil on an empty poll. A frame is valid until the next read.
	ReadPacketData(time.Duration) ([]byte, error)
	Close()
}

// Dealer handles 802.1X EAP authentication on an Ethernet interface.
type Dealer struct {
	handle   packetHandle
	timeout  time.Duration
	localMAC net.HardwareAddr
	respID   []byte
	respMD5  []byte
	password []byte

	eapID        byte
	md5EAPID     byte
	md5AttachKey []byte
}

func NewDealer(nic string, localMAC net.HardwareAddr, localIP net.IP, username, password string, eapTimeout int) (*Dealer, error) {
	ip4 := localIP.To4()
	if len(localMAC) != EtherAddrLen || ip4 == nil {
		return nil, fmt.Errorf("EAP requires an Ethernet MAC and IPv4 address")
	}
	if eapTimeout <= 0 || eapTimeout > 1<<31-1 {
		return nil, fmt.Errorf("invalid EAP timeout %d ms", eapTimeout)
	}
	// The larger MD5 response includes a 5-byte suffix and 4-byte IP.
	const maxUsername = FrameSize - md5ExtraOffset - 9
	if len(username) == 0 || len(username) > maxUsername {
		return nil, fmt.Errorf("EAP username must be 1-%d bytes", maxUsername)
	}
	handle, err := openPacketHandle(nic, localMAC)
	if err != nil {
		return nil, fmt.Errorf("open EAP interface %q: %w", nic, err)
	}

	identity := func(kind byte) []byte {
		payload := append([]byte(username), 0, 'D', 'a', kind, 0)
		return append(payload, ip4...)
	}
	return &Dealer{
		handle:   handle,
		timeout:  time.Duration(eapTimeout) * time.Millisecond,
		localMAC: localMAC,
		respID:   identity(0),
		respMD5:  identity(0x0a),
		password: []byte(password),
	}, nil
}

func (d *Dealer) Close() {
	d.handle.Close()
}

// Authenticate runs the three exchanges of the 802.1X handshake.
func (d *Dealer) Authenticate(ctx context.Context, gatewayMAC []byte) error {
	if err := d.start(ctx, gatewayMAC); err != nil {
		return fmt.Errorf("eap start: %w", err)
	}
	if err := d.responseIdentity(ctx, gatewayMAC); err != nil {
		return fmt.Errorf("eap identity: %w", err)
	}
	if err := d.responseMD5Challenge(ctx, gatewayMAC); err != nil {
		return fmt.Errorf("eap challenge: %w", err)
	}
	return nil
}

// exchange retries transient I/O errors, never a definitive rejection.
func (d *Dealer) exchange(ctx context.Context, pkt []byte, wantCode, wantType byte) (*EAPHeader, error) {
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		err := d.handle.WritePacketData(pkt)
		if err == nil {
			var reply *EAPHeader
			reply, err = d.receive(ctx, pkt, wantCode, wantType)
			if err == nil || errors.Is(err, ErrAuthFailure) {
				return reply, err
			}
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if attempt == maxRetries {
			return nil, fmt.Errorf("EAP exchange: %w", err)
		}
		log.Warn("EAP exchange failed, retrying", "attempt", attempt+1, "err", err)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(retryDelay):
		}
	}
}

func (d *Dealer) receive(ctx context.Context, pkt []byte, wantCode, wantType byte) (*EAPHeader, error) {
	deadline := time.Now().Add(d.timeout)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, os.ErrDeadlineExceeded
		}
		data, err := d.handle.ReadPacketData(min(remaining, pollInterval))
		if err != nil {
			return nil, err
		}
		h := ParseEAPHeaderFrom(data)
		if h == nil {
			continue
		}
		// Ignore stale terminal packets, including replies to earlier logoffs.
		if h.EAPCode == EAPCodeSuccess || h.EAPCode == EAPCodeFailure {
			if pkt[EtherHeaderLen+1] != EAPOLTypeEAPPacket || h.EAPID != pkt[EtherHeaderLen+5] {
				continue
			}
			if h.EAPCode == EAPCodeFailure {
				return nil, ErrAuthFailure
			}
		}
		if wantCode == EAPCodeSuccess && h.EAPCode == EAPCodeRequest && h.EAPType == EAPTypeNotification {
			switch ExtractNotification(data) {
			case "userid error1":
				log.Info("Account does not exist")
			case "userid error3":
				log.Info("Account does not exist or has arrears")
			default:
				log.Info("Gateway rejected authentication")
			}
			d.Logoff(pkt[:EtherAddrLen])
			return nil, ErrAuthFailure
		}
		if h.EAPCode == wantCode && h.EAPType == wantType {
			return h, nil
		}
	}
}

func (d *Dealer) Start(gatewayMAC []byte) error {
	return d.start(context.Background(), gatewayMAC)
}

func (d *Dealer) start(ctx context.Context, gatewayMAC []byte) error {
	d.md5AttachKey = nil
	pkt := BuildEAPOLStart(gatewayMAC, d.localMAC)
	h, err := d.exchange(ctx, pkt, EAPCodeRequest, EAPTypeIdentity)
	if err != nil {
		return err
	}
	d.eapID = h.EAPID
	return nil
}

func (d *Dealer) ResponseIdentity(gatewayMAC []byte) error {
	return d.responseIdentity(context.Background(), gatewayMAC)
}

func (d *Dealer) responseIdentity(ctx context.Context, gatewayMAC []byte) error {
	d.md5AttachKey = nil
	pkt := BuildResponseIdentity(gatewayMAC, d.localMAC, d.eapID, d.respID)
	h, err := d.exchange(ctx, pkt, EAPCodeRequest, EAPTypeMD5Challenge)
	if err != nil {
		return err
	}
	d.md5EAPID, d.md5AttachKey = h.EAPID, h.MD5Value
	return nil
}

func (d *Dealer) ResponseMD5Challenge(gatewayMAC []byte) error {
	return d.responseMD5Challenge(context.Background(), gatewayMAC)
}

func (d *Dealer) responseMD5Challenge(ctx context.Context, gatewayMAC []byte) error {
	if len(d.md5AttachKey) != MD5ValueSize {
		return fmt.Errorf("no MD5 challenge available")
	}
	input := make([]byte, 0, 1+len(d.password)+MD5ValueSize)
	input = append(input, d.md5EAPID)
	input = append(input, d.password...)
	digest := util.MD5Sum(append(input, d.md5AttachKey...))
	pkt := BuildResponseMD5Challenge(gatewayMAC, d.localMAC, d.md5EAPID, digest[:], d.respMD5)
	_, err := d.exchange(ctx, pkt, EAPCodeSuccess, 0)
	return err
}

// Logoff is best-effort, for callers that only need a logged diagnostic.
func (d *Dealer) Logoff(gatewayMAC []byte) {
	if err := d.SendLogoff(gatewayMAC); err != nil {
		log.Warn("EAP logoff failed", "err", err)
	}
}

// SendLogoff reports write failures without waiting for a reply or consuming
// the next Identity request.
func (d *Dealer) SendLogoff(gatewayMAC []byte) error {
	if err := d.handle.WritePacketData(BuildEAPOLLogoff(gatewayMAC, d.localMAC)); err != nil {
		return fmt.Errorf("send EAP logoff: %w", err)
	}
	return nil
}
