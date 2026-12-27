package drcom

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"

	"github.com/vanishcode/easydrcom-go/protocol/udp"
)

// DrCOMDealer defines the keep-alive interface shared by U31 and U62.
type DrCOMDealer interface {
	SendAlivePkt1() error
	SendAlivePkt2() error
	Close() error
}

var (
	_ DrCOMDealer = (*U31Dealer)(nil)
	_ DrCOMDealer = (*U62Dealer)(nil)
)

// Both dialects negotiate the same version and exchange the same two
// 40-byte packets. Each response supplies the flux for the following step.
type keepAlive struct {
	udp           *udp.Dealer
	localIP       net.IP
	clientVersion [2]byte
	pktID         byte
	flux          uint32
}

func newKeepAlive(ip net.IP, gatewayIP string, gatewayPort, timeout int) (*keepAlive, error) {
	u, err := udp.NewDealer(gatewayIP, gatewayPort, ip.String(), timeout)
	if err != nil {
		return nil, err
	}
	return &keepAlive{udp: u, localIP: ip.To4(), clientVersion: DefaultClientVersion}, nil
}

func (d *keepAlive) Close() error {
	return d.udp.Close()
}

// ResetKeepAlive clears the negotiated state before a new authentication attempt.
func (d *keepAlive) ResetKeepAlive() {
	d.clientVersion = DefaultClientVersion
	d.pktID = 0
	d.flux = 0
}

func (d *keepAlive) SendAlivePkt1() error {
	return d.sendAlivePacket(context.Background(), MiscStep1)
}

func (d *keepAlive) SendAlivePkt2() error {
	return d.sendAlivePacket(context.Background(), MiscStep3)
}

// KeepAlive sends a complete pair, including version negotiation if requested.
func (d *keepAlive) KeepAlive(ctx context.Context) error {
	if err := d.sendAlivePacket(ctx, MiscStep1); err != nil {
		return fmt.Errorf("alive pkt1: %w", err)
	}
	if err := d.sendAlivePacket(ctx, MiscStep3); err != nil {
		return fmt.Errorf("alive pkt2: %w", err)
	}
	return nil
}

func (d *keepAlive) sendAlivePacket(ctx context.Context, step byte) error {
	const maxFileRetries = 10
	pkt := make([]byte, 40)
	pkt[0], pkt[1], pkt[2] = CodeMisc, d.pktID, byte(len(pkt))
	pkt[4], pkt[5] = 0x0b, step
	pkt[8], pkt[9] = 0xde, 0xad
	binary.LittleEndian.PutUint32(pkt[16:20], d.flux)
	if step == MiscStep3 {
		copy(pkt[28:32], d.localIP)
	}

	for attempt := 0; ; attempt++ {
		copy(pkt[6:8], d.clientVersion[:])
		recv, err := d.udp.SendWithRetryContext(ctx, pkt)
		if err != nil {
			return err
		}
		if len(recv) < 8 || recv[0] != CodeMisc {
			return fmt.Errorf("invalid misc response (%d bytes)", len(recv))
		}
		if step == MiscStep1 && recv[5] == MiscFile {
			if attempt == maxFileRetries {
				return fmt.Errorf("too many misc file replies")
			}
			copy(d.clientVersion[:], recv[6:8])
			continue
		}
		if len(recv) < 20 || recv[5] != step+1 {
			return fmt.Errorf("invalid misc response: step=%#x length=%d", recv[5], len(recv))
		}
		d.flux = binary.LittleEndian.Uint32(recv[16:20])
		d.pktID++
		return nil
	}
}
