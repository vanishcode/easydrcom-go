package drcom

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"time"

	"github.com/vanishcode/easydrcom-go/util"
)

var u31Log = util.NewLogger(util.SectionU31)

// U31Dealer implements the DrCOM U31.R0 protocol (full login + keep-alive).
type U31Dealer struct {
	*keepAlive
	localMAC      net.HardwareAddr
	username      string
	password      string
	hostname      string
	kernelVersion string

	challenge []byte
	loginMD5A []byte
	authInfo  []byte
}

func NewU31Dealer(mac net.HardwareAddr, ip net.IP, username, password, gatewayIP string, gatewayPort int, hostname, kernelVersion string, udpTimeout int) (*U31Dealer, error) {
	if len(mac) != 6 {
		return nil, fmt.Errorf("U31 requires a 6-byte MAC address")
	}
	if len(username) == 0 || len(username) > 36 {
		return nil, fmt.Errorf("U31 username must be 1-36 bytes")
	}
	k, err := newKeepAlive(ip, gatewayIP, gatewayPort, udpTimeout)
	if err != nil {
		return nil, err
	}

	return &U31Dealer{
		keepAlive:     k,
		localMAC:      bytes.Clone(mac),
		username:      username,
		password:      password,
		hostname:      hostname,
		kernelVersion: kernelVersion,
	}, nil
}

// Login starts a fresh session. Never reuse authentication data on redial.
func (d *U31Dealer) Login(ctx context.Context) error {
	d.reset()
	if err := d.startRequest(ctx); err != nil {
		return err
	}
	_, err := d.sendLoginAuth(ctx)
	return err
}

func (d *U31Dealer) reset() {
	d.challenge, d.loginMD5A, d.authInfo = nil, nil, nil
	d.ResetKeepAlive()
}

// The gateway may send a notification in place of a challenge or alive reply.
func (d *U31Dealer) request(ctx context.Context, pkt []byte) ([]byte, error) {
	const maxNotifications = 2
	for attempt := 0; ; attempt++ {
		recv, err := d.udp.SendWithRetryContext(ctx, pkt)
		if err != nil {
			return nil, err
		}
		if recv[0] != CodeNotification {
			return recv, nil
		}
		if attempt == maxNotifications {
			return nil, fmt.Errorf("too many gateway notifications")
		}
	}
}

func (d *U31Dealer) StartRequest() error {
	return d.startRequest(context.Background())
}

func (d *U31Dealer) startRequest(ctx context.Context) error {
	d.challenge = nil
	recv, err := d.request(ctx, BuildStartRequest())
	if err != nil {
		return fmt.Errorf("start request: %w", err)
	}
	d.challenge, err = ParseStartResponse(recv)
	return err
}

func (d *U31Dealer) SendLoginAuth() (*LoginResult, error) {
	return d.sendLoginAuth(context.Background())
}

func (d *U31Dealer) sendLoginAuth(ctx context.Context) (*LoginResult, error) {
	d.loginMD5A, d.authInfo = nil, nil
	if len(d.challenge) == 0 {
		return nil, fmt.Errorf("no challenge available")
	}

	pkt := d.buildLoginPacket()
	recv, err := d.udp.SendWithRetryContext(ctx, pkt)
	if err != nil {
		return nil, fmt.Errorf("login auth: %w", err)
	}

	result, err := ParseLoginResponse(recv)
	if err != nil {
		return nil, err
	}

	d.loginMD5A = bytes.Clone(pkt[4:20])
	d.authInfo = bytes.Clone(result.AuthInfo)
	u31Log.Info("Login auth succeeded",
		"usedTime", fmt.Sprintf("%d min", result.TotalTime),
		"usedFlux", fmt.Sprintf("%.2f MB", float64(result.TotalFlux)/1024.0),
		"balance", fmt.Sprintf("%.2f RMB", float64(result.Balance)/100.0))
	return result, nil
}

// KeepAlive refreshes U31 authentication before the shared misc exchange.
func (d *U31Dealer) KeepAlive(ctx context.Context) error {
	if _, err := d.sendAliveRequest(ctx); err != nil {
		return err
	}
	return d.keepAlive.KeepAlive(ctx)
}

func (d *U31Dealer) SendAliveRequest() (*AliveInfo, error) {
	return d.sendAliveRequest(context.Background())
}

func (d *U31Dealer) sendAliveRequest(ctx context.Context) (*AliveInfo, error) {
	if len(d.authInfo) == 0 {
		return nil, fmt.Errorf("not authenticated")
	}
	pkt := make([]byte, 38)
	pkt[0] = CodeAliveRequest
	copy(pkt[1:17], d.loginMD5A)
	copy(pkt[20:36], d.authInfo)
	binary.LittleEndian.PutUint16(pkt[36:], uint16(time.Now().Unix()%86400))
	recv, err := d.request(ctx, pkt)
	if err != nil {
		return nil, fmt.Errorf("alive request: %w", err)
	}
	info, err := ParseAliveResponse(recv)
	if err != nil {
		return nil, err
	}
	u31Log.Info("Keep alive succeeded",
		"onlineTime", fmt.Sprintf("%d s", info.OnlineTime),
		"usedTime", fmt.Sprintf("%d min", info.TotalTime),
		"usedFlux", fmt.Sprintf("%.2f MB", float64(info.TotalFlux)/1024.0),
		"balance", fmt.Sprintf("%.4f RMB", float64(info.Balance)/10000.0))
	return info, nil
}

// Logout uses a new challenge, even if the final keep-alive fails.
func (d *U31Dealer) Logout(ctx context.Context) error {
	defer d.reset()
	if len(d.authInfo) == 0 {
		return nil
	}
	// Leave time for the actual logout if the gateway has stopped responding.
	probe, cancel := context.WithTimeout(ctx, 2*time.Second)
	_, err := d.sendAliveRequest(probe)
	cancel()
	if err != nil {
		u31Log.Warn("Final keep-alive failed", "err", err)
	}
	if err := d.startRequest(ctx); err != nil {
		return err
	}
	return d.sendLogoutAuth(ctx)
}

func (d *U31Dealer) SendLogoutAuth() error {
	defer d.reset()
	return d.sendLogoutAuth(context.Background())
}

func (d *U31Dealer) sendLogoutAuth(ctx context.Context) error {
	if len(d.challenge) == 0 || len(d.authInfo) == 0 {
		return fmt.Errorf("not authenticated")
	}
	recv, err := d.udp.SendWithRetryContext(ctx, d.buildLogoutPacket())
	if err != nil {
		return fmt.Errorf("logout auth: %w", err)
	}
	if recv[0] != CodeLoginSuccess {
		return fmt.Errorf("logout failed: code 0x%02x", recv[0])
	}
	return nil
}

// Login and logout share the first 64 bytes, including the zero-padded
// username, two configuration bytes and the masked MAC address.
func (d *U31Dealer) putAuthHeader(pkt []byte, code byte) {
	pkt[0], pkt[1], pkt[3] = code, 1, byte(len(d.username)+20)
	input := make([]byte, 0, 2+len(d.challenge)+len(d.password))
	input = append(input, code, 1)
	input = append(input, d.challenge...)
	digest := util.MD5Sum(append(input, d.password...))
	copy(pkt[4:20], digest[:])
	copy(pkt[20:56], d.username)
	for i, b := range d.localMAC {
		pkt[58+i] = b ^ digest[i]
	}
}

func (d *U31Dealer) buildLoginPacket() []byte {
	pkt := make([]byte, 330)
	d.putAuthHeader(pkt, CodeLoginAuth)

	// MD5B covers the password, challenge and four trailing zeros.
	input := make([]byte, 0, 1+len(d.password)+len(d.challenge)+4)
	input = append(input, 1)
	input = append(input, d.password...)
	input = append(input, d.challenge...)
	md5b := util.MD5Sum(append(input, 0, 0, 0, 0))
	copy(pkt[64:80], md5b[:])
	pkt[80] = 1 // one of four NIC slots
	copy(pkt[81:85], d.localIP)

	// The tail is used only for the checksum, then overwritten on the wire.
	copy(pkt[97:101], md5ChecksumTail)
	checksum := util.MD5Sum(pkt[:101])
	copy(pkt[97:105], checksum[:8])
	pkt[105] = 1 // IP Dog
	copy(pkt[110:142], d.hostname)
	// DNS, DHCP and OS fields are zero except for the final OS marker.
	pkt[181] = 2
	copy(pkt[182:214], d.kernelVersion)

	copy(pkt[310:314], []byte{0x0a, 0x00, 0x02, 0x0c})
	copy(pkt[314:318], checksum[10:14])
	copy(pkt[320:326], d.localMAC)
	return pkt
}

func (d *U31Dealer) buildLogoutPacket() []byte {
	pkt := make([]byte, 80)
	d.putAuthHeader(pkt, CodeLogoutAuth)
	copy(pkt[64:], d.authInfo)
	return pkt
}
