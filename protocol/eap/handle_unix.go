//go:build linux || darwin

package eap

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"

	"golang.org/x/sys/unix"
)

// Both kernels run classic BPF. Only admit EAPOL addressed to this client.
// A failed comparison jumps to the final reject instruction.
func eapFilter(mac net.HardwareAddr) []filterInstruction {
	const equal = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
	return []filterInstruction{
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 12},
		{Code: equal, K: EtherType8021X, Jf: 5},
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0},
		{Code: equal, K: binary.BigEndian.Uint32(mac[:4]), Jf: 3},
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 4},
		{Code: equal, K: uint32(binary.BigEndian.Uint16(mac[4:])), Jf: 1},
		{Code: unix.BPF_RET | unix.BPF_K, K: snapLen},
		{Code: unix.BPF_RET | unix.BPF_K, K: 0},
	}
}

// The session closes the descriptor only after the authentication worker exits.
type packetFD struct{ fd int }

func (p *packetFD) Close() {
	if p.fd >= 0 {
		unix.Close(p.fd)
		p.fd = -1
	}
}

// Both descriptors are bound to an interface and expect a full Ethernet header.
func (p *packetFD) WritePacketData(frame []byte) error {
	n, err := unix.Write(p.fd, frame)
	if err == nil && n != len(frame) {
		return io.ErrShortWrite
	}
	return err
}

func (p *packetFD) read(buf []byte, timeout time.Duration) (int, error) {
	fds := []unix.PollFd{{Fd: int32(p.fd), Events: unix.POLLIN}}
	ms := int((timeout + time.Millisecond - 1) / time.Millisecond)
	n, err := unix.Poll(fds, ms)
	if err == unix.EINTR || (err == nil && n == 0) {
		return 0, nil // let the caller recheck cancellation and its deadline
	}
	if err != nil {
		return 0, err
	}
	if fds[0].Revents&unix.POLLIN == 0 {
		return 0, fmt.Errorf("EAP poll failed (events %#x)", fds[0].Revents)
	}
	n, err = unix.Read(p.fd, buf)
	if err == unix.EINTR || err == unix.EAGAIN {
		return 0, nil
	}
	if err == nil && n == 0 {
		return 0, io.EOF
	}
	return n, err
}
