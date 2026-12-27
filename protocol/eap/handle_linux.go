package eap

import (
	"encoding/binary"
	"fmt"
	"net"
	"time"

	"golang.org/x/sys/unix"
)

type filterInstruction = unix.SockFilter

type packetSocket struct {
	packetFD
	buf [snapLen]byte
}

func openPacketHandle(nic string, mac net.HardwareAddr) (packetHandle, error) {
	iface, err := net.InterfaceByName(nic)
	if err != nil {
		return nil, err
	}
	// Protocol zero prevents reception before the filter and interface are set.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		if err == unix.EPERM || err == unix.EACCES {
			return nil, fmt.Errorf("AF_PACKET requires CAP_NET_RAW: %w", err)
		}
		return nil, fmt.Errorf("AF_PACKET socket: %w", err)
	}
	if err := bindEAP(fd, iface.Index, mac); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return &packetSocket{packetFD: packetFD{fd}}, nil
}

func bindEAP(fd, index int, mac net.HardwareAddr) error {
	filter := eapFilter(mac)
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &prog); err != nil {
		return fmt.Errorf("attach EAP filter: %w", err)
	}
	// sockaddr_ll.sll_protocol is in network byte order, including on big-endian MIPS.
	var proto [2]byte
	binary.BigEndian.PutUint16(proto[:], EtherType8021X)
	addr := &unix.SockaddrLinklayer{Ifindex: index, Protocol: binary.NativeEndian.Uint16(proto[:])}
	if err := unix.Bind(fd, addr); err != nil {
		return fmt.Errorf("bind AF_PACKET: %w", err)
	}
	bound, err := unix.Getsockname(fd)
	if err != nil {
		return err
	}
	if link, ok := bound.(*unix.SockaddrLinklayer); !ok || link.Hatype != unix.ARPHRD_ETHER {
		return fmt.Errorf("expected an Ethernet interface")
	}
	return nil
}

func (p *packetSocket) ReadPacketData(timeout time.Duration) ([]byte, error) {
	n, err := p.read(p.buf[:], timeout)
	if err != nil || n == 0 {
		return nil, err
	}
	return p.buf[:n], nil
}
