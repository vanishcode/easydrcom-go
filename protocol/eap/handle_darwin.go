package eap

import (
	"encoding/binary"
	"fmt"
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type filterInstruction = syscall.BpfInsn

type bpfDevice struct {
	packetFD
	buf, pending []byte
}

func openPacketHandle(nic string, mac net.HardwareAddr) (packetHandle, error) {
	if len(nic) == 0 || len(nic) >= unix.IFNAMSIZ {
		return nil, fmt.Errorf("invalid interface name")
	}
	// Each /dev/bpfN can be held by just one process.
	for i := 0; ; i++ {
		path := fmt.Sprintf("/dev/bpf%d", i)
		fd, err := unix.Open(path, unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err == unix.EBUSY {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("open %s: %w", path, err)
		}
		size, err := configureBPF(fd, nic, mac)
		if err != nil {
			unix.Close(fd)
			return nil, fmt.Errorf("configure %s: %w", path, err)
		}
		return &bpfDevice{packetFD: packetFD{fd}, buf: make([]byte, size)}, nil
	}
}

func configureBPF(fd int, nic string, mac net.HardwareAddr) (int, error) {
	if err := syscall.SetBpfInterface(fd, nic); err != nil {
		return 0, err
	}
	link, err := unix.IoctlGetInt(fd, unix.BIOCGDLT)
	if err != nil {
		return 0, err
	}
	if link != unix.DLT_EN10MB {
		return 0, fmt.Errorf("expected an Ethernet interface")
	}
	if err := syscall.SetBpf(fd, eapFilter(mac)); err != nil {
		return 0, err
	}
	if err := unix.IoctlSetPointerInt(fd, unix.BIOCSHDRCMPLT, 1); err != nil {
		return 0, err
	}
	if err := unix.IoctlSetPointerInt(fd, unix.BIOCIMMEDIATE, 1); err != nil {
		return 0, err
	}
	// BPF requires reads of exactly the kernel's buffer size.
	return unix.IoctlGetInt(fd, unix.BIOCGBLEN)
}

func (p *bpfDevice) ReadPacketData(timeout time.Duration) ([]byte, error) {
	if len(p.pending) == 0 {
		n, err := p.read(p.buf, timeout)
		if err != nil || n == 0 {
			return nil, err
		}
		p.pending = p.buf[:n]
	}
	// A single read can contain several records. bh_hdrlen includes link-layer
	// alignment padding and can differ from the Go struct size.
	var hdr unix.BpfHdr
	_, err := binary.Decode(p.pending, binary.NativeEndian, &hdr)
	start, end := int(hdr.Hdrlen), int(hdr.Hdrlen)+int(hdr.Caplen)
	if err != nil || start < 18 || hdr.Caplen > hdr.Datalen || end > len(p.pending) {
		p.pending = nil
		return nil, fmt.Errorf("invalid BPF record")
	}
	frame := p.pending[start:end]
	next := (end + unix.BPF_ALIGNMENT - 1) &^ (unix.BPF_ALIGNMENT - 1)
	p.pending = p.pending[min(next, len(p.pending)):]
	return frame, nil
}
