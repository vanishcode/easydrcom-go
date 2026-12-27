package eap

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func bpfRecord(t *testing.T, frame []byte) []byte {
	t.Helper()
	const headerLen = 22
	hdr := unix.BpfHdr{Caplen: uint32(len(frame)), Datalen: uint32(len(frame)), Hdrlen: headerLen}
	buf := make([]byte, headerLen+len(frame))
	if _, err := binary.Encode(buf, binary.NativeEndian, hdr); err != nil {
		t.Fatal(err)
	}
	copy(buf[headerLen:], frame)
	return buf
}

func TestBPFReadBatch(t *testing.T) {
	first := eapFrame(EAPCodeRequest, 1, EAPTypeIdentity)
	last := eapFrame(EAPCodeSuccess, 2)
	buf := bpfRecord(t, first)
	for len(buf)%unix.BPF_ALIGNMENT != 0 {
		buf = append(buf, 0)
	}
	buf = append(buf, bpfRecord(t, last)...)
	// Exercise the native poll/read path without opening a live BPF device.
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	d := bpfDevice{packetFD: packetFD{fds[0]}, buf: make([]byte, len(buf))}
	tx := packetFD{fds[1]}
	defer d.Close()
	defer tx.Close()
	if err := tx.WritePacketData(buf); err != nil {
		t.Fatal(err)
	}
	for _, want := range [][]byte{first, last} {
		if got, err := d.ReadPacketData(time.Second); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("got %x, %v, want %x", got, err, want)
		}
	}
	if got, err := d.ReadPacketData(time.Millisecond); err != nil || got != nil {
		t.Fatalf("unexpected data after the last record: %x, %v", got, err)
	}
}

func TestBPFReadTruncatedRecord(t *testing.T) {
	record := bpfRecord(t, eapFrame(EAPCodeSuccess, 2))
	for i := 1; i < len(record); i++ {
		d := bpfDevice{pending: record[:i]}
		if _, err := d.ReadPacketData(0); err == nil || len(d.pending) != 0 {
			t.Fatalf("did not discard truncated record of length %d", i)
		}
	}
}
