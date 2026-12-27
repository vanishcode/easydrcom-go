package eap

import "encoding/binary"

// Frame and header sizes.
const (
	FrameSize      = 0x60 // 96 bytes
	MD5ValueSize   = 0x10 // 16 bytes
	EtherAddrLen   = 6
	EtherHeaderLen = 14
	EtherType8021X = 0x888e
)

// EAPOL types.
const (
	EAPOLTypeEAPPacket = 0x00
	EAPOLTypeStart     = 0x01
	EAPOLTypeLogoff    = 0x02
)

// EAP codes.
const (
	EAPCodeRequest  = 0x01
	EAPCodeResponse = 0x02
	EAPCodeSuccess  = 0x03
	EAPCodeFailure  = 0x04
)

// EAP types.
const (
	EAPTypeIdentity     = 0x01
	EAPTypeNotification = 0x02
	EAPTypeMD5Challenge = 0x04
)

// BuildEtherHeader builds a 14-byte Ethernet header for 802.1X.
func BuildEtherHeader(dstMAC, srcMAC []byte) []byte {
	hdr := make([]byte, EtherHeaderLen)
	copy(hdr[0:6], dstMAC)
	copy(hdr[6:12], srcMAC)
	binary.BigEndian.PutUint16(hdr[12:14], EtherType8021X)
	return hdr
}

// The fixed-size DrCOM frames are zero-padded after the EAPOL payload.
func newFrame(dstMAC, srcMAC []byte, kind byte) []byte {
	pkt := make([]byte, FrameSize)
	copy(pkt, BuildEtherHeader(dstMAC, srcMAC))
	pkt[EtherHeaderLen] = 1 // 802.1X-2001
	pkt[EtherHeaderLen+1] = kind
	return pkt
}

func BuildEAPOLStart(dstMAC, srcMAC []byte) []byte {
	return newFrame(dstMAC, srcMAC, EAPOLTypeStart)
}

func BuildEAPOLLogoff(dstMAC, srcMAC []byte) []byte {
	return newFrame(dstMAC, srcMAC, EAPOLTypeLogoff)
}

func newResponse(dstMAC, srcMAC []byte, id, kind byte, length uint16) []byte {
	pkt := newFrame(dstMAC, srcMAC, EAPOLTypeEAPPacket)
	const off = EtherHeaderLen
	binary.BigEndian.PutUint16(pkt[off+2:off+4], length)
	pkt[off+4], pkt[off+5] = EAPCodeResponse, id
	binary.BigEndian.PutUint16(pkt[off+6:off+8], length)
	pkt[off+8] = kind
	return pkt
}

// BuildResponseIdentity returns nil if the identity cannot fit in a frame.
func BuildResponseIdentity(dstMAC, srcMAC []byte, eapID byte, respID []byte) []byte {
	const start = EtherHeaderLen + 9
	if len(respID) > FrameSize-start {
		return nil
	}
	pkt := newResponse(dstMAC, srcMAC, eapID, EAPTypeIdentity, uint16(5+len(respID)))
	copy(pkt[start:], respID)
	return pkt
}

const md5ExtraOffset = EtherHeaderLen + 10 + MD5ValueSize

// BuildResponseMD5Challenge returns nil for an invalid digest or oversized identity.
func BuildResponseMD5Challenge(dstMAC, srcMAC []byte, eapID byte, md5Value []byte, extraData []byte) []byte {
	if len(md5Value) != MD5ValueSize || len(extraData) > FrameSize-md5ExtraOffset {
		return nil
	}
	length := uint16(6 + MD5ValueSize + len(extraData))
	pkt := newResponse(dstMAC, srcMAC, eapID, EAPTypeMD5Challenge, length)
	pkt[EtherHeaderLen+9] = MD5ValueSize
	copy(pkt[EtherHeaderLen+10:md5ExtraOffset], md5Value)
	copy(pkt[md5ExtraOffset:], extraData)
	return pkt
}

// EAPHeader holds key fields from a received EAP frame.
type EAPHeader struct {
	EAPOLType    byte
	EAPCode      byte
	EAPID        byte
	EAPLength    uint16
	EAPType      byte
	MD5ValueSize byte
	MD5Value     []byte
}

// ParseEAPHeaderFrom validates both length fields before inspecting the body.
// Ethernet padding is outside the EAPOL payload and cannot complete a challenge.
func ParseEAPHeaderFrom(data []byte) *EAPHeader {
	const off = EtherHeaderLen
	if len(data) < off+8 || binary.BigEndian.Uint16(data[12:14]) != EtherType8021X || data[off+1] != EAPOLTypeEAPPacket {
		return nil
	}
	length := binary.BigEndian.Uint16(data[off+2 : off+4])
	if length < 4 || int(length) > len(data)-off-4 || binary.BigEndian.Uint16(data[off+6:off+8]) != length {
		return nil
	}
	h := &EAPHeader{
		EAPOLType: data[off+1],
		EAPCode:   data[off+4],
		EAPID:     data[off+5],
		EAPLength: length,
	}
	switch h.EAPCode {
	case EAPCodeSuccess, EAPCodeFailure:
		// RFC 3748 section 4.2: terminal packets have no Type or Type-Data.
		if length != 4 {
			return nil
		}
	case EAPCodeRequest, EAPCodeResponse:
		if length < 5 {
			return nil
		}
		h.EAPType = data[off+8]
		if h.EAPType == EAPTypeMD5Challenge {
			if length < 6+MD5ValueSize || data[off+9] != MD5ValueSize {
				return nil
			}
			h.MD5ValueSize = MD5ValueSize
			h.MD5Value = append([]byte(nil), data[off+10:off+10+MD5ValueSize]...)
		}
	default:
		return nil
	}
	return h
}

// ExtractNotification returns the message of a complete Notification request.
func ExtractNotification(data []byte) string {
	h := ParseEAPHeaderFrom(data)
	if h == nil || h.EAPCode != EAPCodeRequest || h.EAPType != EAPTypeNotification {
		return ""
	}
	return string(data[EtherHeaderLen+9 : EtherHeaderLen+4+int(h.EAPLength)])
}
