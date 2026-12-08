package plainssh

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Message numbers from RFC 4253 (transport layer) and RFC 4254 (connection layer).
const (
	msgDisconnect      = 1
	msgIgnore          = 2
	msgUnimplemented   = 3
	msgDebug           = 4
	msgServiceRequest  = 5
	msgServiceAccept   = 6
	msgExtInfo         = 7
	msgKexInit         = 20
	msgNewKeys         = 21
	msgUserauthRequest = 50
	msgUserauthSuccess = 52

	msgGlobalRequest  = 80
	msgRequestSuccess = 81
	msgRequestFailure = 82

	msgChannelOpen             = 90
	msgChannelOpenConfirmation = 91
	msgChannelOpenFailure      = 92
	msgChannelWindowAdjust     = 93
	msgChannelData             = 94
	msgChannelExtendedData     = 95
	msgChannelEOF              = 96
	msgChannelClose            = 97
	msgChannelRequest          = 98
	msgChannelSuccess          = 99
	msgChannelFailure          = 100
)

const (
	// Without a cipher, packets are padded to a multiple of 8 bytes (RFC 4253 section 6).
	blockSize  = 8
	minPadding = 4
	// Upper bound on a single packet, matching maxPacketLength in Microsoft's dev-tunnels-ssh.
	maxPacketLength = 1 << 20
)

var errMalformed = errors.New("plainssh: malformed packet")

// writePacket concatenates parts into one payload and writes it in the unencrypted
// RFC 4253 format: uint32 packet length, 1-byte padding length, payload, padding. No MAC.
func writePacket(w io.Writer, parts ...[]byte) error {
	payloadLen := 0
	for _, part := range parts {
		payloadLen += len(part)
	}
	padding := blockSize - (5+payloadLen)%blockSize
	if padding < minPadding {
		padding += blockSize
	}
	packetLen := 1 + payloadLen + padding
	if packetLen > maxPacketLength {
		return fmt.Errorf("plainssh: packet length %d exceeds the limit %d", packetLen, maxPacketLength)
	}
	// Padding stays zeroed: the session is unencrypted, so random padding buys nothing.
	buf := make([]byte, 4+packetLen)
	binary.BigEndian.PutUint32(buf, uint32(packetLen))
	buf[4] = byte(padding)
	offset := 5
	for _, part := range parts {
		offset += copy(buf[offset:], part)
	}
	_, err := w.Write(buf)
	return err
}

// readPacket reads one packet and returns its payload.
func readPacket(r io.Reader) ([]byte, error) {
	var head [5]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, err
	}
	packetLen := binary.BigEndian.Uint32(head[:4])
	padding := uint32(head[4])
	if packetLen > maxPacketLength || padding < minPadding || packetLen < 1+padding+1 {
		return nil, fmt.Errorf("%w: packet length %d, padding %d", errMalformed, packetLen, padding)
	}
	rest := make([]byte, packetLen-1)
	if _, err := io.ReadFull(r, rest); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return rest[:uint32(len(rest))-padding], nil
}

// builder assembles a payload from SSH data types.
type builder struct {
	buf []byte
}

func newBuilder(msgType byte) *builder {
	return &builder{buf: []byte{msgType}}
}

func (b *builder) byte(v byte) *builder {
	b.buf = append(b.buf, v)
	return b
}

func (b *builder) bool(v bool) *builder {
	if v {
		return b.byte(1)
	}
	return b.byte(0)
}

func (b *builder) uint32(v uint32) *builder {
	b.buf = binary.BigEndian.AppendUint32(b.buf, v)
	return b
}

func (b *builder) str(v string) *builder {
	b.uint32(uint32(len(v)))
	b.buf = append(b.buf, v...)
	return b
}

func (b *builder) raw(v []byte) *builder {
	b.buf = append(b.buf, v...)
	return b
}

func (b *builder) bytes() []byte {
	return b.buf
}

// parser decodes a payload sequentially. Reading past the end sets err, after which
// every read returns a zero value.
type parser struct {
	buf []byte
	err error
}

func (p *parser) take(n int) []byte {
	if p.err != nil {
		return nil
	}
	if n < 0 || n > len(p.buf) {
		p.err = errMalformed
		return nil
	}
	out := p.buf[:n]
	p.buf = p.buf[n:]
	return out
}

func (p *parser) byte() byte {
	b := p.take(1)
	if b == nil {
		return 0
	}
	return b[0]
}

func (p *parser) bool() bool {
	return p.byte() != 0
}

func (p *parser) uint32() uint32 {
	b := p.take(4)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint32(b)
}

func (p *parser) strBytes() []byte {
	n := p.uint32()
	if p.err != nil {
		return nil
	}
	if uint64(n) > uint64(len(p.buf)) {
		p.err = errMalformed
		return nil
	}
	return p.take(int(n))
}

func (p *parser) str() string {
	return string(p.strBytes())
}

func (p *parser) rest() []byte {
	if p.err != nil {
		return nil
	}
	out := p.buf
	p.buf = nil
	return out
}
