package http3

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"

	"github.com/nukilabs/quic-go"
	"github.com/nukilabs/quic-go/http3/qlog"
	"github.com/nukilabs/quic-go/qlogwriter"
	"github.com/nukilabs/quic-go/quicvarint"
)

// FrameType is the frame type of a HTTP/3 frame
type FrameType uint64

type frame any

var errPriorityUpdateForPush = errors.New("http3: PRIORITY_UPDATE frame for push")

// The maximum length of an encoded HTTP/3 frame header is 16:
// The frame has a type and length field, both QUIC varints (maximum 8 bytes in length)
const frameHeaderLen = 16

type countingByteReader struct {
	quicvarint.Reader
	NumRead int
}

func (r *countingByteReader) ReadByte() (byte, error) {
	b, err := r.Reader.ReadByte()
	if err == nil {
		r.NumRead++
	}
	return b, err
}

func (r *countingByteReader) Reset() {
	r.NumRead = 0
}

type frameParser struct {
	r         io.Reader
	streamID  quic.StreamID
	closeConn func(quic.ApplicationErrorCode, string) error

	remaining uint64 // payload bytes of the current frame that weren't read yet
	isData    bool   // whether the current frame is a DATA frame
}

// Read reads the payload of the current frame.
// It returns io.EOF at the end of the payload, and io.ErrUnexpectedEOF if the stream ends before.
func (p *frameParser) Read(b []byte) (int, error) {
	if p.remaining == 0 {
		return 0, io.EOF
	}
	n, err := p.r.Read(b[:min(uint64(len(b)), p.remaining)])
	p.remaining -= uint64(n)
	if errors.Is(err, io.EOF) && p.remaining > 0 {
		return n, p.truncated()
	}
	return n, err
}

// HasMoreData reports whether the payload of the current DATA frame wasn't read completely.
func (p *frameParser) HasMoreData() bool {
	return p.isData && p.remaining > 0
}

// truncated closes the connection: when a stream terminates cleanly inside a frame,
// the receiver must close the connection with H3_FRAME_ERROR (RFC 9114, Section 7.1).
func (p *frameParser) truncated() error {
	p.closeConn(quic.ApplicationErrorCode(ErrCodeFrameError), "")
	return io.ErrUnexpectedEOF
}

func (p *frameParser) ParseNext(qlogger qlogwriter.Recorder) (frame, error) {
	p.isData = false
	r := &countingByteReader{Reader: quicvarint.NewReader(p.r)}
	for {
		t, err := quicvarint.Read(r)
		if err != nil {
			// the stream may only end between two frames
			if errors.Is(err, io.EOF) && r.NumRead > 0 {
				return nil, p.truncated()
			}
			return nil, err
		}
		l, err := quicvarint.Read(r)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil, p.truncated()
			}
			return nil, err
		}
		p.remaining = l

		// We don't support server push, so we skip CANCEL_PUSH, PUSH_PROMISE and MAX_PUSH_ID frames,
		// the same way we skip unknown frame types.
		// In some cases, RFC 9114 requires these frames to be treated as a connection error.
		// We deliberately don't implement these checks, since they'd only catch a misbehaving peer.
		switch t {
		case 0x0: // DATA
			p.isData = true
			if qlogger != nil {
				qlogger.RecordEvent(qlog.FrameParsed{
					StreamID: p.streamID,
					Raw: qlog.RawInfo{
						Length:        int(l) + r.NumRead,
						PayloadLength: int(l),
					},
					Frame: qlog.Frame{Frame: qlog.DataFrame{}},
				})
			}
			return &dataFrame{Length: l}, nil
		case 0x1: // HEADERS
			return &headersFrame{
				Length:    l,
				headerLen: r.NumRead,
			}, nil
		case 0x4: // SETTINGS
			return parseSettingsFrame(p, l, r.NumRead, p.streamID, qlogger)
		case 0x3: // unsupported: CANCEL_PUSH
			if qlogger != nil {
				qlogger.RecordEvent(qlog.FrameParsed{
					StreamID: p.streamID,
					Raw:      qlog.RawInfo{Length: r.NumRead + int(l), PayloadLength: int(l)},
					Frame:    qlog.Frame{Frame: qlog.CancelPushFrame{}},
				})
			}
		case 0x5: // unsupported: PUSH_PROMISE
			if qlogger != nil {
				qlogger.RecordEvent(qlog.FrameParsed{
					StreamID: p.streamID,
					Raw:      qlog.RawInfo{Length: r.NumRead + int(l), PayloadLength: int(l)},
					Frame:    qlog.Frame{Frame: qlog.PushPromiseFrame{}},
				})
			}
		case 0x7: // GOAWAY
			return parseGoAwayFrame(p, l, r.NumRead, p.streamID, qlogger)
		case frameTypePriorityUpdateRequest: // PRIORITY_UPDATE for a request stream
			return parsePriorityUpdateFrame(p, l, r.NumRead, p.streamID, qlogger)
		case 0xf0701: // PRIORITY_UPDATE for a push stream
			return nil, errPriorityUpdateForPush
		case 0xd: // unsupported: MAX_PUSH_ID
			if qlogger != nil {
				qlogger.RecordEvent(qlog.FrameParsed{
					StreamID: p.streamID,
					Raw:      qlog.RawInfo{Length: r.NumRead + int(l), PayloadLength: int(l)},
					Frame:    qlog.Frame{Frame: qlog.MaxPushIDFrame{}},
				})
			}
		case 0x2, 0x6, 0x8, 0x9: // reserved frame types
			if qlogger != nil {
				qlogger.RecordEvent(qlog.FrameParsed{
					StreamID: p.streamID,
					Raw:      qlog.RawInfo{Length: r.NumRead + int(l), PayloadLength: int(l)},
					Frame:    qlog.Frame{Frame: qlog.ReservedFrame{Type: t}},
				})
			}
			p.closeConn(quic.ApplicationErrorCode(ErrCodeFrameUnexpected), "")
			return nil, fmt.Errorf("http3: reserved frame type: %d", t)
		default:
			// unknown frame types
			if qlogger != nil {
				qlogger.RecordEvent(qlog.FrameParsed{
					StreamID: p.streamID,
					Raw:      qlog.RawInfo{Length: r.NumRead + int(l), PayloadLength: int(l)},
					Frame:    qlog.Frame{Frame: qlog.UnknownFrame{Type: t}},
				})
			}
		}

		// skip over the payload
		if _, err := io.CopyN(io.Discard, p, int64(l)); err != nil {
			return nil, err
		}
		r.Reset()
	}
}

type dataFrame struct {
	Length uint64
}

func (f *dataFrame) Append(b []byte) []byte {
	b = quicvarint.Append(b, 0x0)
	return quicvarint.Append(b, f.Length)
}

type headersFrame struct {
	Length    uint64
	headerLen int // number of bytes read for type and length field
}

func (f *headersFrame) Append(b []byte) []byte {
	b = quicvarint.Append(b, 0x1)
	return quicvarint.Append(b, f.Length)
}

const (
	// SETTINGS_MAX_FIELD_SECTION_SIZE
	settingMaxFieldSectionSize = 0x6
	// Extended CONNECT, RFC 9220
	settingExtendedConnect = 0x8
	// HTTP Datagrams, RFC 9297
	settingDatagram = 0x33
)

// Exported setting identifiers, used by callers that want full control over the
// SETTINGS frame (contents and order) for fingerprinting purposes.
const (
	// QPACK maximum table capacity, RFC 9204
	SettingQpackMaxTableCapacity = 0x1
	// Maximum field section size, RFC 9114
	SettingMaxFieldSectionSize = 0x6
	// QPACK blocked streams, RFC 9204
	SettingQpackBlockedStreams = 0x7
	// Extended CONNECT, RFC 9220
	SettingExtendedConnect = 0x8
	// HTTP Datagrams, RFC 9297
	SettingH3Datagram = 0x33
	// Enable Metadata, draft-beky-httpbis-metadata-02
	SettingEnableMetadata = 0x4d44
	// GREASE identifier, draft-edm-protocol-greasing-05
	SettingGrease = 0x1f*1 + 0x21
)

type Setting struct {
	ID  uint64
	Val uint64
}

type settingsFrame struct {
	MaxFieldSectionSize int64 // SETTINGS_MAX_FIELD_SECTION_SIZE, -1 if not set

	Datagram        bool              // HTTP Datagrams, RFC 9297
	ExtendedConnect bool              // Extended CONNECT, RFC 9220
	Other           map[uint64]uint64 // all settings that we don't explicitly recognize
	Order           []uint64          // order in which the settings in Other are sent; if nil, map order is used
}

const maxSettingsFrameSize = 8 << 10

func parseSettingsFrame(r io.Reader, l uint64, headerLen int, streamID quic.StreamID, qlogger qlogwriter.Recorder) (*settingsFrame, error) {
	if l > maxSettingsFrameSize {
		return nil, fmt.Errorf("unexpected size for SETTINGS frame: %d", l)
	}
	buf := make([]byte, l)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	frame := &settingsFrame{MaxFieldSectionSize: -1}
	b := bytes.NewReader(buf)

	datagram := int64(-1)
	extendedConnect := int64(-1)
	for b.Len() > 0 {
		id, err := quicvarint.Read(b)
		if err != nil {
			return nil, errors.New("SETTINGS frame: inconsistent length")
		}
		val, err := quicvarint.Read(b)
		if err != nil {
			return nil, errors.New("SETTINGS frame: inconsistent length")
		}

		switch id {
		case settingMaxFieldSectionSize:
			if frame.MaxFieldSectionSize >= 0 {
				return nil, fmt.Errorf("duplicate setting: %d", id)
			}
			frame.MaxFieldSectionSize = int64(val)
		case settingExtendedConnect:
			if extendedConnect >= 0 {
				return nil, fmt.Errorf("duplicate setting: %d", id)
			}
			if val != 0 && val != 1 {
				return nil, fmt.Errorf("invalid value for SETTINGS_ENABLE_CONNECT_PROTOCOL: %d", val)
			}
			extendedConnect = int64(val)
			frame.ExtendedConnect = val == 1
		case settingDatagram:
			if datagram >= 0 {
				return nil, fmt.Errorf("duplicate setting: %d", id)
			}
			if val != 0 && val != 1 {
				return nil, fmt.Errorf("invalid value for SETTINGS_H3_DATAGRAM: %d", val)
			}
			datagram = int64(val)
			frame.Datagram = val == 1
		default:
			if _, ok := frame.Other[id]; ok {
				return nil, fmt.Errorf("duplicate setting: %d", id)
			}
			if frame.Other == nil {
				frame.Other = make(map[uint64]uint64)
			}
			frame.Other[id] = val
		}
	}
	if qlogger != nil {
		qlogger.RecordEvent(qlog.FrameParsed{
			StreamID: streamID,
			Raw: qlog.RawInfo{
				Length:        headerLen + int(l),
				PayloadLength: int(l),
			},
			Frame: qlog.Frame{Frame: qlog.SettingsFrame{
				MaxFieldSectionSize: frame.MaxFieldSectionSize,
				Datagram:            datagram,
				ExtendedConnect:     extendedConnect,
				Other:               maps.Clone(frame.Other),
			}},
		})
	}
	return frame, nil
}

// greaseValues returns the (id, value) pair to send for a GREASE setting.
// The id is a reserved identifier of the form 0x1f*N+0x21 (RFC 9114, Section 7.2.4.1).
// Unless the caller specified a non-zero value, the value is random as well.
// Like Chromium, both are derived from a random 32-bit number each.
func greaseValues(val uint64) (uint64, uint64) {
	id := greaseIdentifier(randomUint32())
	if val == 0 {
		return id, uint64(randomUint32())
	}
	return id, val
}

// greaseIdentifier returns the n-th identifier reserved for greasing:
// frame types, setting identifiers and stream types share the format (RFC 9114, Section 7.2.8).
func greaseIdentifier(n uint32) uint64 { return 0x1f*uint64(n) + 0x21 }

func randomUint32() uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:]) // never returns an error
	return binary.BigEndian.Uint32(b[:])
}

// GreaseFrame selects the frame of a reserved frame type (RFC 9114, Section 7.2.8)
// that a client sends right after its SETTINGS frame.
type GreaseFrame uint8

const (
	// GreaseFrameNone sends no such frame.
	GreaseFrameNone GreaseFrame = iota
	// GreaseFrameQuiche sends the frame the way Chromium does: the frame type is derived
	// from a random 32-bit number, and the frame carries up to 3 random bytes.
	GreaseFrameQuiche
	// GreaseFrameNeqo sends the frame the way Firefox does: the frame type is derived
	// from a random 57-bit number, and the frame carries up to 7 random bytes.
	GreaseFrameNeqo
)

// appendGreaseFrame appends a frame of a reserved frame type, with a random payload.
func appendGreaseFrame(b []byte, kind GreaseFrame) []byte {
	var frameType uint64
	var payloadLen int
	switch kind {
	case GreaseFrameQuiche:
		n := randomUint32()
		frameType = greaseIdentifier(n)
		payloadLen = int(n % 4)
	case GreaseFrameNeqo:
		var r [9]byte
		_, _ = rand.Read(r[:])
		// The top 7 bits are cleared: 2 for the varint encoding, 5 to make room for the multiplication.
		frameType = (binary.BigEndian.Uint64(r[:8])>>7)*0x1f + 0x21
		payloadLen = int(r[8] & 0x7)
	default:
		return b
	}
	b = quicvarint.Append(b, frameType)
	b = quicvarint.Append(b, uint64(payloadLen))
	var payload [7]byte
	_, _ = rand.Read(payload[:payloadLen])
	return append(b, payload[:payloadLen]...)
}

// frameTypePriorityUpdateRequest is the type of the PRIORITY_UPDATE frame for request streams (RFC 9218, Section 7.2).
const frameTypePriorityUpdateRequest = 0xf0700

// appendPriorityUpdateFrame appends a PRIORITY_UPDATE frame for a request stream.
func appendPriorityUpdateFrame(b []byte, id quic.StreamID, fieldValue string) []byte {
	b = quicvarint.Append(b, frameTypePriorityUpdateRequest)
	b = quicvarint.Append(b, uint64(quicvarint.Len(uint64(id))+len(fieldValue)))
	b = quicvarint.Append(b, uint64(id))
	return append(b, fieldValue...)
}

func (f *settingsFrame) Append(b []byte) []byte {
	// When an explicit order is requested, emit exactly the settings listed in
	// Order (used for fingerprinting); MaxFieldSectionSize is not auto-added.
	if f.Order != nil {
		return f.appendInOrder(b)
	}

	b = quicvarint.Append(b, 0x4)
	var l int
	var datagramAdded, extendedConnectAdded bool
	var greaseID, greaseVal uint64
	if f.MaxFieldSectionSize >= 0 {
		l += quicvarint.Len(settingMaxFieldSectionSize) + quicvarint.Len(uint64(f.MaxFieldSectionSize))
	}
	for id, val := range f.Other {
		if id == SettingGrease {
			greaseID, greaseVal = greaseValues(val)
			l += quicvarint.Len(greaseID) + quicvarint.Len(greaseVal)
		} else {
			l += quicvarint.Len(id) + quicvarint.Len(val)
		}
		if id == SettingH3Datagram {
			datagramAdded = true
		}
		if id == SettingExtendedConnect {
			extendedConnectAdded = true
		}
	}
	if f.Datagram && !datagramAdded {
		l += quicvarint.Len(settingDatagram) + quicvarint.Len(1)
	}
	if f.ExtendedConnect && !extendedConnectAdded {
		l += quicvarint.Len(settingExtendedConnect) + quicvarint.Len(1)
	}
	b = quicvarint.Append(b, uint64(l))
	if f.MaxFieldSectionSize >= 0 {
		b = quicvarint.Append(b, settingMaxFieldSectionSize)
		b = quicvarint.Append(b, uint64(f.MaxFieldSectionSize))
	}
	for id, val := range f.Other {
		if id == SettingGrease {
			b = quicvarint.Append(b, greaseID)
			b = quicvarint.Append(b, greaseVal)
		} else {
			b = quicvarint.Append(b, id)
			b = quicvarint.Append(b, val)
		}
	}
	if f.Datagram && !datagramAdded {
		b = quicvarint.Append(b, settingDatagram)
		b = quicvarint.Append(b, 1)
	}
	if f.ExtendedConnect && !extendedConnectAdded {
		b = quicvarint.Append(b, settingExtendedConnect)
		b = quicvarint.Append(b, 1)
	}
	return b
}

// appendInOrder emits the settings listed in f.Order, in that exact order,
// followed by Datagram/ExtendedConnect if enabled but not already listed.
// It is used to reproduce a specific SETTINGS frame layout for fingerprinting.
func (f *settingsFrame) appendInOrder(b []byte) []byte {
	b = quicvarint.Append(b, 0x4)
	var l int
	var datagramAdded, extendedConnectAdded bool
	greaseIDs := make(map[int]uint64)
	greaseVals := make(map[int]uint64)
	for i, id := range f.Order {
		val, exists := f.Other[id]
		if !exists {
			continue
		}
		if id == SettingGrease {
			greaseIDs[i], greaseVals[i] = greaseValues(val)
			l += quicvarint.Len(greaseIDs[i]) + quicvarint.Len(greaseVals[i])
		} else {
			l += quicvarint.Len(id) + quicvarint.Len(val)
		}
		if id == SettingH3Datagram {
			datagramAdded = true
		}
		if id == SettingExtendedConnect {
			extendedConnectAdded = true
		}
	}
	if f.Datagram && !datagramAdded {
		l += quicvarint.Len(SettingH3Datagram) + quicvarint.Len(1)
	}
	if f.ExtendedConnect && !extendedConnectAdded {
		l += quicvarint.Len(SettingExtendedConnect) + quicvarint.Len(1)
	}
	b = quicvarint.Append(b, uint64(l))
	for i, id := range f.Order {
		val, exists := f.Other[id]
		if !exists {
			continue
		}
		if id == SettingGrease {
			b = quicvarint.Append(b, greaseIDs[i])
			b = quicvarint.Append(b, greaseVals[i])
		} else {
			b = quicvarint.Append(b, id)
			b = quicvarint.Append(b, val)
		}
	}
	if f.Datagram && !datagramAdded {
		b = quicvarint.Append(b, SettingH3Datagram)
		b = quicvarint.Append(b, 1)
	}
	if f.ExtendedConnect && !extendedConnectAdded {
		b = quicvarint.Append(b, SettingExtendedConnect)
		b = quicvarint.Append(b, 1)
	}
	return b
}

type goAwayFrame struct {
	StreamID quic.StreamID
}

func parseGoAwayFrame(r io.Reader, l uint64, headerLen int, streamID quic.StreamID, qlogger qlogwriter.Recorder) (*goAwayFrame, error) {
	// the payload is a single varint, which is at most 8 bytes long
	if l > 8 {
		return nil, errors.New("GOAWAY frame: inconsistent length")
	}
	buf := make([]byte, l)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	id, n, err := quicvarint.Parse(buf)
	if err != nil || n != len(buf) {
		return nil, errors.New("GOAWAY frame: inconsistent length")
	}
	frame := &goAwayFrame{StreamID: quic.StreamID(id)}
	if qlogger != nil {
		qlogger.RecordEvent(qlog.FrameParsed{
			StreamID: streamID,
			Raw:      qlog.RawInfo{Length: headerLen + int(l), PayloadLength: int(l)},
			Frame:    qlog.Frame{Frame: qlog.GoAwayFrame{StreamID: frame.StreamID}},
		})
	}
	return frame, nil
}

func (f *goAwayFrame) Append(b []byte) []byte {
	b = quicvarint.Append(b, 0x7)
	b = quicvarint.Append(b, uint64(quicvarint.Len(uint64(f.StreamID))))
	return quicvarint.Append(b, uint64(f.StreamID))
}

// PRIORITY_UPDATE, RFC 9218
type priorityUpdateFrame struct {
	ElementID          uint64
	PriorityFieldValue string
}

const maxPriorityUpdateFrameSize = 4 << 10

func parsePriorityUpdateFrame(r io.Reader, l uint64, headerLen int, streamID quic.StreamID, qlogger qlogwriter.Recorder) (*priorityUpdateFrame, error) {
	if l > maxPriorityUpdateFrameSize {
		return nil, fmt.Errorf("unexpected size for PRIORITY_UPDATE frame: %d", l)
	}
	buf := make([]byte, l)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	id, n, err := quicvarint.Parse(buf)
	if err != nil {
		return nil, errors.New("PRIORITY_UPDATE frame: inconsistent length")
	}
	frame := &priorityUpdateFrame{
		ElementID:          id,
		PriorityFieldValue: string(buf[n:]),
	}
	if qlogger != nil {
		qlogger.RecordEvent(qlog.FrameParsed{
			StreamID: streamID,
			Raw:      qlog.RawInfo{Length: headerLen + int(l), PayloadLength: int(l)},
			Frame: qlog.Frame{Frame: qlog.PriorityUpdateFrame{
				StreamID:           quic.StreamID(frame.ElementID),
				PriorityFieldValue: frame.PriorityFieldValue,
			}},
		})
	}
	return frame, nil
}
