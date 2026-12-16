package wire

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	mrand "math/rand/v2"
	"time"

	"github.com/nukilabs/quic-go/internal/protocol"
	"github.com/nukilabs/quic-go/quicvarint"
)

// VersionGREASE stands for a reserved version (RFC 9000, Section 15) in the versions
// of a [TransportParameterVersionInformation]. A new one is drawn every time the parameters are encoded.
const VersionGREASE protocol.Version = 0x0a0a0a0a

// A TransportParameterList describes, parameter by parameter, how a client encodes its transport parameters.
// It replaces the encoding quic-go uses by default.
type TransportParameterList struct {
	// Parameters are the parameters that are sent, in the order in which they are sent.
	Parameters []TransportParameter
	// Order reorders a copy of the parameters, in place, every time they are sent.
	Order func(params []TransportParameter)
}

// A TransportParameter is an entry of a [TransportParameterList]. It is one of
// [TransportParameterID], [TransportParameterVarint], [TransportParameterBytes],
// [TransportParameterVersionInformation] and [TransportParameterGREASE].
type TransportParameter interface {
	// appendParameter appends the parameter. It appends nothing if the parameter doesn't apply.
	appendParameter(b []byte, p *TransportParameters) []byte
	validate() error
}

// A TransportParameterID, used as a [TransportParameter], sends the parameter with that ID
// with the value that the connection actually uses. This works for the parameters quic-go knows:
// the TransportParameter constants.
//
// Parameters for features that are not enabled (max_datagram_frame_size, reset_stream_at)
// are left out.
type TransportParameterID uint64

const (
	TransportParameterMaxIdleTimeout                 TransportParameterID = 0x01
	TransportParameterMaxUDPPayloadSize              TransportParameterID = 0x03
	TransportParameterInitialMaxData                 TransportParameterID = 0x04
	TransportParameterInitialMaxStreamDataBidiLocal  TransportParameterID = 0x05
	TransportParameterInitialMaxStreamDataBidiRemote TransportParameterID = 0x06
	TransportParameterInitialMaxStreamDataUni        TransportParameterID = 0x07
	TransportParameterInitialMaxStreamsBidi          TransportParameterID = 0x08
	TransportParameterInitialMaxStreamsUni           TransportParameterID = 0x09
	TransportParameterAckDelayExponent               TransportParameterID = 0x0a
	TransportParameterMaxAckDelay                    TransportParameterID = 0x0b
	TransportParameterDisableActiveMigration         TransportParameterID = 0x0c
	TransportParameterActiveConnectionIDLimit        TransportParameterID = 0x0e
	TransportParameterInitialSourceConnectionID      TransportParameterID = 0x0f
	TransportParameterVersionInfo                    TransportParameterID = 0x11
	TransportParameterResetStreamAt                  TransportParameterID = 0x1d
	TransportParameterMaxDatagramFrameSize           TransportParameterID = 0x20
)

func appendVarintParameter(b []byte, id, val uint64) []byte {
	b = quicvarint.Append(b, id)
	b = quicvarint.Append(b, uint64(quicvarint.Len(val)))
	return quicvarint.Append(b, val)
}

func appendBytesParameter(b []byte, id uint64, val []byte) []byte {
	b = quicvarint.Append(b, id)
	b = quicvarint.Append(b, uint64(len(val)))
	return append(b, val...)
}

func (id TransportParameterID) validate() error {
	switch id {
	case TransportParameterMaxIdleTimeout, TransportParameterMaxUDPPayloadSize, TransportParameterInitialMaxData,
		TransportParameterInitialMaxStreamDataBidiLocal, TransportParameterInitialMaxStreamDataBidiRemote,
		TransportParameterInitialMaxStreamDataUni, TransportParameterInitialMaxStreamsBidi,
		TransportParameterInitialMaxStreamsUni, TransportParameterAckDelayExponent, TransportParameterMaxAckDelay,
		TransportParameterDisableActiveMigration, TransportParameterActiveConnectionIDLimit,
		TransportParameterInitialSourceConnectionID, TransportParameterVersionInfo,
		TransportParameterResetStreamAt, TransportParameterMaxDatagramFrameSize:
		return nil
	}
	return fmt.Errorf("transport parameter %#x has no value of its own, use TransportParameterVarint or TransportParameterBytes", uint64(id))
}

func (id TransportParameterID) appendParameter(b []byte, p *TransportParameters) []byte {
	switch id {
	case TransportParameterMaxIdleTimeout:
		return appendVarintParameter(b, uint64(id), uint64(p.MaxIdleTimeout/time.Millisecond))
	case TransportParameterMaxUDPPayloadSize:
		return appendVarintParameter(b, uint64(id), uint64(p.MaxUDPPayloadSize))
	case TransportParameterInitialMaxData:
		return appendVarintParameter(b, uint64(id), uint64(p.InitialMaxData))
	case TransportParameterInitialMaxStreamDataBidiLocal:
		return appendVarintParameter(b, uint64(id), uint64(p.InitialMaxStreamDataBidiLocal))
	case TransportParameterInitialMaxStreamDataBidiRemote:
		return appendVarintParameter(b, uint64(id), uint64(p.InitialMaxStreamDataBidiRemote))
	case TransportParameterInitialMaxStreamDataUni:
		return appendVarintParameter(b, uint64(id), uint64(p.InitialMaxStreamDataUni))
	case TransportParameterInitialMaxStreamsBidi:
		return appendVarintParameter(b, uint64(id), uint64(p.MaxBidiStreamNum))
	case TransportParameterInitialMaxStreamsUni:
		return appendVarintParameter(b, uint64(id), uint64(p.MaxUniStreamNum))
	case TransportParameterAckDelayExponent:
		return appendVarintParameter(b, uint64(id), uint64(p.AckDelayExponent))
	case TransportParameterMaxAckDelay:
		return appendVarintParameter(b, uint64(id), uint64(p.MaxAckDelay/time.Millisecond))
	case TransportParameterActiveConnectionIDLimit:
		return appendVarintParameter(b, uint64(id), p.ActiveConnectionIDLimit)
	case TransportParameterInitialSourceConnectionID:
		return appendBytesParameter(b, uint64(id), p.InitialSourceConnectionID.Bytes())
	case TransportParameterDisableActiveMigration:
		if !p.DisableActiveMigration {
			return b
		}
		return appendBytesParameter(b, uint64(id), nil)
	case TransportParameterResetStreamAt:
		if !p.EnableResetStreamAt {
			return b
		}
		return appendBytesParameter(b, uint64(id), nil)
	case TransportParameterMaxDatagramFrameSize:
		if p.MaxDatagramFrameSize == protocol.InvalidByteCount {
			return b
		}
		return appendVarintParameter(b, uint64(id), uint64(p.MaxDatagramFrameSize))
	case TransportParameterVersionInfo:
		return TransportParameterVersionInformation{Versions: p.VersionInformation.AvailableVersions}.appendParameter(b, p)
	}
	return b
}

// TransportParameterVarint sends a parameter with a fixed integer value.
//
// The value is only advertised: with the exception of active_connection_id_limit,
// it doesn't change what the connection does.
type TransportParameterVarint struct {
	ID    uint64
	Value uint64
}

func (t TransportParameterVarint) validate() error { return nil }

func (t TransportParameterVarint) appendParameter(b []byte, _ *TransportParameters) []byte {
	return appendVarintParameter(b, t.ID, t.Value)
}

// TransportParameterBytes sends a parameter with a fixed value, which may be empty.
// The value is only advertised, it doesn't change what the connection does.
type TransportParameterBytes struct {
	ID    uint64
	Value []byte
}

func (t TransportParameterBytes) validate() error { return nil }

func (t TransportParameterBytes) appendParameter(b []byte, _ *TransportParameters) []byte {
	return appendBytesParameter(b, t.ID, t.Value)
}

// TransportParameterVersionInformation sends the version_information parameter (RFC 9368):
// the version of the connection, followed by Versions.
//
// Versions may contain [VersionGREASE]. A server may select any of the other versions
// that quic-go supports: the client then switches to it (RFC 9368, Section 2.3).
type TransportParameterVersionInformation struct {
	// ID is the ID the parameter is sent with, if it is not the one of RFC 9368.
	// Chrome used [VersionInformationDraftParameterID] up to version 133.
	ID       uint64
	Versions []protocol.Version
	// Order reorders a copy of the versions, in place, every time they are sent.
	Order func(versions []protocol.Version)
}

func (t TransportParameterVersionInformation) validate() error { return nil }

func (t TransportParameterVersionInformation) appendParameter(b []byte, p *TransportParameters) []byte {
	if p.VersionInformation.ChosenVersion == 0 {
		return b
	}
	versions := make([]protocol.Version, len(t.Versions))
	copy(versions, t.Versions)
	if t.Order != nil {
		t.Order(versions)
	}
	id := uint64(versionInformationParameterID)
	if t.ID != 0 {
		id = t.ID
	}
	b = quicvarint.Append(b, id)
	b = quicvarint.Append(b, uint64(4*(1+len(versions))))
	b = binary.BigEndian.AppendUint32(b, uint32(p.VersionInformation.ChosenVersion))
	for _, v := range versions {
		if v == VersionGREASE {
			v = protocol.Version(mrand.Uint32()&0xf0f0f0f0 | 0x0a0a0a0a)
		}
		b = binary.BigEndian.AppendUint32(b, uint32(v))
	}
	return b
}

// TransportParameterGREASE sends a reserved parameter (RFC 9000, Section 18.1):
// an ID of the form 31 * N + 27 drawn from all 62 bits, and up to 15 random bytes.
type TransportParameterGREASE struct{}

func (TransportParameterGREASE) validate() error { return nil }

func (TransportParameterGREASE) appendParameter(b []byte, _ *TransportParameters) []byte {
	val := make([]byte, mrand.IntN(16))
	rand.Read(val)
	return appendBytesParameter(b, mrand.Uint64N(1<<62-31)/31*31+27, val)
}

// Validate checks that all parameters can be encoded.
func (l *TransportParameterList) Validate() error {
	for _, param := range l.Parameters {
		if param == nil {
			return fmt.Errorf("nil transport parameter")
		}
		if err := param.validate(); err != nil {
			return err
		}
	}
	return nil
}

// ActiveConnectionIDLimit returns the active_connection_id_limit that the list advertises with a fixed value.
func (l *TransportParameterList) ActiveConnectionIDLimit() (uint64, bool) {
	return l.Varint(uint64(TransportParameterActiveConnectionIDLimit))
}

// VersionInformationDraftParameterID is the ID that version_information had in the drafts of RFC 9368.
const VersionInformationDraftParameterID = 0xff73db

// MinAckDelayDraftParameterID is the ID that min_ack_delay had in the early drafts of the ACK frequency extension
// (draft-ietf-quic-ack-frequency). Firefox still uses it.
const MinAckDelayDraftParameterID = 0xff02de1a

// Varint returns the value of a parameter that the list advertises with a fixed value.
func (l *TransportParameterList) Varint(id uint64) (uint64, bool) {
	for _, param := range l.Parameters {
		if v, ok := param.(TransportParameterVarint); ok && v.ID == id {
			return v.Value, true
		}
	}
	return 0, false
}

func (l *TransportParameterList) marshal(p *TransportParameters) []byte {
	params := l.Parameters
	if l.Order != nil {
		// parameters that don't apply are left out before, so that they don't take part in the ordering
		params = make([]TransportParameter, 0, len(l.Parameters))
		for _, param := range l.Parameters {
			if len(param.appendParameter(nil, p)) > 0 {
				params = append(params, param)
			}
		}
		l.Order(params)
	}
	out := make([]byte, 0, 256)
	for _, param := range params {
		out = param.appendParameter(out, p)
	}
	return out
}
