package quic

import (
	"crypto/rand"
	"fmt"
	mrand "math/rand/v2"
	"slices"
	"time"

	"github.com/nukilabs/quic-go/internal/ackhandler"
	"github.com/nukilabs/quic-go/internal/protocol"
	"github.com/nukilabs/quic-go/internal/wire"
)

// A Fingerprint describes what a client connection looks like on the wire, where implementations of QUIC
// are free to differ. It is used to make a connection indistinguishable from that of another QUIC stack.
//
// A fingerprint has two parts:
//   - Values: the lengths, numbers and parameters a client picks.
//     They tend to change between versions of the same client.
//   - A [Behavior]: the algorithms that lay out packets. They belong to the QUIC stack a client is built on,
//     and are shared by all clients using that stack. See [QuicheBehaviorV2] and [NeqoBehavior].
//
// A fingerprint changes how the connection looks, not what it is able to do.
// It doesn't cover the TLS ClientHello, see [Config.ClientHelloSpec], and it doesn't cover the size of the
// packets and the values of most transport parameters, which are taken from the [Config]
// (InitialPacketSize, the receive windows, the stream limits, MaxIdleTimeout, EnableDatagrams).
//
// With a fingerprint, no packet numbers are skipped, and the frames of a packet are sent in the order
// in which they were queued, instead of being shuffled.
type Fingerprint struct {
	// DestinationConnectionIDLength returns the length of the Destination Connection ID of the first
	// Initial packet, between 8 and 20. It is called once per connection.
	// If nil, the length is picked at random.
	DestinationConnectionIDLength func() int

	// SourceConnectionIDLength is the length of the connection IDs the client asks the server to use,
	// between 0 and 20. It is used by [Dial], [DialEarly], [DialAddr] and [DialAddrEarly],
	// which otherwise use connection IDs of length 0.
	// A connection dialed on a [Transport] uses [Transport.ConnectionIDLength] instead.
	//
	// With a length other than 0, the client issues additional connection IDs to the server
	// once the handshake completes.
	SourceConnectionIDLength int

	// FirstPacketNumber returns the packet number of the first Initial packet.
	// It is called once per connection. If nil, the first packet number is 0.
	FirstPacketNumber func() uint64

	// TransportParameters lists the transport parameters in the order in which they are sent.
	// Nothing else is sent. If nil, quic-go's encoding is used.
	TransportParameters []TransportParameter
	// TransportParameterOrder reorders the transport parameters before they are sent.
	// It is called once per connection, with a copy of TransportParameters that it reorders in place.
	// If nil, the parameters are sent in the order of TransportParameters.
	TransportParameterOrder func(params []TransportParameter)

	// Behavior selects the algorithms that lay out packets.
	Behavior Behavior
}

// A TransportParameter is an entry of [Fingerprint.TransportParameters]:
//   - a [TransportParameterID] sends a parameter quic-go knows, with the value that the connection uses,
//   - [TransportParameterVarint] and [TransportParameterBytes] send a parameter with a fixed value,
//   - [TransportParameterVersionInformation] sends the version_information parameter,
//   - [TransportParameterGREASE] sends a reserved parameter.
type TransportParameter = wire.TransportParameter

type (
	// A TransportParameterID sends the parameter with that ID, with the value that the connection uses.
	TransportParameterID = wire.TransportParameterID
	// TransportParameterVarint sends a parameter with a fixed integer value.
	TransportParameterVarint = wire.TransportParameterVarint
	// TransportParameterBytes sends a parameter with a fixed value, which may be empty.
	TransportParameterBytes = wire.TransportParameterBytes
	// TransportParameterVersionInformation sends the version_information parameter.
	TransportParameterVersionInformation = wire.TransportParameterVersionInformation
	// TransportParameterGREASE sends a reserved parameter with a random ID and a random value.
	TransportParameterGREASE = wire.TransportParameterGREASE
)

// The transport parameters that can be sent with the value that the connection uses.
const (
	TransportParameterMaxIdleTimeout                 = wire.TransportParameterMaxIdleTimeout
	TransportParameterMaxUDPPayloadSize              = wire.TransportParameterMaxUDPPayloadSize
	TransportParameterInitialMaxData                 = wire.TransportParameterInitialMaxData
	TransportParameterInitialMaxStreamDataBidiLocal  = wire.TransportParameterInitialMaxStreamDataBidiLocal
	TransportParameterInitialMaxStreamDataBidiRemote = wire.TransportParameterInitialMaxStreamDataBidiRemote
	TransportParameterInitialMaxStreamDataUni        = wire.TransportParameterInitialMaxStreamDataUni
	TransportParameterInitialMaxStreamsBidi          = wire.TransportParameterInitialMaxStreamsBidi
	TransportParameterInitialMaxStreamsUni           = wire.TransportParameterInitialMaxStreamsUni
	TransportParameterAckDelayExponent               = wire.TransportParameterAckDelayExponent
	TransportParameterMaxAckDelay                    = wire.TransportParameterMaxAckDelay
	TransportParameterDisableActiveMigration         = wire.TransportParameterDisableActiveMigration
	TransportParameterActiveConnectionIDLimit        = wire.TransportParameterActiveConnectionIDLimit
	TransportParameterInitialSourceConnectionID      = wire.TransportParameterInitialSourceConnectionID
	TransportParameterVersionInfo                    = wire.TransportParameterVersionInfo
	TransportParameterResetStreamAt                  = wire.TransportParameterResetStreamAt
	TransportParameterMaxDatagramFrameSize           = wire.TransportParameterMaxDatagramFrameSize
)

// ChaosProtection selects how the frames of a client's Initial packets are obfuscated.
type ChaosProtection uint8

const (
	// ChaosProtectionNone leaves the frames as they are.
	ChaosProtectionNone ChaosProtection = iota
	// ChaosProtectionQuicheMultiPacket does what quiche's QuicChaosProtector does: the CRYPTO frames of every Initial
	// packet are cut into pieces at random offsets, PING frames are added, the padding is spread between
	// the frames, and the frames are shuffled. Between 2 and 10 CRYPTO frames and PING frames are added.
	ChaosProtectionQuicheMultiPacket
	// ChaosProtectionQuicheSinglePacket is what QuicChaosProtector did when it only looked at one packet:
	// up to 10 CRYPTO frames and up to 9 PING frames are added, possibly none.
	// A packet without padding is left alone, which is the case for the first packet of a ClientHello
	// that doesn't fit into one.
	ChaosProtectionQuicheSinglePacket
)

// VersionGREASE stands for a reserved version in [TransportParameterVersionInformation].
const VersionGREASE = wire.VersionGREASE

// A Behavior selects the algorithms that lay out the packets of a client connection.
// The zero value is quic-go's own behavior.
//
// Behaviors come with the QUIC stack a client is built on: use [QuicheBehaviorV2] for clients built on
// Google's quiche (Chrome, Edge, Opera, Android apps using Cronet), and [NeqoBehavior] for Firefox.
// The fields are independent of each other, so the behavior of another stack can be put together
// from them, as far as it shares its algorithms with the stacks that are already there.
type Behavior struct {
	// ClientHello selects how the ClientHello is spread over CRYPTO frames and Initial packets.
	ClientHello ClientHelloLayout
	// ChaosProtection selects how the frames of an Initial packet are obfuscated.
	ChaosProtection ChaosProtection
	// InitialPadding selects how a datagram with an Initial packet is brought to its full size.
	InitialPadding InitialPadding
	// Flight selects which packets are sent together during the handshake, and when the
	// server's packets are acknowledged.
	Flight HandshakeFlight
	// SeparatePacketNumberSpaces numbers Handshake and 1-RTT packets starting at 0.
	// By default, they continue the numbering of the packets sent before, which is also what quiche does.
	SeparatePacketNumberSpaces bool
	// PacketNumberLength selects how many bytes packet numbers are encoded in.
	PacketNumberLength PacketNumberLength
	// KeepConnectionID keeps using the server's first connection ID, instead of switching to a
	// new one from time to time. Connection IDs are still retired when the server asks for it.
	KeepConnectionID bool
	// StreamFrameLength makes every STREAM frame carry its length, unless it fills the packet.
	// By default, the last STREAM frame of a packet doesn't carry it.
	StreamFrameLength bool
	// RandomSpinBit sets the latency spin bit of every 1-RTT packet to a random value
	// (RFC 9000, Section 17.4). By default, the bit is never set.
	RandomSpinBit bool
	// IssuedConnectionIDs is the number of connection IDs the client offers to the server at the same time,
	// including the one used during the handshake, as far as the server's active_connection_id_limit allows.
	// The default is 6, the maximum 16.
	IssuedConnectionIDs int
	// EarlyRequestFirst makes the first flight of a connection that attempts 0-RTT wait for the first request.
	// The request is sent ahead of the streams that were opened before it, in the same 0-RTT packet.
	EarlyRequestFirst bool
	// FirstRequest selects how the first request of a connection without 0-RTT is sent.
	FirstRequest FirstRequest
}

// FirstRequest selects how a client sends its first request, and the acknowledgment
// of the 1-RTT packets that arrived with the server's flight.
type FirstRequest uint8

const (
	// FirstRequestDefault leaves it to the [HandshakeFlight].
	FirstRequestDefault FirstRequest = iota
	// FirstRequestBeforeAck holds the acknowledgment back until the request was sent.
	FirstRequestBeforeAck
	// FirstRequestWithSetup waits for the request once the handshake completes, and sends it in the packet
	// that carries the streams opened before it. Acknowledgments follow the STREAM frames of a packet.
	FirstRequestWithSetup
)

// ClientHelloLayout selects how the ClientHello is spread over CRYPTO frames and Initial packets.
type ClientHelloLayout uint8

const (
	// ClientHelloDefault is quic-go's layout: the ClientHello is sent in order,
	// except for the parts around the server name and the ECH extension, which are sent last.
	ClientHelloDefault ClientHelloLayout = iota
	// ClientHelloInOrder sends the ClientHello from the first to the last byte, filling every packet.
	ClientHelloInOrder
	// ClientHelloQuiche is quiche's layout (QuicPacketCreator::MultiPacketChaosProtect):
	// if the ClientHello doesn't fit into a single packet, the first packet carries
	// its beginning and its end, the packets that follow carry the middle.
	// All packets carry about the same amount of data.
	ClientHelloQuiche
	// ClientHelloNeqo is neqo's layout (SNI slicing): the ClientHello is cut in the middle
	// of the server name. The first packet carries the second part followed by the first part,
	// both shortened so that all packets carry about the same amount of data. The rest is sent in order.
	ClientHelloNeqo
	// ClientHelloApple lays out the ClientHello like Apple's QUIC stack (Safari):
	// the CRYPTO frames are sent in order, and the first one ends 201 bytes before the end of the datagram.
	ClientHelloApple
)

// InitialPadding selects how a datagram with an Initial packet is brought to its full size.
type InitialPadding uint8

const (
	// InitialPaddingFrames adds PADDING frames to the Initial packet.
	InitialPaddingFrames InitialPadding = iota
	// InitialPaddingDatagram appends zero bytes to the datagram, after the last packet.
	// Initial packets are not filled up: every packet only carries what the [ClientHelloLayout] assigns to it.
	InitialPaddingDatagram
)

// HandshakeFlight selects which packets are sent together during the handshake,
// and when the server's packets are acknowledged.
type HandshakeFlight uint8

const (
	// FlightDefault is quic-go's behavior: packets of different encryption levels share a datagram
	// whenever possible, and acknowledgments are sent along with the handshake messages.
	FlightDefault HandshakeFlight = iota
	// FlightQuiche is quiche's behavior:
	//   - Every Initial and Handshake packet is sent in a datagram of its own.
	//   - A Handshake packet carries either an acknowledgment or CRYPTO frames, never both.
	//   - The server's Initial packets are not acknowledged once Handshake keys are available.
	//   - The first Handshake packet is acknowledged right away, before the rest of the server's
	//     flight is processed. Acknowledgments of Handshake packets report the ACK delay.
	//   - The acknowledgment of the 1-RTT packets that arrive with the server's flight is sent
	//     after the first request, not before it.
	FlightQuiche
	// FlightNeqo is neqo's behavior:
	//   - The server's flight is acknowledged in a datagram of its own, with an Initial and a
	//     Handshake packet that only carry an acknowledgment. The Initial packet is not sent
	//     before there is something to acknowledge in a Handshake packet.
	//   - The client's Finished follows in a second datagram, together with the first 1-RTT packet.
	FlightNeqo
	// FlightApple sends the handshake packets like Apple's QUIC stack (Safari):
	//   - Every packet is sent in a datagram of its own, and Initial packets are padded with PADDING frames
	//     that follow the other frames.
	//   - Packets that carry CRYPTO frames are sent first, Handshake before Initial. Acknowledgments that
	//     didn't fit into one of these follow, Initial before Handshake: the server's Initial packets are
	//     still acknowledged after the Finished was sent.
	//   - The first 1-RTT packets that the server sent with its flight are acknowledged in a packet without data.
	//   - A client that attempts 0-RTT sends the first streams of the application in a single 0-RTT packet.
	FlightApple
)

// PacketNumberLength selects how many bytes packet numbers are encoded in.
type PacketNumberLength = ackhandler.PacketNumberLength

const (
	// PacketNumberLengthDefault is quic-go's rule: at least 2 bytes.
	PacketNumberLengthDefault = ackhandler.PacketNumberLengthDefault
	// PacketNumberLengthQuiche is quiche's rule, which starts with 1 byte
	// and takes the size of the congestion window into account.
	PacketNumberLengthQuiche = ackhandler.PacketNumberLengthQuiche
	// PacketNumberLengthNeqo is neqo's rule, which uses as few bytes as are needed to
	// represent twice the number of packets that were not acknowledged yet.
	PacketNumberLengthNeqo = ackhandler.PacketNumberLengthNeqo
)

// QuicheBehaviorV2 is the behavior of Google's quiche, the QUIC stack of Chrome and of every client built on
// Chromium or Cronet, since Chrome 133. Chrome 133 to 159 were checked against it.
//
// quiche has no versions of its own, so its behaviors are numbered here. A behavior doesn't change
// once it is there: when quiche changes, a new one is added.
var QuicheBehaviorV2 = Behavior{
	ClientHello:        ClientHelloQuiche,
	ChaosProtection:    ChaosProtectionQuicheMultiPacket,
	InitialPadding:     InitialPaddingFrames,
	Flight:             FlightQuiche,
	PacketNumberLength: PacketNumberLengthQuiche,
	KeepConnectionID:   true,
}

// QuicheBehaviorV1 is the behavior of quiche before chaos protection covered a ClientHello
// that spans several packets, up to Chrome 132. Chrome 120 to 132 were checked against it.
var QuicheBehaviorV1 = Behavior{
	ClientHello:        ClientHelloInOrder,
	ChaosProtection:    ChaosProtectionQuicheSinglePacket,
	InitialPadding:     InitialPaddingFrames,
	Flight:             FlightQuiche,
	PacketNumberLength: PacketNumberLengthQuiche,
	KeepConnectionID:   true,
}

// NeqoBehavior is the behavior of Mozilla's neqo, the QUIC stack of Firefox.
var NeqoBehavior = Behavior{
	ClientHello:                ClientHelloNeqo,
	InitialPadding:             InitialPaddingDatagram,
	Flight:                     FlightNeqo,
	SeparatePacketNumberSpaces: true,
	PacketNumberLength:         PacketNumberLengthNeqo,
	KeepConnectionID:           true,
	StreamFrameLength:          true,
	RandomSpinBit:              true,
	IssuedConnectionIDs:        8,
}

// AppleBehaviorV1 is the behavior of Apple's QUIC stack, which is used by Safari, up to macOS 15.0.
// macOS 12.7 to 15.0 were checked against it.
// Apple's stack has no version of its own: the behaviors are numbered here, and a number never changes its meaning.
var AppleBehaviorV1 = Behavior{
	ClientHello:                ClientHelloApple,
	InitialPadding:             InitialPaddingFrames,
	Flight:                     FlightApple,
	SeparatePacketNumberSpaces: true,
	PacketNumberLength:         PacketNumberLengthNeqo,
	KeepConnectionID:           true,
	StreamFrameLength:          true,
}

// AppleBehaviorV2 is the behavior of Apple's QUIC stack in macOS 15.3.
var AppleBehaviorV2 = func() Behavior {
	b := AppleBehaviorV1
	b.FirstRequest = FirstRequestBeforeAck
	return b
}()

// AppleBehaviorV3 is the behavior of Apple's QUIC stack since macOS 15.4. macOS 15.4 to 26.7 were checked against it.
var AppleBehaviorV3 = func() Behavior {
	b := AppleBehaviorV1
	b.FirstRequest = FirstRequestWithSetup
	return b
}()

// AppleDestinationConnectionIDLength is the length of the destination connection ID of Safari's first packets.
func AppleDestinationConnectionIDLength() int { return 8 }

// AppleFirstPacketNumber is the number of Safari's first packet.
func AppleFirstPacketNumber() uint64 { return 0 }

func QuicheDestinationConnectionIDLength() int { return 8 }

// QuicheFirstPacketNumber is the number of the first packet quiche sends.
// Use it as [Fingerprint.FirstPacketNumber].
func QuicheFirstPacketNumber() uint64 { return 1 }

// NeqoDestinationConnectionIDLength picks the length of the Destination Connection ID of the first
// Initial packet the way neqo does: between 8 and 20 bytes, and 8 bytes most of the time.
// Use it as [Fingerprint.DestinationConnectionIDLength].
func NeqoDestinationConnectionIDLength() int {
	var b [1]byte
	_, _ = rand.Read(b[:])
	return int(max(8, 5+(b[0]&(b[0]>>4))))
}

// NeqoFirstPacketNumber picks the number of the first packet the way neqo does: between 1 and 1024,
// and below 64 most of the time. Use it as [Fingerprint.FirstPacketNumber].
func NeqoFirstPacketNumber() uint64 {
	var b [2]byte
	_, _ = rand.Read(b[:])
	var high uint64
	if b[1] > 224 {
		high = uint64(b[1] - 224)
	}
	return uint64(b[0]&0x1f) + high<<5 + 1
}

func (f *Fingerprint) validate() error {
	if f == nil {
		return nil
	}
	if len(f.TransportParameters) > 0 {
		if err := f.transportParameterList().Validate(); err != nil {
			return fmt.Errorf("invalid fingerprint: %w", err)
		}
	}
	if f.SourceConnectionIDLength < 0 || f.SourceConnectionIDLength > 20 {
		return fmt.Errorf("invalid fingerprint: invalid length for the source connection ID: %d", f.SourceConnectionIDLength)
	}
	if f.Behavior.ClientHello > ClientHelloApple || f.Behavior.InitialPadding > InitialPaddingDatagram ||
		f.Behavior.Flight > FlightApple || f.Behavior.FirstRequest > FirstRequestWithSetup || f.Behavior.PacketNumberLength > PacketNumberLengthNeqo {
		return fmt.Errorf("invalid fingerprint: unknown behavior")
	}
	if f.Behavior.ChaosProtection > ChaosProtectionQuicheSinglePacket {
		return fmt.Errorf("invalid fingerprint: unknown behavior")
	}
	if f.Behavior.ChaosProtection != ChaosProtectionNone && f.Behavior.InitialPadding != InitialPaddingFrames {
		return fmt.Errorf("invalid fingerprint: chaos protection requires padding with PADDING frames")
	}
	return nil
}

func (f *Fingerprint) transportParameterList() *wire.TransportParameterList {
	if f == nil || len(f.TransportParameters) == 0 {
		return nil
	}
	return &wire.TransportParameterList{Parameters: f.TransportParameters, Order: f.TransportParameterOrder}
}

// maxAckDelay returns the max_ack_delay that the fingerprint advertises with a fixed value.
func (f *Fingerprint) maxAckDelay() (time.Duration, bool) {
	list := f.transportParameterList()
	if list == nil {
		return 0, false
	}
	v, ok := list.Varint(uint64(wire.TransportParameterMaxAckDelay))
	if !ok || v == 0 || v >= uint64(protocol.MaxMaxAckDelay/time.Millisecond) {
		return 0, false
	}
	return time.Duration(v) * time.Millisecond, true
}

// minAckDelay returns the min_ack_delay that the fingerprint advertises.
// A peer that receives it may send ACK_FREQUENCY and IMMEDIATE_ACK frames.
func (f *Fingerprint) minAckDelay() (time.Duration, bool) {
	list := f.transportParameterList()
	if list == nil {
		return 0, false
	}
	v, ok := list.Varint(wire.MinAckDelayDraftParameterID)
	if !ok || v > uint64(protocol.MaxMaxAckDelay/time.Microsecond) {
		return 0, false
	}
	return time.Duration(v) * time.Microsecond, true
}

// behavior returns the behavior of a client connection. Servers always use quic-go's own.
func (c *Config) behavior(pers protocol.Perspective) Behavior {
	if c.Fingerprint == nil || pers != protocol.PerspectiveClient {
		return Behavior{}
	}
	return c.Fingerprint.Behavior
}

// generateDestConnIDForInitial generates the Destination Connection ID of a client's first Initial packet.
func (f *Fingerprint) generateDestConnIDForInitial() (protocol.ConnectionID, error) {
	if f == nil || f.DestinationConnectionIDLength == nil {
		return generateConnectionIDForInitial()
	}
	n := f.DestinationConnectionIDLength()
	if n < protocol.MinConnectionIDLenInitial || n > 20 {
		return protocol.ConnectionID{}, fmt.Errorf("invalid length for the destination connection ID: %d", n)
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return protocol.ConnectionID{}, err
	}
	return protocol.ParseConnectionID(b), nil
}

func (f *Fingerprint) firstPacketNumber() protocol.PacketNumber {
	if f == nil || f.FirstPacketNumber == nil {
		return 0
	}
	return protocol.PacketNumber(f.FirstPacketNumber() & (1<<31 - 1))
}

// QuicheTransportParameterOrder is the [Fingerprint.TransportParameterOrder] of Chromium:
// the transport parameters are sent in random order.
func QuicheTransportParameterOrder(params []TransportParameter) {
	mrand.Shuffle(len(params), func(i, j int) { params[i], params[j] = params[j], params[i] })
}

// QuicheVersionOrder is the [TransportParameterVersionInformation] Order of Chromium:
// the versions are listed in random order.
func QuicheVersionOrder(versions []Version) {
	mrand.Shuffle(len(versions), func(i, j int) { versions[i], versions[j] = versions[j], versions[i] })
}

// AppleTransportParameterOrder is the [Fingerprint.TransportParameterOrder] of Apple's QUIC stack:
// the order of the transport parameters is kept, but the list starts at a random one.
func AppleTransportParameterOrder(params []TransportParameter) {
	if len(params) < 2 {
		return
	}
	n := mrand.IntN(len(params))
	rotated := append(slices.Clone(params[n:]), params[:n]...)
	copy(params, rotated)
}
