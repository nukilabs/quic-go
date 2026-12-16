package ackhandler

import (
	"math/bits"

	"github.com/nukilabs/quic-go/internal/protocol"
	"github.com/nukilabs/quic-go/internal/wire"
)

// PacketNumberLength selects the rule that determines how many bytes a packet number is encoded in.
type PacketNumberLength uint8

const (
	// PacketNumberLengthDefault is quic-go's rule: at least 2 bytes (RFC 9000, Section 17.1).
	PacketNumberLengthDefault PacketNumberLength = iota
	// PacketNumberLengthQuiche is the rule of Google's quiche (QuicPacketCreator::UpdatePacketNumberLength):
	// the packet number has to be able to represent four times the larger of the number of packets that
	// the peer hasn't acknowledged yet, and the number of packets that fit into the congestion window.
	PacketNumberLengthQuiche
	// PacketNumberLengthNeqo is the rule of Mozilla's neqo: the packet number has to be able to represent
	// twice the number of packets that the peer hasn't acknowledged yet.
	// Before the first acknowledgment, it has to be able to represent the packet number itself.
	PacketNumberLengthNeqo
)

// PacketNumbering describes how packets are numbered.
type PacketNumbering struct {
	// NoSkipping turns off the skipping of packet numbers.
	NoSkipping bool
	// SeparateSpaces numbers the packets of every packet number space on their own: Handshake and 1-RTT
	// packets start at 0, instead of continuing the numbering of the packets sent before.
	//
	// quic-go draws all packet numbers from a single sequence. This option only changes the numbers on the wire.
	SeparateSpaces bool
	Length         PacketNumberLength
}

// SetPacketNumbering changes how the handler numbers its packets. It must be called before the first packet is sent.
func SetPacketNumbering(h SentPacketHandler, numbering PacketNumbering) {
	if h, ok := h.(*sentPacketHandler); ok {
		h.numbering = numbering
	}
}

func (h *sentPacketHandler) allowSkip(space protocol.PacketNumberSpace) bool {
	return !h.numbering.NoSkipping && space == protocol.PacketNumberSpaceAppData
}

// A pnRun is a run of packets of one packet number space that were sent without a packet
// of another space in between: their numbers on the wire and their internal numbers both count up.
type pnRun struct {
	wire, internal protocol.PacketNumber
	length         protocol.PacketNumber
}

// A wireNumbering maps the packet numbers of one packet number space to the internal numbers.
// It is only used with separate packet number spaces.
type wireNumbering struct {
	runs []pnRun
	next protocol.PacketNumber // the number of the next packet on the wire
}

func (n *wireNumbering) add(internal protocol.PacketNumber) protocol.PacketNumber {
	wire := n.next
	n.next++
	if l := len(n.runs); l > 0 && n.runs[l-1].internal+n.runs[l-1].length == internal {
		n.runs[l-1].length++
		return wire
	}
	n.runs = append(n.runs, pnRun{wire: wire, internal: internal, length: 1})
	return wire
}

// toInternal returns the internal number of a packet. The number of a packet that wasn't sent yet
// maps to a number above the last packet that was sent in this packet number space.
func (n *wireNumbering) toInternal(wire protocol.PacketNumber) protocol.PacketNumber {
	for i := len(n.runs) - 1; i >= 0; i-- {
		if r := n.runs[i]; wire >= r.wire {
			return r.internal + wire - r.wire
		}
	}
	return wire
}

func (n *wireNumbering) toWire(internal protocol.PacketNumber) (protocol.PacketNumber, bool) {
	for i := len(n.runs) - 1; i >= 0; i-- {
		if r := n.runs[i]; internal >= r.internal && internal < r.internal+r.length {
			return r.wire + internal - r.internal, true
		}
	}
	return 0, false
}

func (h *sentPacketHandler) wireNumbering(space protocol.PacketNumberSpace) *wireNumbering {
	n := &h.wireNumbers[space]
	if !h.wireNumbersSet {
		h.wireNumbersSet = true
		// Initial packets start with the first packet number, the other spaces with 0
		h.wireNumbers[protocol.PacketNumberSpaceInitial].next = h.firstPacketNumber
	}
	return n
}

// peekWirePacketNumber returns the number that the next packet of a space gets on the wire.
// pn is the internal number of that packet.
func (h *sentPacketHandler) peekWirePacketNumber(space protocol.PacketNumberSpace, pn protocol.PacketNumber) protocol.PacketNumber {
	if !h.numbering.SeparateSpaces {
		return pn
	}
	return h.wireNumbering(space).next
}

func (h *sentPacketHandler) popWirePacketNumber(space protocol.PacketNumberSpace, pn protocol.PacketNumber) protocol.PacketNumber {
	if !h.numbering.SeparateSpaces {
		return pn
	}
	return h.wireNumbering(space).add(pn)
}

// internalPacketNumber converts the number a packet has on the wire to the number used internally.
func (h *sentPacketHandler) internalPacketNumber(space protocol.PacketNumberSpace, wire protocol.PacketNumber) protocol.PacketNumber {
	if !h.numbering.SeparateSpaces {
		return wire
	}
	return h.wireNumbering(space).toInternal(wire)
}

// translateAck converts the packet numbers of an ACK frame to the numbers used internally.
// A translated range may span packets of other packet number spaces. They are not acknowledged by it:
// packets are only looked up in the packet number space of the ACK frame.
func (h *sentPacketHandler) translateAck(ack *wire.AckFrame, space protocol.PacketNumberSpace) *wire.AckFrame {
	if !h.numbering.SeparateSpaces {
		return ack
	}
	n := h.wireNumbering(space)
	translated := *ack
	translated.AckRanges = make([]wire.AckRange, len(ack.AckRanges))
	for i, r := range ack.AckRanges {
		translated.AckRanges[i] = wire.AckRange{Smallest: n.toInternal(r.Smallest), Largest: n.toInternal(r.Largest)}
	}
	return &translated
}

// packetNumberLen determines the length of the packet number. Both packet numbers are internal ones.
func (h *sentPacketHandler) packetNumberLen(space protocol.PacketNumberSpace, pn, largestAcked protocol.PacketNumber) protocol.PacketNumberLen {
	switch h.numbering.Length {
	case PacketNumberLengthQuiche:
		leastAwaited := h.firstPacketNumber
		if largestAcked != protocol.InvalidPacketNumber {
			leastAwaited = largestAcked + 1
		}
		delta := uint64(max(pn-leastAwaited, 0))
		if h.maxDatagramSize > 0 {
			delta = max(delta, uint64(h.congestion.GetCongestionWindow()/h.maxDatagramSize))
		}
		switch delta *= 4; {
		case delta < 1<<8:
			return protocol.PacketNumberLen1
		case delta < 1<<16:
			return protocol.PacketNumberLen2
		default:
			return protocol.PacketNumberLen4
		}
	case PacketNumberLengthNeqo:
		next := h.peekWirePacketNumber(space, pn)
		unacked := uint64(next) + 1
		if largestAcked != protocol.InvalidPacketNumber {
			unacked = uint64(pn-largestAcked) << 1
			if h.numbering.SeparateSpaces {
				if acked, ok := h.wireNumbering(space).toWire(largestAcked); ok {
					unacked = uint64(next-acked) << 1
				}
			}
		}
		return protocol.PacketNumberLen(min(max((bits.Len64(unacked)+7)/8, 1), 4))
	default:
		// See section 17.1 of RFC 9000.
		return protocol.PacketNumberLengthForHeader(pn, largestAcked)
	}
}
