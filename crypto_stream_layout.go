package quic

import (
	"math/rand/v2"

	"github.com/nukilabs/quic-go/internal/ackhandler"
	"github.com/nukilabs/quic-go/internal/protocol"
	"github.com/nukilabs/quic-go/internal/wire"
	"github.com/nukilabs/quic-go/quicvarint"
)

// cryptoRange is a part of the ClientHello sent in a single CRYPTO frame.
type cryptoRange struct {
	offset, length protocol.ByteCount
}

// cryptoFrameOverhead is the number of bytes a CRYPTO frame needs on top of its data.
func cryptoFrameOverhead(offset, length protocol.ByteCount) protocol.ByteCount {
	return 1 + protocol.ByteCount(quicvarint.Len(uint64(offset))+quicvarint.Len(uint64(length)))
}

// planQuicheClientHello spreads a ClientHello of the given length over Initial packets
// the way quiche does it (QuicPacketCreator::MultiPacketChaosProtect).
// bytesFree is the number of bytes available for frames in an Initial packet.
//
// The first packet carries the start and the end of the ClientHello, the middle goes into the
// packets that follow. A receiver thus needs all of them to make sense of the first one.
// It returns nil if the ClientHello fits into a single packet,
// in which case quiche fills the packets one after another.
func planQuicheClientHello(length, bytesFree protocol.ByteCount, rng *rand.Rand) [][]cryptoRange {
	const (
		minFirstFrameLength   = 55
		firstFrameLengthRange = 32
	)
	if length == 0 {
		return nil
	}
	minFrameSize := cryptoFrameOverhead(length-1, length)
	if bytesFree < 2*minFrameSize {
		return nil
	}
	maxFirstPacket := bytesFree - 2*minFrameSize
	maxOtherPackets := bytesFree - minFrameSize
	if length <= maxFirstPacket {
		return nil
	}
	firstPacketOccupied := maxOtherPackets - maxFirstPacket
	numPackets := (length + firstPacketOccupied + maxOtherPackets - 1) / maxOtherPackets
	dataInOtherPackets := (length + firstPacketOccupied + numPackets - 1) / numPackets
	if dataInOtherPackets < firstPacketOccupied {
		return nil
	}
	dataInFirstPacket := dataInOtherPackets - firstPacketOccupied
	firstFrameLength := protocol.ByteCount(minFirstFrameLength + rng.Uint64()%firstFrameLengthRange)
	if length <= firstFrameLength || dataInFirstPacket <= firstFrameLength {
		return nil
	}
	lastFrameLength := dataInFirstPacket - firstFrameLength

	plan := [][]cryptoRange{{
		{offset: 0, length: firstFrameLength},
		{offset: length - lastFrameLength, length: lastFrameLength},
	}}
	// The middle of the ClientHello fills the following packets, one frame per packet.
	offset, end := firstFrameLength, length-lastFrameLength
	for offset < end {
		remaining := end - offset
		n := min(remaining, bytesFree-cryptoFrameOverhead(offset, remaining))
		plan = append(plan, []cryptoRange{{offset: offset, length: n}})
		offset += n
	}
	return plan
}

// planNeqoClientHello spreads a ClientHello over Initial packets the way neqo does it
// (CryptoStreams::write_frame, with SNI slicing).
// packetLimit is the maximum size of an Initial packet, without the AEAD tag.
// bytesFree is the number of bytes available for frames in an Initial packet.
//
// The ClientHello is cut in two in the middle of the server name. The first packet carries the second part,
// followed by the first part. If the ClientHello doesn't fit into a single packet, the parts are shortened
// such that all packets carry about the same amount of data: the second part loses its beginning,
// or the first part loses its end. The data that's left over is sent in order, with every packet filled up.
// It returns nil if the ClientHello doesn't contain a server name, in which case neqo sends it in order.
func planNeqoClientHello(data []byte, packetLimit, bytesFree protocol.ByteCount) [][]cryptoRange {
	sniPos, sniLen, _, err := findSNIAndECH(data)
	if err != nil || sniPos < 0 || packetLimit <= 0 {
		return nil
	}
	length := protocol.ByteCount(len(data))
	mid := protocol.ByteCount(sniPos + sniLen/2)
	left := cryptoRange{offset: 0, length: mid}
	right := cryptoRange{offset: mid, length: length - mid}

	packetsNeeded := (length + packetLimit - 1) / packetLimit
	limit := length / packetsNeeded
	switch {
	case left.length+right.length <= limit:
	case left.length <= limit:
		// send the end of the second part
		cut := right.length + left.length - limit
		right.offset += cut
		right.length -= cut
	case right.length <= limit:
		// send the beginning of the first part
		left.length = limit - right.length
	default:
		left.length = limit / 2
		right.length = limit / 2
	}

	// chunk returns how much of a range fits into a packet with the given number of bytes left
	chunk := func(r cryptoRange, free protocol.ByteCount) protocol.ByteCount {
		hdrLen := 1 + protocol.ByteCount(quicvarint.Len(uint64(r.offset))) + 1
		if free < hdrLen+1 {
			return 0
		}
		n := min(r.length, free-hdrLen)
		hdrLen += protocol.ByteCount(quicvarint.Len(uint64(n))) - 1
		return min(r.length, free-hdrLen)
	}

	var first []cryptoRange
	free := bytesFree
	for _, r := range []cryptoRange{right, left} {
		n := chunk(r, free)
		if n == 0 {
			continue
		}
		first = append(first, cryptoRange{offset: r.offset, length: n})
		free -= cryptoFrameOverhead(r.offset, n) + n
	}
	if len(first) == 0 {
		return nil
	}
	plan := [][]cryptoRange{first}

	// Everything that wasn't sent in the first packet is sent in order.
	sent := make([]cryptoRange, len(first))
	copy(sent, first)
	if len(sent) == 2 && sent[0].offset > sent[1].offset {
		sent[0], sent[1] = sent[1], sent[0]
	}
	var unsent []cryptoRange
	var offset protocol.ByteCount
	for _, r := range sent {
		if r.offset > offset {
			unsent = append(unsent, cryptoRange{offset: offset, length: r.offset - offset})
		}
		offset = r.offset + r.length
	}
	if offset < length {
		unsent = append(unsent, cryptoRange{offset: offset, length: length - offset})
	}
	for len(unsent) > 0 {
		var packet []cryptoRange
		free := bytesFree
		for len(unsent) > 0 {
			n := chunk(unsent[0], free)
			if n == 0 {
				break
			}
			packet = append(packet, cryptoRange{offset: unsent[0].offset, length: n})
			free -= cryptoFrameOverhead(unsent[0].offset, n) + n
			if n == unsent[0].length {
				unsent = unsent[1:]
			} else {
				unsent[0].offset += n
				unsent[0].length -= n
			}
		}
		if len(packet) == 0 { // bytesFree is too small to make any progress
			return nil
		}
		plan = append(plan, packet)
	}
	return plan
}

// appleFirstFrameMargin is how far before the end of the datagram the first CRYPTO frame of Apple's QUIC stack ends:
// 999 bytes of the ClientHello are sent in a datagram of 1200 bytes, and 1149 bytes in one of 1350 bytes,
// whatever the length of the token and of the connection IDs.
const appleFirstFrameMargin = 201

// planAppleClientHello spreads a ClientHello of the given length over Initial packets the way Apple's QUIC stack
// does it. packetLimit is the maximum size of an Initial packet without the AEAD tag,
// bytesFree is the number of bytes available for frames in an Initial packet.
//
// The frames are in order. The first one has a fixed length, the packets that follow are filled up.
func planAppleClientHello(length, packetLimit, bytesFree protocol.ByteCount) [][]cryptoRange {
	fit := func(offset, remaining protocol.ByteCount) protocol.ByteCount {
		n := min(remaining, bytesFree)
		for n > 0 && n+cryptoFrameOverhead(offset, n) > bytesFree {
			n--
		}
		return n
	}
	const tagLen = 16
	first := min(fit(0, length), max(packetLimit+tagLen-appleFirstFrameMargin, 1))
	if first == 0 {
		return nil
	}
	plan := [][]cryptoRange{{{offset: 0, length: first}}}
	for offset := first; offset < length; {
		n := fit(offset, length-offset)
		if n == 0 {
			return nil
		}
		plan = append(plan, []cryptoRange{{offset: offset, length: n}})
		offset += n
	}
	return plan
}

// hasCompleteClientHello says if the entire first TLS handshake message was written to the stream.
func (s *initialCryptoStream) hasCompleteClientHello() bool {
	if len(s.writeBuf) < 4 {
		return false
	}
	length := int(s.writeBuf[1])<<16 | int(s.writeBuf[2])<<8 | int(s.writeBuf[3])
	return len(s.writeBuf) >= 4+length
}

// isPlanned says if the ClientHello is laid out according to a plan, see popFrames.
func (s *initialCryptoStream) isPlanned() bool {
	return s.layout == ClientHelloQuiche || s.layout == ClientHelloNeqo || s.layout == ClientHelloApple
}

// popFrames returns the CRYPTO frames for the next Initial packet.
// packetLimit is the maximum size of that packet, without the AEAD tag.
// bytesFree is the number of bytes available for frames in that packet.
//
// With [ClientHelloQuiche] and [ClientHelloNeqo], the ClientHello is laid out according to
// planQuicheClientHello and planNeqoClientHello, respectively.
// Everything else (retransmissions, a second ClientHello after a HelloRetryRequest, and the other layouts)
// is sent the usual way, with every packet filled up.
func (s *initialCryptoStream) popFrames(packetLimit, bytesFree protocol.ByteCount, v protocol.Version, rng *rand.Rand) []ackhandler.Frame {
	if s.isPlanned() && !s.planned && len(s.retransmissions) == 0 && s.writeOffset == 0 {
		s.planned = true
		switch s.layout {
		case ClientHelloQuiche:
			s.plan = planQuicheClientHello(protocol.ByteCount(len(s.writeBuf)), bytesFree, rng)
		case ClientHelloNeqo:
			s.plan = planNeqoClientHello(s.writeBuf, packetLimit, bytesFree)
		case ClientHelloApple:
			s.plan = planAppleClientHello(protocol.ByteCount(len(s.writeBuf)), packetLimit, bytesFree)
		}
	}
	if len(s.plan) == 0 || len(s.retransmissions) > 0 {
		var frames []ackhandler.Frame
		for s.HasData() {
			f, ok := s.PopCryptoFrame(bytesFree, v)
			if !ok {
				break
			}
			frames = append(frames, f)
			bytesFree -= f.Frame.Length(v)
		}
		return frames
	}

	ranges := s.plan[0]
	s.plan = s.plan[1:]
	frames := make([]ackhandler.Frame, 0, len(ranges))
	for _, r := range ranges {
		frames = append(frames, ackhandler.Frame{
			Frame:   &wire.CryptoFrame{Offset: r.offset, Data: s.writeBuf[r.offset : r.offset+r.length]},
			Handler: (*cryptoStreamAckHandler)(&s.baseCryptoStream),
		})
	}
	if len(s.plan) == 0 {
		// the entire ClientHello was sent
		s.writeOffset = protocol.ByteCount(len(s.writeBuf))
		s.writeBuf = nil
	}
	return frames
}

// popPlannedNewFrame pops new data, unless the ClientHello is still being sent according to the plan.
func (s *initialCryptoStream) popPlannedNewFrame(maxLen protocol.ByteCount) *wire.CryptoFrame {
	if len(s.plan) > 0 {
		return nil
	}
	return s.baseCryptoStream.popNewFrame(maxLen)
}
