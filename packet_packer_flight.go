package quic

import (
	"fmt"

	"github.com/nukilabs/quic-go/internal/ackhandler"
	"github.com/nukilabs/quic-go/internal/handshake"
	"github.com/nukilabs/quic-go/internal/monotime"
	"github.com/nukilabs/quic-go/internal/protocol"
	"github.com/nukilabs/quic-go/internal/udp"
	"github.com/nukilabs/quic-go/internal/wire"
)

// A chaosItem is a part of the payload of a packet that was chaos protected:
// either a frame, the ACK frame of the packet, or a run of PADDING frames.
type chaosItem struct {
	frame   wire.Frame
	isAck   bool
	padding protocol.ByteCount
}

// packQuicheLongHeaderPacket packs an Initial or a Handshake packet the way quiche does, see [FlightQuiche].
// It returns nil if there's nothing to send in these packet number spaces.
//
// quiche differs from quic-go in a number of ways:
//   - Every packet is sent in a datagram of its own.
//   - A Handshake packet carries either an ACK or CRYPTO frames, never both: the server's flight is
//     acknowledged while the certificate is still being verified. A client that resumes a session has
//     nothing to verify, its Finished shares a packet with the acknowledgment.
//   - Handshake packets are sent first. Once Handshake keys are available,
//     the server's Initial packets are not acknowledged anymore:
//     the Initial keys are dropped as soon as the first Handshake packet is sent.
func (p *packetPacker) packQuicheLongHeaderPacket(onlyAck bool, maxSize protocol.ByteCount, now monotime.Time, v protocol.Version) (*coalescedPacket, error) {
	handshakeSealer, err := p.cryptoSetup.GetHandshakeSealer()
	if err != nil && err != handshake.ErrKeysDropped && err != handshake.ErrKeysNotYetAvailable {
		return nil, err
	}
	if handshakeSealer != nil {
		var pl payload
		if ack := p.acks.GetAckFrame(protocol.EncryptionHandshake, now, true); ack != nil {
			pl.ack = ack
		}
		hdr := p.getLongHeader(protocol.EncryptionHandshake, v)
		maxPayloadSize := maxSize - protocol.ByteCount(handshakeSealer.Overhead()) - hdr.GetLength(v)
		if pl.ack != nil {
			pl.ack.Truncate(maxPayloadSize, v)
			pl.length = pl.ack.Length(v)
		}
		if !onlyAck && (pl.ack == nil || p.resumesSession()) {
			for p.cryptoStreamManager.HasData(protocol.EncryptionHandshake) {
				f, ok := p.cryptoStreamManager.PopCryptoFrame(protocol.EncryptionHandshake, maxPayloadSize-pl.length, v)
				if !ok {
					break
				}
				pl.frames = append(pl.frames, f)
				pl.length += f.Frame.Length(v)
			}
		}
		if pl.length > 0 {
			return p.finishLongHeaderPacket(hdr, pl, 0, handshakeSealer, v)
		}
	}

	initialSealer, err := p.cryptoSetup.GetInitialSealer()
	if err != nil && err != handshake.ErrKeysDropped {
		return nil, err
	}
	if initialSealer == nil {
		return nil, nil
	}
	hasCryptoData := p.cryptoStreamManager.HasData(protocol.EncryptionInitial)
	var pl payload
	if handshakeSealer == nil {
		pl.ack = p.acks.GetAckFrame(protocol.EncryptionInitial, now, onlyAck || !hasCryptoData)
	}
	if pl.ack == nil && (onlyAck || !hasCryptoData) {
		return nil, nil
	}
	hdr := p.getLongHeader(protocol.EncryptionInitial, v)
	maxPayloadSize := maxSize - protocol.ByteCount(initialSealer.Overhead()) - hdr.GetLength(v)
	if pl.ack != nil {
		pl.ack.Truncate(maxPayloadSize, v)
		pl.length = pl.ack.Length(v)
	}
	if !onlyAck && hasCryptoData {
		packetLimit := maxSize - protocol.ByteCount(initialSealer.Overhead())
		pl.frames = p.cryptoStreamManager.initialStream.popFrames(packetLimit, maxPayloadSize-pl.length, v, &p.rand)
		for _, f := range pl.frames {
			pl.length += f.Frame.Length(v)
		}
	}
	if pl.length == 0 {
		return nil, nil
	}
	// Initial packets are padded to fill the datagram.
	var padding protocol.ByteCount
	if !p.padsDatagram() {
		padding = maxPayloadSize - pl.length
	}
	if p.behavior.ChaosProtection != ChaosProtectionNone {
		pl, padding = p.chaosProtect(pl, padding, v)
	}
	packet, err := p.finishLongHeaderPacket(hdr, pl, padding, initialSealer, v)
	if err != nil {
		return nil, err
	}
	if p.padsDatagram() {
		p.padDatagram(packet, maxSize)
	}
	return packet, nil
}

// packAppleLongHeaderPacket packs an Initial or a Handshake packet the way Apple's QUIC stack does, see [FlightApple].
// It returns nil if there's nothing to send in these packet number spaces.
func (p *packetPacker) packAppleLongHeaderPacket(onlyAck bool, maxSize protocol.ByteCount, now monotime.Time, v protocol.Version) (*coalescedPacket, error) {
	handshakeSealer, err := p.cryptoSetup.GetHandshakeSealer()
	if err != nil && err != handshake.ErrKeysDropped && err != handshake.ErrKeysNotYetAvailable {
		return nil, err
	}
	initialSealer, err := p.cryptoSetup.GetInitialSealer()
	if err != nil && err != handshake.ErrKeysDropped {
		return nil, err
	}

	packHandshake := func(withData bool) (*coalescedPacket, error) {
		var pl payload
		if ack := p.acks.GetAckFrame(protocol.EncryptionHandshake, now, true); ack != nil {
			pl.ack = ack
		}
		hdr := p.getLongHeader(protocol.EncryptionHandshake, v)
		maxPayloadSize := maxSize - protocol.ByteCount(handshakeSealer.Overhead()) - hdr.GetLength(v)
		if pl.ack != nil {
			pl.ack.Truncate(maxPayloadSize, v)
			pl.length = pl.ack.Length(v)
		}
		for withData && p.cryptoStreamManager.HasData(protocol.EncryptionHandshake) {
			f, ok := p.cryptoStreamManager.PopCryptoFrame(protocol.EncryptionHandshake, maxPayloadSize-pl.length, v)
			if !ok {
				break
			}
			pl.frames = append(pl.frames, f)
			pl.length += f.Frame.Length(v)
		}
		if pl.length == 0 {
			return nil, nil
		}
		return p.finishLongHeaderPacket(hdr, pl, 0, handshakeSealer, v)
	}
	packInitial := func(withData bool) (*coalescedPacket, error) {
		var pl payload
		if ack := p.acks.GetAckFrame(protocol.EncryptionInitial, now, true); ack != nil {
			pl.ack = ack
		}
		hdr := p.getLongHeader(protocol.EncryptionInitial, v)
		maxPayloadSize := maxSize - protocol.ByteCount(initialSealer.Overhead()) - hdr.GetLength(v)
		if pl.ack != nil {
			pl.ack.Truncate(maxPayloadSize, v)
			pl.length = pl.ack.Length(v)
		}
		if withData {
			packetLimit := maxSize - protocol.ByteCount(initialSealer.Overhead())
			pl.frames = p.cryptoStreamManager.initialStream.popFrames(packetLimit, maxPayloadSize-pl.length, v, &p.rand)
			for _, f := range pl.frames {
				pl.length += f.Frame.Length(v)
			}
		}
		if pl.length == 0 {
			return nil, nil
		}
		// Initial packets fill the datagram, also the ones that only acknowledge.
		return p.finishLongHeaderPacket(hdr, pl, maxPayloadSize-pl.length, initialSealer, v)
	}

	if !onlyAck {
		if handshakeSealer != nil && p.cryptoStreamManager.HasData(protocol.EncryptionHandshake) {
			if packet, err := packHandshake(true); packet != nil || err != nil {
				return packet, err
			}
		}
		if initialSealer != nil && p.cryptoStreamManager.HasData(protocol.EncryptionInitial) {
			if packet, err := packInitial(true); packet != nil || err != nil {
				return packet, err
			}
		}
	}
	if initialSealer != nil {
		if packet, err := packInitial(false); packet != nil || err != nil {
			return packet, err
		}
	}
	if handshakeSealer != nil {
		return packHandshake(false)
	}
	return nil, nil
}

// packNeqoAckDatagram packs the datagram with which neqo acknowledges the server's handshake flight:
// an Initial and a Handshake packet, each carrying nothing but an ACK frame.
// It returns nil unless the client's Finished is waiting to be sent, and there is something to acknowledge.
//
// neqo acknowledges what it received before it continues with the handshake, so the acknowledgments
// are sent ahead of the Finished, instead of in the same packet.
func (p *packetPacker) packNeqoAckDatagram(maxSize protocol.ByteCount, now monotime.Time, v protocol.Version) (*coalescedPacket, error) {
	if p.perspective != protocol.PerspectiveClient || !p.cryptoStreamManager.HasData(protocol.EncryptionHandshake) {
		return nil, nil
	}
	handshakeSealer, err := p.cryptoSetup.GetHandshakeSealer()
	if err != nil {
		if err == handshake.ErrKeysDropped || err == handshake.ErrKeysNotYetAvailable {
			return nil, nil
		}
		return nil, err
	}
	initialSealer, err := p.cryptoSetup.GetInitialSealer()
	if err != nil && err != handshake.ErrKeysDropped {
		return nil, err
	}

	packet := &coalescedPacket{longHdrPackets: make([]*longHeaderPacket, 0, 2)}
	appendAck := func(encLevel protocol.EncryptionLevel, sealer sealer) error {
		ack := p.acks.GetAckFrame(encLevel, now, true)
		if ack == nil {
			return nil
		}
		if packet.buffer == nil {
			packet.buffer = udp.GetPacketBuffer()
		}
		hdr := p.getLongHeader(encLevel, v)
		ack.Truncate(maxSize-protocol.ByteCount(len(packet.buffer.Data))-hdr.GetLength(v)-protocol.ByteCount(sealer.Overhead()), v)
		if pn := p.pnManager.PopPacketNumber(encLevel.PacketNumberSpace()); pn != hdr.PacketNumber {
			return fmt.Errorf("packetPacker BUG: Peeked and Popped packet numbers do not match: expected %d, got %d", hdr.PacketNumber, pn)
		}
		longHdrPacket, err := p.appendLongHeaderPacket(packet.buffer, hdr, payload{ack: ack, length: ack.Length(v)}, 0, sealer, v)
		if err != nil {
			return err
		}
		packet.longHdrPackets = append(packet.longHdrPackets, longHdrPacket)
		return nil
	}
	if initialSealer != nil {
		if err := appendAck(protocol.EncryptionInitial, initialSealer); err != nil {
			return nil, err
		}
	}
	if err := appendAck(protocol.EncryptionHandshake, handshakeSealer); err != nil {
		return nil, err
	}
	if len(packet.longHdrPackets) == 0 {
		return nil, nil
	}
	if p.padsDatagram() {
		p.padDatagram(packet, maxSize)
	}
	return packet, nil
}

func (p *packetPacker) finishLongHeaderPacket(hdr *wire.ExtendedHeader, pl payload, padding protocol.ByteCount, sealer sealer, v protocol.Version) (*coalescedPacket, error) {
	encLevel := protocol.EncryptionHandshake
	if hdr.Type == protocol.PacketTypeInitial {
		encLevel = protocol.EncryptionInitial
	}
	if pn := p.pnManager.PopPacketNumber(encLevel.PacketNumberSpace()); pn != hdr.PacketNumber {
		return nil, fmt.Errorf("packetPacker BUG: Peeked and Popped packet numbers do not match: expected %d, got %d", hdr.PacketNumber, pn)
	}
	buffer := udp.GetPacketBuffer()
	longHdrPacket, err := p.appendLongHeaderPacket(buffer, hdr, pl, padding, sealer, v)
	if err != nil {
		return nil, err
	}
	return &coalescedPacket{buffer: buffer, longHdrPackets: []*longHeaderPacket{longHdrPacket}}, nil
}

// chaosProtect obfuscates the payload of a client's Initial packet the way quiche's
// QuicChaosProtector does it. It requires that the packet carries CRYPTO frames
// and that it is padded, and returns the payload unmodified otherwise.
//
// The CRYPTO frames are split up at random offsets, a couple of PING frames are added,
// the padding is spread between the frames, and finally the frames are shuffled.
// An ACK frame stays where it is: at the very beginning of the packet.
//
// The size of the packet is not changed: every byte spent on a new frame is taken from the padding.
// It returns the new payload and the padding that is left, which is part of the payload's layout.
func (p *packetPacker) chaosProtect(pl payload, padding protocol.ByteCount, v protocol.Version) (payload, protocol.ByteCount) {
	const maxAddedCryptoFrames, maxAddedPingFrames = 10, 10
	var minAddedCryptoFrames, minAddedPingFrames uint64 = 2, 2
	legacy := p.behavior.ChaosProtection == ChaosProtectionQuicheSinglePacket
	if legacy {
		minAddedCryptoFrames, minAddedPingFrames = 0, 0
	}
	if padding <= 0 {
		return pl, padding
	}
	// quiche keeps the frames in the order in which they were queued, ACK frame first
	items := make([]chaosItem, 0, 2*len(pl.frames)+maxAddedCryptoFrames+maxAddedPingFrames+2)
	if pl.ack != nil {
		items = append(items, chaosItem{frame: pl.ack, isAck: true})
	}
	var hasCrypto bool
	var cryptoStart, cryptoEnd protocol.ByteCount
	for _, f := range pl.frames {
		items = append(items, chaosItem{frame: f.Frame})
		cf, ok := f.Frame.(*wire.CryptoFrame)
		if !ok {
			continue
		}
		start, end := cf.Offset, cf.Offset+protocol.ByteCount(len(cf.Data))
		if !hasCrypto {
			cryptoStart, cryptoEnd = start, end
		} else {
			cryptoStart, cryptoEnd = min(cryptoStart, start), max(cryptoEnd, end)
		}
		hasCrypto = true
	}
	if !hasCrypto {
		return pl, padding
	}
	remainingPadding := padding
	frames := pl.frames
	length := pl.length

	// Split the CRYPTO frames.
	maxOverhead := cryptoFrameOverhead(cryptoEnd, cryptoEnd-cryptoStart)
	numAddedCryptoFrames := minAddedCryptoFrames + p.rand.Uint64()%(maxAddedCryptoFrames+1-minAddedCryptoFrames)
	for range numAddedCryptoFrames {
		if remainingPadding < maxOverhead {
			break
		}
		// Pick a random frame, and move the second part of its data to a new frame.
		item := items[p.rand.Uint64()%uint64(len(items))]
		cf, ok := item.frame.(*wire.CryptoFrame)
		if !ok || len(cf.Data) <= 1 {
			continue
		}
		oldOverhead := cryptoFrameOverhead(cf.Offset, protocol.ByteCount(len(cf.Data)))
		newDataLen := 1 + p.rand.Uint64()%uint64(len(cf.Data)-1)
		newFrame := &wire.CryptoFrame{
			Offset: cf.Offset + protocol.ByteCount(newDataLen),
			Data:   cf.Data[newDataLen:],
		}
		cf.Data = cf.Data[:newDataLen]
		var handler ackhandler.FrameHandler
		for _, f := range frames {
			if f.Frame == wire.Frame(cf) {
				handler = f.Handler
				break
			}
		}
		frames = append(frames, ackhandler.Frame{Frame: newFrame, Handler: handler})
		items = append(items, chaosItem{frame: newFrame})
		added := cryptoFrameOverhead(newFrame.Offset, protocol.ByteCount(len(newFrame.Data))) +
			cryptoFrameOverhead(cf.Offset, protocol.ByteCount(len(cf.Data))) - oldOverhead
		remainingPadding -= added
		length += added
	}

	// Add PING frames.
	if remainingPadding > 0 {
		numPingFrames := min(
			minAddedPingFrames+p.rand.Uint64()%(maxAddedPingFrames+1-minAddedPingFrames),
			uint64(remainingPadding),
		)
		if legacy {
			numPingFrames = p.rand.Uint64() % min(maxAddedPingFrames, uint64(remainingPadding))
		}
		for range numPingFrames {
			ping := &wire.PingFrame{}
			frames = append(frames, ackhandler.Frame{Frame: ping, Handler: emptyHandler{}})
			items = append(items, chaosItem{frame: ping})
		}
		remainingPadding -= protocol.ByteCount(numPingFrames)
		length += protocol.ByteCount(numPingFrames)
	}

	// Spread the padding: put a random share of what's left in front of every frame.
	spread := make([]chaosItem, 0, 2*len(items)+1)
	for _, item := range items {
		if n := protocol.ByteCount(p.rand.Uint64() % uint64(remainingPadding+1)); n > 0 && !item.isAck {
			spread = append(spread, chaosItem{padding: n})
			remainingPadding -= n
		}
		spread = append(spread, item)
	}
	if remainingPadding > 0 {
		spread = append(spread, chaosItem{padding: remainingPadding})
	}
	items = spread

	// Shuffle the frames: walk the list backwards, and swap each frame with a random earlier one.
	for i := len(items) - 1; i > 0; i-- {
		j := p.rand.Uint64() % uint64(i+1)
		if !items[i].isAck && !items[j].isAck {
			items[i], items[j] = items[j], items[i]
		}
	}

	pl.frames = frames
	pl.chaos = items
	padding -= length - pl.length
	pl.length = length
	return pl, padding
}

// appendChaosPayload serializes a payload that was chaos protected.
func appendChaosPayload(raw []byte, items []chaosItem, v protocol.Version) ([]byte, error) {
	for _, item := range items {
		if item.frame == nil {
			raw = append(raw, make([]byte, item.padding)...)
			continue
		}
		var err error
		raw, err = item.frame.Append(raw, v)
		if err != nil {
			return nil, err
		}
	}
	return raw, nil
}

// holdsBackInitialAck says if the acknowledgment for the server's Initial packets has to wait.
//
// neqo reads everything that the server sent before it sends anything itself. The server's Initial and
// Handshake packets are therefore acknowledged in the same datagram, see packNeqoAckDatagram, even if
// they didn't arrive at the same time. To get the same result, the acknowledgment for the Initial packets
// is held back until there is something to send in a Handshake packet.
// If the server's Handshake packets are lost, it's the server's job to retransmit them.
func (p *packetPacker) holdsBackInitialAck() bool {
	if p.behavior.Flight != FlightNeqo || p.perspective != protocol.PerspectiveClient {
		return false
	}
	if p.cryptoStreamManager.HasData(protocol.EncryptionInitial) || p.cryptoStreamManager.HasData(protocol.EncryptionHandshake) {
		return false
	}
	if _, err := p.cryptoSetup.GetHandshakeSealer(); err != nil {
		return false
	}
	acks, ok := p.acks.(interface{ HasHandshakeAck() bool })
	return ok && !acks.HasHandshakeAck()
}

// resumesSession says if the handshake resumes a TLS session, see [packetPacker.sessionResumed].
func (p *packetPacker) resumesSession() bool {
	return p.perspective == protocol.PerspectiveClient && p.sessionResumed != nil &&
		p.cryptoStreamManager.HasData(protocol.EncryptionHandshake) && p.sessionResumed()
}
