package ackhandler

import (
	"testing"

	"github.com/nukilabs/quic-go/internal/monotime"
	"github.com/nukilabs/quic-go/internal/protocol"
	"github.com/nukilabs/quic-go/internal/utils"
	"github.com/nukilabs/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

type ackedFrameHandler struct{ acked, lost *int }

func (h ackedFrameHandler) OnAcked(wire.Frame) { *h.acked++ }
func (h ackedFrameHandler) OnLost(wire.Frame)  { *h.lost++ }

func newTestSentPacketHandler(initialPN protocol.PacketNumber, numbering PacketNumbering) SentPacketHandler {
	sph := NewSentPacketHandler(
		initialPN,
		1200,
		utils.NewRTTStats(),
		&utils.ConnectionStats{},
		false,
		false,
		nil,
		protocol.PerspectiveClient,
		nil,
		utils.DefaultLogger,
	)
	SetPacketNumbering(sph, numbering)
	return sph
}

func TestPacketNumberingNoSkipping(t *testing.T) {
	sph := newTestSentPacketHandler(1, PacketNumbering{NoSkipping: true, Length: PacketNumberLengthQuiche})
	now := monotime.Now()
	for i := range 2000 {
		pn, pnLen := sph.PeekPacketNumber(protocol.PacketNumberSpaceAppData)
		require.EqualValues(t, i+1, pn)
		if i < 60 {
			require.Equal(t, protocol.PacketNumberLen1, pnLen)
		}
		require.Equal(t, pn, sph.PopPacketNumber(protocol.PacketNumberSpaceAppData))
		sph.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
		if i%2 == 1 {
			_, err := sph.ReceivedAck(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 1, Largest: pn}}}, protocol.Encryption1RTT, now)
			require.NoError(t, err)
		}
	}
}

// The packet numbers of a Firefox handshake: the Initial packets start at a random number,
// Handshake and 1-RTT packets start at 0.
func TestPacketNumberingSeparateSpaces(t *testing.T) {
	sph := newTestSentPacketHandler(117, PacketNumbering{NoSkipping: true, SeparateSpaces: true, Length: PacketNumberLengthNeqo})
	now := monotime.Now()
	var acked, lost int
	send := func(encLevel protocol.EncryptionLevel, expected protocol.PacketNumber, expectedLen protocol.PacketNumberLen) {
		t.Helper()
		space := encLevel.PacketNumberSpace()
		pn, pnLen := sph.PeekPacketNumber(space)
		require.Equal(t, expected, pn)
		require.Equal(t, expectedLen, pnLen)
		// peeking doesn't change anything
		pn, _ = sph.PeekPacketNumber(space)
		require.Equal(t, expected, pn)
		require.Equal(t, expected, sph.PopPacketNumber(space))
		sph.SentPacket(now, pn, protocol.InvalidPacketNumber, nil,
			[]Frame{{Frame: &wire.PingFrame{}, Handler: ackedFrameHandler{acked: &acked, lost: &lost}}},
			encLevel, protocol.ECNNon, 1200, false, false,
		)
	}
	ack := func(encLevel protocol.EncryptionLevel, smallest, largest protocol.PacketNumber) error {
		_, err := sph.ReceivedAck(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: smallest, Largest: largest}}}, encLevel, now)
		return err
	}

	send(protocol.EncryptionInitial, 117, protocol.PacketNumberLen1)
	send(protocol.EncryptionInitial, 118, protocol.PacketNumberLen1)
	require.NoError(t, ack(protocol.EncryptionInitial, 117, 118))
	require.Equal(t, 2, acked)
	send(protocol.EncryptionInitial, 119, protocol.PacketNumberLen1)
	send(protocol.EncryptionHandshake, 0, protocol.PacketNumberLen1)
	send(protocol.EncryptionHandshake, 1, protocol.PacketNumberLen1)
	send(protocol.Encryption1RTT, 0, protocol.PacketNumberLen1)
	send(protocol.Encryption1RTT, 1, protocol.PacketNumberLen1)

	// an acknowledgment for a packet that wasn't sent
	require.Error(t, ack(protocol.EncryptionHandshake, 0, 2))
	require.NoError(t, ack(protocol.EncryptionHandshake, 0, 1))
	require.Equal(t, 4, acked)
	require.NoError(t, ack(protocol.Encryption1RTT, 0, 1))
	require.Equal(t, 6, acked)
	require.Error(t, ack(protocol.Encryption1RTT, 0, 2))

	for i := 2; i < 400; i++ {
		// twice the number of unacknowledged packets has to fit
		pnLen := protocol.PacketNumberLen1
		if (i-1)*2 >= 256 {
			pnLen = protocol.PacketNumberLen2
		}
		send(protocol.Encryption1RTT, protocol.PacketNumber(i), pnLen)
	}
	require.NoError(t, ack(protocol.Encryption1RTT, 2, 399))
	require.Equal(t, 6+398, acked)
	send(protocol.Encryption1RTT, 400, protocol.PacketNumberLen1)
	require.Zero(t, lost)
}

func TestPacketNumberLengthNeqo(t *testing.T) {
	// Before anything was acknowledged, the packet number itself has to fit.
	sph := newTestSentPacketHandler(254, PacketNumbering{NoSkipping: true, SeparateSpaces: true, Length: PacketNumberLengthNeqo})
	_, pnLen := sph.PeekPacketNumber(protocol.PacketNumberSpaceInitial)
	require.Equal(t, protocol.PacketNumberLen1, pnLen)
	sph = newTestSentPacketHandler(255, PacketNumbering{NoSkipping: true, SeparateSpaces: true, Length: PacketNumberLengthNeqo})
	_, pnLen = sph.PeekPacketNumber(protocol.PacketNumberSpaceInitial)
	require.Equal(t, protocol.PacketNumberLen2, pnLen)
	sph = newTestSentPacketHandler(1024, PacketNumbering{NoSkipping: true, SeparateSpaces: true, Length: PacketNumberLengthNeqo})
	pn, pnLen := sph.PeekPacketNumber(protocol.PacketNumberSpaceInitial)
	require.EqualValues(t, 1024, pn)
	require.Equal(t, protocol.PacketNumberLen2, pnLen)
}

// The packet numbers of a Firefox handshake that resumes a session: the 0-RTT packet is sent
// between Initial packets, and shares its packet number space with the 1-RTT packets.
func TestPacketNumberingInterleavedSpaces(t *testing.T) {
	sph := newTestSentPacketHandler(21, PacketNumbering{NoSkipping: true, SeparateSpaces: true, Length: PacketNumberLengthNeqo})
	now := monotime.Now()
	var acked, lost int
	send := func(encLevel protocol.EncryptionLevel, expected protocol.PacketNumber) {
		t.Helper()
		space := encLevel.PacketNumberSpace()
		pn, pnLen := sph.PeekPacketNumber(space)
		require.Equal(t, expected, pn)
		require.Equal(t, protocol.PacketNumberLen1, pnLen)
		require.Equal(t, expected, sph.PopPacketNumber(space))
		sph.SentPacket(now, pn, protocol.InvalidPacketNumber, nil,
			[]Frame{{Frame: &wire.PingFrame{}, Handler: ackedFrameHandler{acked: &acked, lost: &lost}}},
			encLevel, protocol.ECNNon, 1200, false, false,
		)
	}
	ack := func(encLevel protocol.EncryptionLevel, smallest, largest protocol.PacketNumber) error {
		_, err := sph.ReceivedAck(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: smallest, Largest: largest}}}, encLevel, now)
		return err
	}

	send(protocol.EncryptionInitial, 21)
	send(protocol.EncryptionInitial, 22)
	send(protocol.EncryptionInitial, 23)
	send(protocol.Encryption0RTT, 0)
	send(protocol.EncryptionInitial, 24)
	send(protocol.EncryptionHandshake, 0)
	send(protocol.Encryption1RTT, 1)
	send(protocol.EncryptionHandshake, 1)
	send(protocol.Encryption1RTT, 2)

	// The range of Initial packets spans the 0-RTT packet. It isn't acknowledged by it.
	require.NoError(t, ack(protocol.EncryptionInitial, 21, 24))
	require.Equal(t, 4, acked)
	require.Error(t, ack(protocol.EncryptionInitial, 21, 25))
	require.NoError(t, ack(protocol.EncryptionHandshake, 0, 1))
	require.Equal(t, 6, acked)
	require.Error(t, ack(protocol.Encryption1RTT, 0, 3))
	require.NoError(t, ack(protocol.Encryption1RTT, 0, 2))
	require.Equal(t, 9, acked)
	send(protocol.Encryption1RTT, 3)
	require.NoError(t, ack(protocol.Encryption1RTT, 3, 3))
	require.Equal(t, 10, acked)
	require.Zero(t, lost)
}
