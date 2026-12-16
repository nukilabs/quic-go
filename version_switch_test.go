package quic

import (
	"testing"

	"github.com/nukilabs/quic-go/internal/handshake"
	"github.com/nukilabs/quic-go/internal/protocol"
	"github.com/nukilabs/quic-go/internal/udp"
	"github.com/nukilabs/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

// sealInitial builds an Initial packet like a server would send it in response to a client's first packet.
func sealInitial(t *testing.T, origDestConnID, destConnID protocol.ConnectionID, v protocol.Version) []byte {
	t.Helper()
	sealer, _ := handshake.NewInitialAEAD(origDestConnID, protocol.PerspectiveServer, v)
	payload := make([]byte, 64)
	payload[0] = 0x1 // PING, followed by PADDING
	hdr := &wire.ExtendedHeader{
		Header: wire.Header{
			Type:             protocol.PacketTypeInitial,
			Version:          v,
			DestConnectionID: destConnID,
			SrcConnectionID:  protocol.ParseConnectionID([]byte{1, 2, 3, 4}),
			Length:           protocol.ByteCount(2 + len(payload) + sealer.Overhead()),
		},
		PacketNumber:    1,
		PacketNumberLen: protocol.PacketNumberLen2,
	}
	raw, err := hdr.Append(nil, v)
	require.NoError(t, err)
	hdrLen := len(raw)
	raw = append(raw, sealer.Seal(nil, payload, hdr.PacketNumber, raw[:hdrLen])...)
	sealer.EncryptHeader(raw[hdrLen+2:hdrLen+2+16], &raw[0], raw[hdrLen-2:hdrLen])
	return raw
}

func TestCompatibleVersionNegotiation(t *testing.T) {
	v1, v2 := protocol.Version1, protocol.Version2
	offerV2 := &Fingerprint{TransportParameters: []TransportParameter{
		TransportParameterVersionInformation{Versions: []Version{VersionGREASE, v2, v1}},
	}}
	require.Equal(t, []protocol.Version{v2, v1}, offerV2.compatibleVersions())
	require.Empty(t, (*Fingerprint)(nil).compatibleVersions())

	newConn := func(f *Fingerprint) *testConnection {
		return newClientTestConnection(t, nil, &Config{DisablePathMTUDiscovery: true, Fingerprint: f}, false)
	}
	parse := func(b []byte) (*wire.Header, []byte) {
		hdr, data, _, err := wire.ParsePacket(b)
		require.NoError(t, err)
		return hdr, data
	}

	t.Run("server selects an offered version", func(t *testing.T) {
		tc := newConn(offerV2)
		hdr, data := parse(sealInitial(t, tc.destConnID, tc.srcConnID, v2))
		require.True(t, tc.conn.maybeSwitchVersion(hdr, data))
		require.Equal(t, v2, tc.conn.version)
		require.Equal(t, v2, tc.conn.ConnectionState().Version)
		// the packet can now be unpacked, and the server's version_information is accepted
		_, err := tc.conn.unpacker.UnpackLongHeader(hdr, data)
		require.NoError(t, err)
		require.NoError(t, tc.conn.checkVersionInformation(wire.VersionInformation{ChosenVersion: v2}))
		require.Error(t, tc.conn.checkVersionInformation(wire.VersionInformation{ChosenVersion: v1}))
		require.Error(t, tc.conn.checkVersionInformation(wire.VersionInformation{}))
		// there's no way back
		hdr, data = parse(sealInitial(t, tc.destConnID, tc.srcConnID, v1))
		require.False(t, tc.conn.maybeSwitchVersion(hdr, data))
		require.Equal(t, v2, tc.conn.version)
	})

	t.Run("version wasn't offered", func(t *testing.T) {
		tc := newConn(nil)
		hdr, data := parse(sealInitial(t, tc.destConnID, tc.srcConnID, v2))
		require.False(t, tc.conn.maybeSwitchVersion(hdr, data))
		require.Equal(t, v1, tc.conn.version)
	})

	t.Run("packet can't be opened", func(t *testing.T) {
		tc := newConn(offerV2)
		b := sealInitial(t, tc.destConnID, tc.srcConnID, v2)
		b[len(b)-1] ^= 0xff
		hdr, data := parse(b)
		require.False(t, tc.conn.maybeSwitchVersion(hdr, data))
		require.Equal(t, v1, tc.conn.version)
		// packets in the original version are still accepted
		hdr, data = parse(sealInitial(t, tc.destConnID, tc.srcConnID, v1))
		_, err := tc.conn.unpacker.UnpackLongHeader(hdr, data)
		require.NoError(t, err)
	})

	t.Run("after packets in the original version", func(t *testing.T) {
		tc := newConn(offerV2)
		tc.conn.receivedFirstPacket = true
		tc.conn.handshakeDestConnID = protocol.ParseConnectionID([]byte{1, 2, 3, 4})
		hdr, data := parse(sealInitial(t, tc.destConnID, tc.srcConnID, v2))
		require.True(t, tc.conn.maybeSwitchVersion(hdr, data))
		require.Equal(t, v2, tc.conn.version)
	})

	t.Run("after a Retry", func(t *testing.T) {
		tc := newConn(offerV2)
		retrySrcConnID := protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6, 7, 8})
		tc.conn.receivedRetry = true
		tc.conn.retrySrcConnID = retrySrcConnID
		tc.conn.cryptoStreamHandler.ChangeConnectionID(retrySrcConnID)
		hdr, data := parse(sealInitial(t, retrySrcConnID, tc.srcConnID, v2))
		require.True(t, tc.conn.maybeSwitchVersion(hdr, data))
		require.Equal(t, v2, tc.conn.version)
	})

	t.Run("Handshake packet before the switch", func(t *testing.T) {
		tc := newConn(offerV2)
		b := sealInitial(t, tc.destConnID, tc.srcConnID, v2)
		b[0] = b[0]&^0x30 | 0x30 // a Handshake packet in QUIC v2
		hdr, _ := parse(b)
		require.Equal(t, protocol.PacketTypeHandshake, hdr.Type)
		p := receivedPacket{data: b, buffer: udp.GetPacketBuffer()}
		require.True(t, tc.conn.queueForVersionSwitch(p, hdr, 0))
		require.Len(t, tc.conn.undecryptablePackets, 1)
		require.Equal(t, b, tc.conn.undecryptablePackets[0].data)
		require.Equal(t, v1, tc.conn.version)
		// not for versions that weren't offered
		require.False(t, newConn(nil).conn.queueForVersionSwitch(p, hdr, 0))
	})
}
