package self_test

import (
	"context"
	"io"
	"slices"
	"testing"
	"time"

	"github.com/nukilabs/quic-go"
	"github.com/nukilabs/quic-go/internal/protocol"
	"github.com/nukilabs/quic-go/qlog"
	"github.com/nukilabs/quic-go/qlogwriter"

	"github.com/stretchr/testify/require"
)

// chromeFingerprint is the fingerprint of Chrome.
func chromeFingerprint() *quic.Fingerprint {
	return &quic.Fingerprint{
		DestinationConnectionIDLength: quic.QuicheDestinationConnectionIDLength,
		FirstPacketNumber:             quic.QuicheFirstPacketNumber,
		TransportParameters: []quic.TransportParameter{
			quic.TransportParameterMaxIdleTimeout,
			quic.TransportParameterVarint{ID: 0x03, Value: 1472},
			quic.TransportParameterInitialMaxData,
			quic.TransportParameterInitialMaxStreamDataBidiLocal,
			quic.TransportParameterInitialMaxStreamDataBidiRemote,
			quic.TransportParameterInitialMaxStreamDataUni,
			quic.TransportParameterInitialMaxStreamsBidi,
			quic.TransportParameterInitialMaxStreamsUni,
			quic.TransportParameterInitialSourceConnectionID,
			quic.TransportParameterBytes{ID: 0x3128, Value: []byte("ORIG")},
			quic.TransportParameterVersionInformation{Versions: []quic.Version{quic.VersionGREASE, quic.Version1}, Order: quic.QuicheVersionOrder},
			quic.TransportParameterGREASE{},
		},
		TransportParameterOrder: quic.QuicheTransportParameterOrder,
		Behavior:                quic.QuicheBehaviorV2,
	}
}

// firefoxFingerprint is the fingerprint of Firefox.
func firefoxFingerprint() *quic.Fingerprint {
	return &quic.Fingerprint{
		DestinationConnectionIDLength: quic.NeqoDestinationConnectionIDLength,
		FirstPacketNumber:             quic.NeqoFirstPacketNumber,
		TransportParameters: []quic.TransportParameter{
			quic.TransportParameterMaxIdleTimeout,
			quic.TransportParameterInitialMaxData,
			quic.TransportParameterInitialMaxStreamDataBidiLocal,
			quic.TransportParameterInitialMaxStreamDataBidiRemote,
			quic.TransportParameterInitialMaxStreamDataUni,
			quic.TransportParameterInitialMaxStreamsBidi,
			quic.TransportParameterInitialMaxStreamsUni,
			quic.TransportParameterVarint{ID: 0x0b, Value: 20},
			quic.TransportParameterVarint{ID: 0x0e, Value: 8},
			quic.TransportParameterInitialSourceConnectionID,
			quic.TransportParameterVersionInformation{Versions: []quic.Version{quic.VersionGREASE, quic.Version2, quic.Version1}},
		},
		Behavior: quic.NeqoBehavior,
	}
}

// exchangeData transfers some data in both directions.
func exchangeData(t *testing.T, ctx context.Context, client, server *quic.Conn) {
	t.Helper()
	str, err := client.OpenStreamSync(ctx)
	require.NoError(t, err)
	go func() {
		str.Write(PRData)
		str.Close()
	}()
	serverStr, err := server.AcceptStream(ctx)
	require.NoError(t, err)
	serverStr.SetReadDeadline(time.Now().Add(5 * time.Second))
	data, err := io.ReadAll(serverStr)
	require.NoError(t, err)
	require.Equal(t, PRData, data)
	_, err = serverStr.Write(PRData)
	require.NoError(t, err)
	require.NoError(t, serverStr.Close())
	str.SetReadDeadline(time.Now().Add(5 * time.Second))
	data, err = io.ReadAll(str)
	require.NoError(t, err)
	require.Equal(t, PRData, data)
}

func TestQuicheClient(t *testing.T) {
	ln, err := quic.Listen(newUDPConnLocalhost(t), getTLSConfig(), getQuicConfig(nil))
	require.NoError(t, err)
	defer ln.Close()

	counter, tracer := newPacketTracer()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, err := quic.Dial(ctx, newUDPConnLocalhost(t), ln.Addr(), getTLSClientConfig(), getQuicConfig(&quic.Config{
		Fingerprint:       chromeFingerprint(),
		InitialPacketSize: 1250,
		Tracer:            func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return tracer },
	}))
	require.NoError(t, err)
	defer client.CloseWithError(0, "")
	server, err := ln.Accept(ctx)
	require.NoError(t, err)
	defer server.CloseWithError(0, "")

	exchangeData(t, ctx, client, server)

	var sent []qlog.PacketSent
	for _, ev := range counter.recorder.Events(qlog.PacketSent{}) {
		sent = append(sent, ev.(qlog.PacketSent))
	}
	require.NotEmpty(t, sent)

	// The first packet is an Initial packet with packet number 1, sent to an 8-byte connection ID.
	// It is chaos protected: the CRYPTO frames are mixed with PING frames.
	first := sent[0]
	require.Equal(t, qlog.PacketTypeInitial, first.Header.PacketType)
	require.EqualValues(t, 1, first.Header.PacketNumber)
	require.Equal(t, 8, first.Header.DestConnectionID.Len())
	require.EqualValues(t, 1250, first.Raw.Length)
	var numCrypto, numPing int
	for _, f := range first.Frames {
		switch f.Frame.(type) {
		case *qlog.CryptoFrame:
			numCrypto++
		case *qlog.PingFrame:
			numPing++
		}
	}
	require.Greater(t, numCrypto, 2)
	require.GreaterOrEqual(t, numPing, 2)

	var numRequestPackets int
	for i, p := range sent {
		// no packet number is skipped
		require.EqualValues(t, i+1, p.Header.PacketNumber)
		var hasAck, hasCrypto, hasStream bool
		for _, f := range p.Frames {
			switch f.Frame.(type) {
			case *qlog.AckFrame:
				hasAck = true
			case *qlog.CryptoFrame:
				hasCrypto = true
			case *qlog.StreamFrame:
				hasStream = true
			case *qlog.RetireConnectionIDFrame:
				// the connection ID is not rotated
				t.Fatalf("packet %d retires a connection ID", p.Header.PacketNumber)
			}
		}
		if p.Header.PacketType == qlog.PacketTypeHandshake {
			// a Handshake packet carries either an ACK or CRYPTO frames
			require.NotEqual(t, hasAck, hasCrypto)
		}
		if hasStream {
			numRequestPackets++
		}
	}
	require.NotZero(t, numRequestPackets)
}

func TestNeqoClient(t *testing.T) {
	ln, err := quic.Listen(newUDPConnLocalhost(t), getTLSConfig(), getQuicConfig(nil))
	require.NoError(t, err)
	defer ln.Close()

	counter, tracer := newPacketTracer()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// Firefox uses connection IDs of 3 bytes
	tr := &quic.Transport{Conn: newUDPConnLocalhost(t), ConnectionIDLength: 3}
	defer tr.Close()
	client, err := tr.Dial(ctx, ln.Addr(), getTLSClientConfig(), getQuicConfig(&quic.Config{
		Fingerprint:       firefoxFingerprint(),
		InitialPacketSize: 1252,
		Tracer:            func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return tracer },
	}))
	require.NoError(t, err)
	defer client.CloseWithError(0, "")
	server, err := ln.Accept(ctx)
	require.NoError(t, err)
	defer server.CloseWithError(0, "")

	exchangeData(t, ctx, client, server)

	var sent []qlog.PacketSent
	for _, ev := range counter.recorder.Events(qlog.PacketSent{}) {
		sent = append(sent, ev.(qlog.PacketSent))
	}
	require.NotEmpty(t, sent)

	// The first packet is an Initial packet with a random packet number, sent to a connection ID of at least 8 bytes.
	// The ClientHello is cut in two in the server name. The end is sent first, followed by the beginning.
	first := sent[0]
	require.Equal(t, qlog.PacketTypeInitial, first.Header.PacketType)
	firstPN := first.Header.PacketNumber
	require.GreaterOrEqual(t, firstPN, protocol.PacketNumber(1))
	require.LessOrEqual(t, firstPN, protocol.PacketNumber(1024))
	require.GreaterOrEqual(t, first.Header.DestConnectionID.Len(), 8)
	require.Equal(t, 3, first.Header.SrcConnectionID.Len())
	require.Len(t, first.Frames, 2)
	second, ok := first.Frames[0].Frame.(*qlog.CryptoFrame)
	require.True(t, ok)
	firstHalf, ok := first.Frames[1].Frame.(*qlog.CryptoFrame)
	require.True(t, ok)
	require.Zero(t, firstHalf.Offset)
	require.Less(t, int(firstHalf.Length), 200)
	require.GreaterOrEqual(t, second.Offset, firstHalf.Length)
	// the datagram is padded, not the packet
	require.Empty(t, counter.recorder.Events(qlog.PacketLost{}))

	// Initial packets continue the numbering, Handshake and 1-RTT packets start at 0.
	next := map[qlog.PacketType]protocol.PacketNumber{qlog.PacketTypeInitial: firstPN}
	var numAckOnlyHandshake int
	for _, p := range sent {
		require.Equal(t, next[p.Header.PacketType], p.Header.PacketNumber, "%s packet", p.Header.PacketType)
		next[p.Header.PacketType]++
		if p.Header.PacketType == qlog.PacketTypeHandshake && len(p.Frames) == 1 {
			if _, ok := p.Frames[0].Frame.(*qlog.AckFrame); ok {
				numAckOnlyHandshake++
			}
		}
	}
	// the server's flight is acknowledged before the Finished is sent
	require.NotZero(t, numAckOnlyHandshake)
	require.Greater(t, next[qlog.PacketType1RTT], protocol.PacketNumber(3))
}

func TestNeqoClientResumption(t *testing.T) {
	ln, err := quic.ListenEarly(newUDPConnLocalhost(t), getTLSConfig(), getQuicConfig(&quic.Config{Allow0RTT: true}))
	require.NoError(t, err)
	defer ln.Close()
	tlsConf := dialAndReceiveTicket(t, ln, newUDPConnLocalhost(t), nil)

	counter, tracer := newPacketTracer()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tr := &quic.Transport{Conn: newUDPConnLocalhost(t), ConnectionIDLength: 3}
	defer tr.Close()
	client, err := tr.DialEarly(ctx, ln.Addr(), tlsConf, getQuicConfig(&quic.Config{
		Fingerprint:       firefoxFingerprint(),
		InitialPacketSize: 1252,
		Tracer:            func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return tracer },
	}))
	require.NoError(t, err)
	defer client.CloseWithError(0, "")
	// like the control stream of an HTTP/3 client, opened as soon as the connection exists
	early, err := client.OpenUniStream()
	require.NoError(t, err)
	_, err = early.Write([]byte("early data"))
	require.NoError(t, err)
	server, err := ln.Accept(ctx)
	require.NoError(t, err)
	defer server.CloseWithError(0, "")
	serverStr, err := server.AcceptUniStream(ctx)
	require.NoError(t, err)
	data := make([]byte, 10)
	_, err = io.ReadFull(serverStr, data)
	require.NoError(t, err)
	require.Equal(t, "early data", string(data))

	select {
	case <-client.HandshakeComplete():
	case <-ctx.Done():
		t.Fatal("handshake did not complete")
	}
	require.True(t, client.ConnectionState().Used0RTT)
	require.False(t, client.Rejected0RTT())
	exchangeData(t, ctx, client, server)

	var sent []qlog.PacketSent
	for _, ev := range counter.recorder.Events(qlog.PacketSent{}) {
		sent = append(sent, ev.(qlog.PacketSent))
	}
	require.Greater(t, len(sent), 4)

	// The 0-RTT packet shares a padded datagram with the Initial packet.
	// It issues a single connection ID and carries the data the application had queued.
	require.Equal(t, qlog.PacketTypeInitial, sent[0].Header.PacketType)
	zeroRTT := sent[1]
	require.Equal(t, qlog.PacketType0RTT, zeroRTT.Header.PacketType)
	require.Zero(t, zeroRTT.Header.PacketNumber)
	require.Equal(t, 1252, sent[0].Raw.Length+zeroRTT.Raw.Length)
	var numConnIDs, numStreamFrames int
	for _, f := range zeroRTT.Frames {
		switch f.Frame.(type) {
		case *qlog.NewConnectionIDFrame:
			numConnIDs++
		case *qlog.StreamFrame:
			numStreamFrames++
		}
	}
	require.Equal(t, 1, numConnIDs)
	require.Equal(t, 1, numStreamFrames)

	// The server's flight is answered with a single datagram: there is no certificate to verify, so the
	// acknowledgments, the Finished and a 1-RTT packet that issues the remaining connection IDs go out together.
	// The 1-RTT packet continues the numbering of the 0-RTT packets, and takes the padding of the datagram.
	first := slices.IndexFunc(sent, func(p qlog.PacketSent) bool { return p.Header.PacketType == qlog.PacketTypeHandshake })
	require.Greater(t, first, 1)
	require.Greater(t, len(sent), first+1)
	rest := sent[first-1:]
	require.Equal(t, qlog.PacketTypeInitial, rest[0].Header.PacketType)
	require.Len(t, rest[0].Frames, 1)
	require.IsType(t, &qlog.AckFrame{}, rest[0].Frames[0].Frame)
	handshake := rest[1]
	require.Zero(t, handshake.Header.PacketNumber)
	require.Len(t, handshake.Frames, 2)
	require.IsType(t, &qlog.AckFrame{}, handshake.Frames[0].Frame)
	require.IsType(t, &qlog.CryptoFrame{}, handshake.Frames[1].Frame)
	oneRTT := rest[2]
	require.Equal(t, qlog.PacketType1RTT, oneRTT.Header.PacketType)
	require.Equal(t, protocol.PacketNumber(1), oneRTT.Header.PacketNumber)
	require.Equal(t, 1252, rest[0].Raw.Length+handshake.Raw.Length+oneRTT.Raw.Length)
	var padded bool
	numConnIDs = 0
	for _, f := range oneRTT.Frames {
		switch f.Frame.(type) {
		case *qlog.NewConnectionIDFrame:
			numConnIDs++
		case *qlog.PaddingFrame:
			padded = true
		}
	}
	require.NotZero(t, numConnIDs)
	require.True(t, padded)

	next := protocol.PacketNumber(2)
	for _, p := range rest[3:] {
		require.NotEqual(t, qlog.PacketTypeHandshake, p.Header.PacketType)
		if p.Header.PacketType == qlog.PacketType1RTT {
			require.Equal(t, next, p.Header.PacketNumber)
			next++
		}
	}
}

func TestQuicheClientResumption(t *testing.T) {
	ln, err := quic.ListenEarly(newUDPConnLocalhost(t), getTLSConfig(), getQuicConfig(&quic.Config{Allow0RTT: true}))
	require.NoError(t, err)
	defer ln.Close()
	tlsConf := dialAndReceiveTicket(t, ln, newUDPConnLocalhost(t), nil)

	counter, tracer := newPacketTracer()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, err := quic.DialEarly(ctx, newUDPConnLocalhost(t), ln.Addr(), tlsConf, getQuicConfig(&quic.Config{
		Fingerprint:       chromeFingerprint(),
		InitialPacketSize: 1250,
		Tracer:            func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return tracer },
	}))
	require.NoError(t, err)
	defer client.CloseWithError(0, "")
	// like an HTTP/3 client that sends its control stream and a request as early data
	control, err := client.OpenUniStream()
	require.NoError(t, err)
	_, err = control.Write([]byte("settings"))
	require.NoError(t, err)
	request, err := client.OpenStream()
	require.NoError(t, err)
	_, err = request.Write([]byte("request"))
	require.NoError(t, err)
	require.NoError(t, request.Close())

	server, err := ln.Accept(ctx)
	require.NoError(t, err)
	defer server.CloseWithError(0, "")
	serverStr, err := server.AcceptStream(ctx)
	require.NoError(t, err)
	data, err := io.ReadAll(serverStr)
	require.NoError(t, err)
	require.Equal(t, "request", string(data))
	_, err = serverStr.Write([]byte("response"))
	require.NoError(t, err)
	require.NoError(t, serverStr.Close())
	data, err = io.ReadAll(request)
	require.NoError(t, err)
	require.Equal(t, "response", string(data))
	require.True(t, client.ConnectionState().Used0RTT)

	var sent []qlog.PacketSent
	for _, ev := range counter.recorder.Events(qlog.PacketSent{}) {
		sent = append(sent, ev.(qlog.PacketSent))
	}
	var num0RTT, numHandshake int
	for i, p := range sent {
		// 0-RTT and 1-RTT packets continue the numbering of the Initial packets
		require.EqualValues(t, i+1, p.Header.PacketNumber)
		switch p.Header.PacketType {
		case qlog.PacketType0RTT:
			require.Zero(t, numHandshake)
			num0RTT++
			for _, f := range p.Frames {
				require.IsType(t, &qlog.StreamFrame{}, f.Frame)
			}
		case qlog.PacketTypeHandshake:
			// There is no certificate to verify when a session is resumed:
			// the Finished is sent with the acknowledgment of the server's flight.
			numHandshake++
			require.Len(t, p.Frames, 2)
			require.IsType(t, &qlog.AckFrame{}, p.Frames[0].Frame)
			require.IsType(t, &qlog.CryptoFrame{}, p.Frames[1].Frame)
		}
	}
	require.NotZero(t, num0RTT)
	require.Equal(t, 1, numHandshake)
}

// safariFingerprint is the fingerprint of Safari.
func safariFingerprint() *quic.Fingerprint {
	return &quic.Fingerprint{
		DestinationConnectionIDLength: quic.AppleDestinationConnectionIDLength,
		FirstPacketNumber:             quic.AppleFirstPacketNumber,
		TransportParameters: []quic.TransportParameter{
			quic.TransportParameterInitialMaxData,
			quic.TransportParameterInitialMaxStreamDataBidiLocal,
			quic.TransportParameterInitialMaxStreamDataBidiRemote,
			quic.TransportParameterInitialMaxStreamDataUni,
			quic.TransportParameterInitialMaxStreamsUni,
			quic.TransportParameterVarint{ID: 0x0e, Value: 64},
			quic.TransportParameterInitialSourceConnectionID,
		},
		TransportParameterOrder: quic.AppleTransportParameterOrder,
		Behavior:                quic.AppleBehaviorV1,
	}
}

func sentPackets(counter *packetCounter) []qlog.PacketSent {
	var sent []qlog.PacketSent
	for _, ev := range counter.recorder.Events(qlog.PacketSent{}) {
		sent = append(sent, ev.(qlog.PacketSent))
	}
	return sent
}

func isAckOnly(p qlog.PacketSent) bool {
	if len(p.Frames) != 1 {
		return false
	}
	_, ok := p.Frames[0].Frame.(*qlog.AckFrame)
	return ok
}

func TestAppleClient(t *testing.T) {
	ln, err := quic.Listen(newUDPConnLocalhost(t), getTLSConfig(), getQuicConfig(nil))
	require.NoError(t, err)
	defer ln.Close()

	counter, tracer := newPacketTracer()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, err := quic.Dial(ctx, newUDPConnLocalhost(t), ln.Addr(), getTLSClientConfig(), getQuicConfig(&quic.Config{
		Fingerprint:       safariFingerprint(),
		InitialPacketSize: 1200,
		Tracer:            func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return tracer },
	}))
	require.NoError(t, err)
	defer client.CloseWithError(0, "")
	server, err := ln.Accept(ctx)
	require.NoError(t, err)
	defer server.CloseWithError(0, "")

	exchangeData(t, ctx, client, server)

	sent := sentPackets(counter)
	require.NotEmpty(t, sent)

	// The first packet is an Initial packet with packet number 0, sent to a connection ID of 8 bytes.
	// Its CRYPTO frame ends 201 bytes before the end of the datagram, if the ClientHello is long enough.
	first := sent[0]
	require.Equal(t, qlog.PacketTypeInitial, first.Header.PacketType)
	require.Zero(t, first.Header.PacketNumber)
	require.Equal(t, 8, first.Header.DestConnectionID.Len())
	require.Zero(t, first.Header.SrcConnectionID.Len())
	crypto := cryptoFrame(first)
	require.NotNil(t, crypto)
	require.Zero(t, crypto.Offset)
	if sent[1].Header.PacketType == qlog.PacketTypeInitial && !isAckOnly(sent[1]) {
		require.EqualValues(t, 1200-201, crypto.Length)
		next := cryptoFrame(sent[1])
		require.NotNil(t, next)
		require.EqualValues(t, 1200-201, next.Offset)
	}

	// Every packet number space starts at 0. Packets are not coalesced: every Initial packet fills its datagram.
	// The server's flight is acknowledged with an Initial and a Handshake packet before the Finished is sent,
	// which then doesn't carry an acknowledgment.
	next := make(map[qlog.PacketType]protocol.PacketNumber)
	var order []string
	for _, p := range sent {
		require.Equal(t, next[p.Header.PacketType], p.Header.PacketNumber, "%s packet", p.Header.PacketType)
		next[p.Header.PacketType]++
		switch p.Header.PacketType {
		case qlog.PacketTypeInitial:
			require.EqualValues(t, 1200, p.Raw.Length)
			if isAckOnly(p) || hasAckAndPadding(p) {
				order = append(order, "initial-ack")
			}
		case qlog.PacketTypeHandshake:
			if isAckOnly(p) {
				order = append(order, "handshake-ack")
				continue
			}
			order = append(order, "finished")
			require.Len(t, p.Frames, 1)
			require.IsType(t, &qlog.CryptoFrame{}, p.Frames[0].Frame)
		}
	}
	require.GreaterOrEqual(t, len(order), 3)
	require.Equal(t, []string{"initial-ack", "handshake-ack"}, order[:2])
	require.Contains(t, order, "finished")
	require.Greater(t, next[qlog.PacketType1RTT], protocol.PacketNumber(2))
}

func cryptoFrame(p qlog.PacketSent) *qlog.CryptoFrame {
	for _, f := range p.Frames {
		if c, ok := f.Frame.(*qlog.CryptoFrame); ok {
			return c
		}
	}
	return nil
}

func hasAckAndPadding(p qlog.PacketSent) bool {
	var hasAck bool
	for _, f := range p.Frames {
		switch f.Frame.(type) {
		case *qlog.AckFrame:
			hasAck = true
		case *qlog.CryptoFrame:
			return false
		}
	}
	return hasAck
}

func TestAppleClientResumption(t *testing.T) {
	ln, err := quic.ListenEarly(newUDPConnLocalhost(t), getTLSConfig(), getQuicConfig(&quic.Config{Allow0RTT: true}))
	require.NoError(t, err)
	defer ln.Close()
	tlsConf := dialAndReceiveTicket(t, ln, newUDPConnLocalhost(t), nil)

	counter, tracer := newPacketTracer()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, err := quic.DialEarly(ctx, newUDPConnLocalhost(t), ln.Addr(), tlsConf, getQuicConfig(&quic.Config{
		Fingerprint:       safariFingerprint(),
		InitialPacketSize: 1200,
		Tracer:            func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return tracer },
	}))
	require.NoError(t, err)
	defer client.CloseWithError(0, "")
	// like an HTTP/3 client that sends its control stream and a request as early data
	control, err := client.OpenUniStream()
	require.NoError(t, err)
	_, err = control.Write([]byte("settings"))
	require.NoError(t, err)
	request, err := client.OpenStream()
	require.NoError(t, err)
	_, err = request.Write([]byte("request"))
	require.NoError(t, err)
	require.NoError(t, request.Close())

	server, err := ln.Accept(ctx)
	require.NoError(t, err)
	defer server.CloseWithError(0, "")
	serverStr, err := server.AcceptStream(ctx)
	require.NoError(t, err)
	data, err := io.ReadAll(serverStr)
	require.NoError(t, err)
	require.Equal(t, "request", string(data))
	_, err = serverStr.Write([]byte("response"))
	require.NoError(t, err)
	require.NoError(t, serverStr.Close())
	data, err = io.ReadAll(request)
	require.NoError(t, err)
	require.Equal(t, "response", string(data))
	require.True(t, client.ConnectionState().Used0RTT)

	// the Initial packets are acknowledged after the response was read
	require.Eventually(t, func() bool {
		return slices.ContainsFunc(sentPackets(counter), func(p qlog.PacketSent) bool {
			return p.Header.PacketType == qlog.PacketTypeInitial && hasAckAndPadding(p)
		})
	}, time.Second, 5*time.Millisecond)

	// The control stream and the request share the one 0-RTT packet, which has packet number 0.
	// The Finished is sent with the acknowledgment of the server's flight, before the Initial packets are acknowledged.
	var early []qlog.PacketSent
	var order []string
	for _, p := range sentPackets(counter) {
		switch p.Header.PacketType {
		case qlog.PacketType0RTT:
			early = append(early, p)
		case qlog.PacketTypeInitial:
			require.EqualValues(t, 1200, p.Raw.Length)
			if hasAckAndPadding(p) {
				order = append(order, "initial-ack")
			}
		case qlog.PacketTypeHandshake:
			order = append(order, "finished")
			require.Len(t, p.Frames, 2)
			require.IsType(t, &qlog.AckFrame{}, p.Frames[0].Frame)
			require.IsType(t, &qlog.CryptoFrame{}, p.Frames[1].Frame)
		}
	}
	require.Len(t, early, 1)
	require.Zero(t, early[0].Header.PacketNumber)
	require.Len(t, early[0].Frames, 2)
	for i, id := range []quic.StreamID{2, 0} {
		f, ok := early[0].Frames[i].Frame.(*qlog.StreamFrame)
		require.True(t, ok)
		require.Equal(t, id, f.StreamID)
	}
	require.Equal(t, []string{"finished", "initial-ack"}, order)
}

// Chrome up to version 132: the first packet of a ClientHello that doesn't fit into one is sent as it is.
func TestQuicheLegacyClient(t *testing.T) {
	ln, err := quic.Listen(newUDPConnLocalhost(t), getTLSConfig(), getQuicConfig(nil))
	require.NoError(t, err)
	defer ln.Close()

	fp := chromeFingerprint()
	fp.Behavior = quic.QuicheBehaviorV1
	for i, tp := range fp.TransportParameters {
		if vi, ok := tp.(quic.TransportParameterVersionInformation); ok {
			vi.ID = 0xff73db
			fp.TransportParameters[i] = vi
		}
	}
	// enough transport parameters for a ClientHello of two packets
	for i := range 12 {
		fp.TransportParameters = append(fp.TransportParameters, quic.TransportParameterBytes{ID: 0x3129 + uint64(i), Value: make([]byte, 100)})
	}
	counter, tracer := newPacketTracer()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, err := quic.Dial(ctx, newUDPConnLocalhost(t), ln.Addr(), getTLSClientConfig(), getQuicConfig(&quic.Config{
		Fingerprint:       fp,
		InitialPacketSize: 1250,
		Tracer:            func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return tracer },
	}))
	require.NoError(t, err)
	defer client.CloseWithError(0, "")
	server, err := ln.Accept(ctx)
	require.NoError(t, err)
	defer server.CloseWithError(0, "")

	exchangeData(t, ctx, client, server)

	sent := sentPackets(counter)
	require.Greater(t, len(sent), 2)
	first, second := sent[0], sent[1]
	require.Equal(t, qlog.PacketTypeInitial, first.Header.PacketType)
	require.Equal(t, qlog.PacketTypeInitial, second.Header.PacketType)
	require.EqualValues(t, 1250, first.Raw.Length)
	require.EqualValues(t, 1250, second.Raw.Length)
	require.Len(t, first.Frames, 1)
	crypto := cryptoFrame(first)
	require.NotNil(t, crypto)
	require.Zero(t, crypto.Offset)
	require.Greater(t, crypto.Length, int64(1150))
	next := cryptoFrame(second)
	require.NotNil(t, next)
	require.GreaterOrEqual(t, next.Offset, crypto.Length)
}

func TestNeqoClientEarlyRequest(t *testing.T) {
	ln, err := quic.ListenEarly(newUDPConnLocalhost(t), getTLSConfig(), getQuicConfig(&quic.Config{Allow0RTT: true}))
	require.NoError(t, err)
	defer ln.Close()
	tlsConf := dialAndReceiveTicket(t, ln, newUDPConnLocalhost(t), nil)

	counter, tracer := newPacketTracer()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tr := &quic.Transport{Conn: newUDPConnLocalhost(t), ConnectionIDLength: 3}
	defer tr.Close()
	fp := firefoxFingerprint()
	fp.Behavior.EarlyRequestFirst = true
	client, err := tr.DialEarly(ctx, ln.Addr(), tlsConf, getQuicConfig(&quic.Config{
		Fingerprint:       fp,
		InitialPacketSize: 1252,
		Tracer:            func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return tracer },
	}))
	require.NoError(t, err)
	defer client.CloseWithError(0, "")
	control, err := client.OpenUniStream()
	require.NoError(t, err)
	_, err = control.Write([]byte("control"))
	require.NoError(t, err)
	request, err := client.OpenStream()
	require.NoError(t, err)
	_, err = request.Write([]byte("request"))
	require.NoError(t, err)

	select {
	case <-client.HandshakeComplete():
	case <-ctx.Done():
		t.Fatal("handshake did not complete")
	}
	require.True(t, client.ConnectionState().Used0RTT)

	// the request is sent ahead of the stream that was opened before it, in the same 0-RTT packet
	var streams []qlog.StreamID
	var packets int
	for _, p := range sentPackets(counter) {
		if p.Header.PacketType != qlog.PacketType0RTT {
			continue
		}
		packets++
		for _, f := range p.Frames {
			if sf, ok := f.Frame.(*qlog.StreamFrame); ok {
				streams = append(streams, sf.StreamID)
			}
		}
	}
	require.Equal(t, 1, packets)
	require.Equal(t, []qlog.StreamID{0, 2}, streams)
}

// Since macOS 15.4, the first request shares a packet with the stream that was opened before it.
func TestAppleClientFirstRequest(t *testing.T) {
	ln, err := quic.Listen(newUDPConnLocalhost(t), getTLSConfig(), getQuicConfig(nil))
	require.NoError(t, err)
	defer ln.Close()

	counter, tracer := newPacketTracer()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	fp := safariFingerprint()
	fp.Behavior = quic.AppleBehaviorV3
	client, err := quic.Dial(ctx, newUDPConnLocalhost(t), ln.Addr(), getTLSClientConfig(), getQuicConfig(&quic.Config{
		Fingerprint:       fp,
		InitialPacketSize: 1200,
		Tracer:            func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return tracer },
	}))
	require.NoError(t, err)
	defer client.CloseWithError(0, "")
	release := client.HoldSending()
	control, err := client.OpenUniStream()
	require.NoError(t, err)
	_, err = control.Write([]byte("settings"))
	require.NoError(t, err)
	release()
	request, err := client.OpenStream()
	require.NoError(t, err)
	_, err = request.Write([]byte("request"))
	require.NoError(t, err)
	require.NoError(t, request.Close())

	server, err := ln.Accept(ctx)
	require.NoError(t, err)
	defer server.CloseWithError(0, "")
	serverStr, err := server.AcceptStream(ctx)
	require.NoError(t, err)
	data, err := io.ReadAll(serverStr)
	require.NoError(t, err)
	require.Equal(t, "request", string(data))

	var packets [][]qlog.StreamID
	for _, p := range sentPackets(counter) {
		var streams []qlog.StreamID
		for _, f := range p.Frames {
			if sf, ok := f.Frame.(*qlog.StreamFrame); ok {
				streams = append(streams, sf.StreamID)
			}
		}
		if len(streams) > 0 {
			require.Equal(t, qlog.PacketType1RTT, p.Header.PacketType)
			packets = append(packets, streams)
		}
	}
	require.Equal(t, [][]qlog.StreamID{{2, 0}}, packets)
}
