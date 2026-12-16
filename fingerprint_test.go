package quic

import (
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/nukilabs/quic-go/internal/ackhandler"
	"github.com/nukilabs/quic-go/internal/protocol"
	"github.com/nukilabs/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

func TestQuicheClientHelloPlan(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	const bytesFree = 1200

	// a ClientHello that fits into a single packet is sent in order
	require.Nil(t, planQuicheClientHello(300, bytesFree, rng))
	require.Nil(t, planQuicheClientHello(0, bytesFree, rng))

	for length := protocol.ByteCount(1300); length < 4000; length += 37 {
		plan := planQuicheClientHello(length, bytesFree, rng)
		require.Greater(t, len(plan), 1, "length %d", length)

		// the first packet carries the beginning and the end of the ClientHello
		require.Len(t, plan[0], 2)
		require.Zero(t, plan[0][0].offset)
		require.GreaterOrEqual(t, plan[0][0].length, protocol.ByteCount(55))
		require.Less(t, plan[0][0].length, protocol.ByteCount(55+32))
		require.Equal(t, length, plan[0][1].offset+plan[0][1].length)

		// every byte is sent exactly once, and every packet fits
		covered := make([]int, length)
		for _, ranges := range plan {
			var size protocol.ByteCount
			for _, r := range ranges {
				size += cryptoFrameOverhead(r.offset, r.length) + r.length
				for i := r.offset; i < r.offset+r.length; i++ {
					covered[i]++
				}
			}
			require.LessOrEqual(t, size, protocol.ByteCount(bytesFree))
		}
		for i, n := range covered {
			require.Equal(t, 1, n, "length %d, offset %d", length, i)
		}
	}
}

func TestQuicheInitialCryptoStream(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))
	const bytesFree = 1200

	clientHello := make([]byte, 4+1900)
	for i := range clientHello {
		clientHello[i] = byte(i)
	}
	clientHello[0] = 1 // ClientHello
	clientHello[1], clientHello[2], clientHello[3] = 0, 1900>>8, 1900&0xff

	str := newInitialCryptoStream(true)
	str.setLayout(ClientHelloQuiche)
	// nothing is sent until the entire ClientHello is available
	_, err := str.Write(clientHello[:1000])
	require.NoError(t, err)
	require.False(t, str.HasData())
	_, err = str.Write(clientHello[1000:])
	require.NoError(t, err)
	require.True(t, str.HasData())

	received := make([]byte, len(clientHello))
	var numBytes, numPackets int
	for str.HasData() {
		frames := str.popFrames(bytesFree+30, bytesFree, protocol.Version1, rng)
		require.NotEmpty(t, frames)
		numPackets++
		var size protocol.ByteCount
		for _, f := range frames {
			cf := f.Frame.(*wire.CryptoFrame)
			size += cf.Length(protocol.Version1)
			numBytes += copy(received[cf.Offset:], cf.Data)
		}
		require.LessOrEqual(t, size, protocol.ByteCount(bytesFree))
	}
	require.Equal(t, 2, numPackets)
	require.Equal(t, len(clientHello), numBytes)
	require.Equal(t, clientHello, received)
}

func TestChaosProtection(t *testing.T) {
	data := make([]byte, 700)
	for i := range data {
		data[i] = byte(i)
	}
	for range 100 {
		p := packetPacker{rand: *rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64()))}
		first := &wire.CryptoFrame{Offset: 0, Data: data[:60]}
		second := &wire.CryptoFrame{Offset: 500, Data: data[500:]}
		pl := payload{length: first.Length(protocol.Version1) + second.Length(protocol.Version1)}
		for _, f := range []*wire.CryptoFrame{first, second} {
			pl.frames = append(pl.frames, ackhandler.Frame{Frame: f})
		}
		const size = 1162
		padding := size - pl.length
		pl, padding = p.chaosProtect(pl, padding, protocol.Version1)
		require.NotEmpty(t, pl.chaos)

		// the size of the packet doesn't change
		raw, err := appendChaosPayload(nil, pl.chaos, protocol.Version1)
		require.NoError(t, err)
		require.Len(t, raw, size)
		require.GreaterOrEqual(t, padding, protocol.ByteCount(0))

		// The packet carries the same CRYPTO data, in more frames, along with PING frames.
		received := make([]byte, len(data))
		covered := make([]int, len(data))
		var numCrypto, numPing int
		for _, item := range pl.chaos {
			switch f := item.frame.(type) {
			case *wire.CryptoFrame:
				numCrypto++
				copy(received[f.Offset:], f.Data)
				for i := range f.Data {
					covered[int(f.Offset)+i]++
				}
			case *wire.PingFrame:
				numPing++
			case nil:
				require.Positive(t, item.padding)
			}
		}
		require.Greater(t, numCrypto, 2)
		require.GreaterOrEqual(t, numPing, 2)
		require.LessOrEqual(t, numPing, 10)
		for i, n := range covered {
			if i < 60 || i >= 500 {
				require.Equal(t, 1, n, "offset %d", i)
				require.Equal(t, data[i], received[i])
			} else {
				require.Zero(t, n, "offset %d", i)
			}
		}
	}
}

func TestConnIDManagerKeepsConnectionID(t *testing.T) {
	initial := protocol.ParseConnectionID([]byte{1, 2, 3, 4})
	m := newConnIDManager(initial, func(protocol.StatelessResetToken) {}, func(protocol.StatelessResetToken) {})
	m.keepConnectionID = true
	m.SetHandshakeComplete()
	for i := range 3 {
		require.NoError(t, m.Add(&wire.NewConnectionIDFrame{
			SequenceNumber:      uint64(i + 1),
			ConnectionID:        protocol.ParseConnectionID([]byte{4, 3, 2, byte(i)}),
			StatelessResetToken: protocol.StatelessResetToken{byte(i)},
		}))
	}
	for range 100_000 {
		m.SentPacket()
	}
	// neither the completion of the handshake nor the number of packets sent makes it switch
	require.Equal(t, initial, m.Get())
	_, ok := m.GetRetireConnectionIDFrame(protocol.MaxByteCount, protocol.Version1)
	require.False(t, ok)

	// the peer can still force it to
	require.NoError(t, m.Add(&wire.NewConnectionIDFrame{
		SequenceNumber:      4,
		RetirePriorTo:       1,
		ConnectionID:        protocol.ParseConnectionID([]byte{5, 5, 5, 5}),
		StatelessResetToken: protocol.StatelessResetToken{5},
	}))
	require.NotEqual(t, initial, m.Get())
}

// clientHelloWithSNI builds a ClientHello of the given length, with the server name starting at sniPos.
func clientHelloWithSNI(t *testing.T, length, sniPos int, name string) []byte {
	t.Helper()
	// header (4), version (2), random (32), session ID (1), cipher suites (2+2), compression (2), extensions length (2)
	const fixed = 4 + 2 + 32 + 1 + 4 + 2 + 2
	// a padding extension in front of the server name, and one behind it
	sniExtLen := 4 + 2 + 3 + len(name)
	frontLen := sniPos - 9 - fixed - 4
	backLen := length - fixed - 4 - frontLen - sniExtLen - 4
	require.GreaterOrEqual(t, frontLen, 0)
	require.GreaterOrEqual(t, backLen, 0)

	b := []byte{1, 0, byte((length - 4) >> 8), byte(length - 4), 3, 3}
	b = append(b, make([]byte, 32)...)
	b = append(b, 0, 0, 2, 0x13, 0x01, 1, 0)
	extLen := length - fixed
	b = append(b, byte(extLen>>8), byte(extLen))
	b = append(b, 0, 21, byte(frontLen>>8), byte(frontLen))
	b = append(b, make([]byte, frontLen)...)
	b = append(b, 0, 0, byte((sniExtLen-4)>>8), byte(sniExtLen-4), byte((len(name)+3)>>8), byte(len(name)+3), 0, byte(len(name)>>8), byte(len(name)))
	require.Len(t, b, sniPos)
	b = append(b, name...)
	b = append(b, 0xff, 0xff, byte(backLen>>8), byte(backLen))
	b = append(b, make([]byte, backLen)...)
	require.Len(t, b, length)
	return b
}

func TestNeqoClientHelloPlan(t *testing.T) {
	// the sizes of a Firefox connection: 1252 byte datagrams, 22 byte header
	const (
		packetLimit = 1252 - 16
		bytesFree   = packetLimit - 22
	)

	t.Run("two packets", func(t *testing.T) {
		// This is what Firefox sent for tls3.peet.ws: C[1446+448] C[0+499], followed by C[499+947].
		plan := planNeqoClientHello(clientHelloWithSNI(t, 1894, 493, "tls3.peet.ws"), packetLimit, bytesFree)
		require.Equal(t, [][]cryptoRange{
			{{offset: 1446, length: 448}, {offset: 0, length: 499}},
			{{offset: 499, length: 947}},
		}, plan)
	})

	t.Run("single packet", func(t *testing.T) {
		// the two parts are swapped, but nothing is held back
		plan := planNeqoClientHello(clientHelloWithSNI(t, 600, 200, "example.com"), packetLimit, bytesFree)
		require.Equal(t, [][]cryptoRange{{{offset: 205, length: 395}, {offset: 0, length: 205}}}, plan)
	})

	t.Run("server name at the end", func(t *testing.T) {
		// the first part is too long: only its beginning is sent in the first packet
		plan := planNeqoClientHello(clientHelloWithSNI(t, 1894, 1800, "tls3.peet.ws"), packetLimit, bytesFree)
		require.Equal(t, []cryptoRange{{offset: 1806, length: 88}, {offset: 0, length: 859}}, plan[0])
		require.Equal(t, [][]cryptoRange{{{offset: 859, length: 947}}}, plan[1:])
	})

	t.Run("no server name", func(t *testing.T) {
		ch := clientHelloWithSNI(t, 1894, 493, "tls3.peet.ws")
		ch[493-9], ch[493-8] = 0xff, 0xfe // not a server name extension anymore
		require.Nil(t, planNeqoClientHello(ch, packetLimit, bytesFree))
	})

	t.Run("every byte is sent once", func(t *testing.T) {
		for length := 300; length < 6000; length += 131 {
			for _, sniPos := range []int{60, length / 3, length / 2, length - 40} {
				plan := planNeqoClientHello(clientHelloWithSNI(t, length, sniPos, "example.com"), packetLimit, bytesFree)
				require.NotEmpty(t, plan)
				covered := make([]int, length)
				for _, ranges := range plan {
					var size protocol.ByteCount
					for _, r := range ranges {
						size += cryptoFrameOverhead(r.offset, r.length) + r.length
						for i := r.offset; i < r.offset+r.length; i++ {
							covered[i]++
						}
					}
					require.LessOrEqual(t, size, protocol.ByteCount(bytesFree))
				}
				for i, n := range covered {
					require.Equal(t, 1, n, "length %d, server name at %d, offset %d", length, sniPos, i)
				}
			}
		}
	})
}

func TestNeqoInitialCryptoStream(t *testing.T) {
	const (
		packetLimit = 1252 - 16
		bytesFree   = packetLimit - 22
	)
	clientHello := clientHelloWithSNI(t, 1894, 493, "tls3.peet.ws")
	str := newInitialCryptoStream(true)
	str.setLayout(ClientHelloNeqo)
	_, err := str.Write(clientHello[:700])
	require.NoError(t, err)
	require.False(t, str.HasData())
	_, err = str.Write(clientHello[700:])
	require.NoError(t, err)

	received := make([]byte, len(clientHello))
	var sizes []protocol.ByteCount
	for str.HasData() {
		frames := str.popFrames(packetLimit, bytesFree, protocol.Version1, nil)
		require.NotEmpty(t, frames)
		var size protocol.ByteCount
		for _, f := range frames {
			cf := f.Frame.(*wire.CryptoFrame)
			size += cf.Length(protocol.Version1)
			copy(received[cf.Offset:], cf.Data)
		}
		sizes = append(sizes, size)
	}
	// the packets are not filled up: both carry half of the ClientHello
	require.Equal(t, []protocol.ByteCount{956, 952}, sizes)
	require.Equal(t, clientHello, received)
}

func TestFingerprintValues(t *testing.T) {
	require.Equal(t, 8, QuicheDestinationConnectionIDLength())
	require.EqualValues(t, 1, QuicheFirstPacketNumber())
	lengths := make(map[int]int)
	for range 5000 {
		n := NeqoDestinationConnectionIDLength()
		require.GreaterOrEqual(t, n, 8)
		require.LessOrEqual(t, n, 20)
		lengths[n]++
		pn := NeqoFirstPacketNumber()
		require.GreaterOrEqual(t, pn, uint64(1))
		require.LessOrEqual(t, pn, uint64(1024))
	}
	require.Greater(t, lengths[8], 2500) // 8 bytes most of the time
	require.Greater(t, len(lengths), 5)

	// the length of the connection ID is checked
	f := &Fingerprint{DestinationConnectionIDLength: func() int { return 7 }}
	_, err := f.generateDestConnIDForInitial()
	require.Error(t, err)
	f.DestinationConnectionIDLength = func() int { return 13 }
	connID, err := f.generateDestConnIDForInitial()
	require.NoError(t, err)
	require.Equal(t, 13, connID.Len())
	connID, err = (*Fingerprint)(nil).generateDestConnIDForInitial()
	require.NoError(t, err)
	require.GreaterOrEqual(t, connID.Len(), 8)

	require.Error(t, validateConfig(&Config{Fingerprint: &Fingerprint{
		TransportParameters: []TransportParameter{TransportParameterID(0x3128)},
	}}))
	require.Error(t, validateConfig(&Config{Fingerprint: &Fingerprint{
		Behavior: Behavior{ChaosProtection: ChaosProtectionQuicheMultiPacket, InitialPadding: InitialPaddingDatagram},
	}}))
	require.NoError(t, validateConfig(&Config{Fingerprint: &Fingerprint{Behavior: QuicheBehaviorV2}}))
	require.NoError(t, validateConfig(&Config{Fingerprint: &Fingerprint{Behavior: NeqoBehavior}}))
}

func TestFingerprintAckDelays(t *testing.T) {
	var none *Fingerprint
	_, ok := none.maxAckDelay()
	require.False(t, ok)
	_, ok = none.minAckDelay()
	require.False(t, ok)

	// a parameter that is sent with the value of the connection doesn't fix a value
	f := &Fingerprint{TransportParameters: []TransportParameter{TransportParameterMaxAckDelay}}
	_, ok = f.maxAckDelay()
	require.False(t, ok)
	_, ok = f.minAckDelay()
	require.False(t, ok)

	f = &Fingerprint{TransportParameters: []TransportParameter{
		TransportParameterVarint{ID: 0x0b, Value: 20},
		TransportParameterVarint{ID: 0xff02de1a, Value: 1000},
	}}
	maxDelay, ok := f.maxAckDelay()
	require.True(t, ok)
	require.Equal(t, 20*time.Millisecond, maxDelay)
	minDelay, ok := f.minAckDelay()
	require.True(t, ok)
	require.Equal(t, time.Millisecond, minDelay)
}

func TestFlightScanner(t *testing.T) {
	message := func(typ byte, length int) []byte {
		return append([]byte{typ, byte(length >> 16), byte(length >> 8), byte(length)}, make([]byte, length)...)
	}
	var flight []byte
	flight = append(flight, message(8, 100)...)   // EncryptedExtensions
	flight = append(flight, message(11, 3000)...) // Certificate
	flight = append(flight, message(15, 0)...)    // an empty message
	flight = append(flight, message(20, 32)...)   // Finished

	// the flight ends with the last byte of the Finished message, however the data is split
	for _, chunk := range []int{1, 2, 3, 5, 1200, len(flight)} {
		var s flightScanner
		for i := 0; i < len(flight); i += chunk {
			end := min(i+chunk, len(flight))
			require.Equal(t, end == len(flight), s.scan(flight[i:end]), "chunk size %d, offset %d", chunk, i)
		}
	}

	// a Finished message whose body didn't arrive yet doesn't end the flight
	var s flightScanner
	require.False(t, s.scan(flight[:len(flight)-1]))
	require.True(t, s.scan(flight[len(flight)-1:]))
}

func TestConnIDGeneratorMaxIssued(t *testing.T) {
	issued := func(maxIssued, limit uint64) int {
		g := newConnIDGenerator(
			&connIDTracker{},
			protocol.ParseConnectionID([]byte{1, 2, 3}),
			protocol.ConnectionID{},
			newStatelessResetter(nil),
			&pathReceiver{},
			&protocol.DefaultConnectionIDGenerator{ConnLen: 3},
		)
		g.maxIssued = maxIssued
		require.NoError(t, g.SetMaxActiveConnIDs(limit))
		return len(g.newConnIDQueue)
	}
	require.Equal(t, 5, issued(0, 100)) // quic-go's own limit
	require.Equal(t, 7, issued(8, 100)) // neqo
	require.Equal(t, 7, issued(8, 8))
	require.Equal(t, 3, issued(8, 4))
}

func TestAppleClientHelloPlan(t *testing.T) {
	// a datagram of 1200 bytes to a connection ID of 8 bytes, without a token
	const packetLimit, bytesFree = 1184, 1161
	plan := planAppleClientHello(1482, packetLimit, bytesFree)
	require.Equal(t, [][]cryptoRange{{{offset: 0, length: 999}}, {{offset: 999, length: 483}}}, plan)
	// the first frame is as long with a token of 93 bytes
	plan = planAppleClientHello(1720, packetLimit, bytesFree-94)
	require.Equal(t, [][]cryptoRange{{{offset: 0, length: 999}}, {{offset: 999, length: 721}}}, plan)
	// and 150 bytes longer in a datagram of 1350 bytes
	plan = planAppleClientHello(1395, packetLimit+150, bytesFree+150)
	require.Equal(t, [][]cryptoRange{{{offset: 0, length: 1149}}, {{offset: 1149, length: 246}}}, plan)
	// a short ClientHello fits into the first packet
	plan = planAppleClientHello(500, packetLimit, bytesFree)
	require.Equal(t, [][]cryptoRange{{{offset: 0, length: 500}}}, plan)
	// a long one fills up the packets that follow
	plan = planAppleClientHello(4000, packetLimit, bytesFree)
	require.Greater(t, len(plan), 3)
	var offset protocol.ByteCount
	for i, frames := range plan {
		require.Len(t, frames, 1)
		require.Equal(t, offset, frames[0].offset)
		if i > 0 && i < len(plan)-1 {
			require.Greater(t, frames[0].length, protocol.ByteCount(1100))
		}
		offset += frames[0].length
	}
	require.EqualValues(t, 4000, offset)
	require.Nil(t, planAppleClientHello(0, packetLimit, bytesFree))
}

func TestTransportParameterOrders(t *testing.T) {
	list := []TransportParameter{
		TransportParameterInitialMaxData,
		TransportParameterInitialMaxStreamDataBidiLocal,
		TransportParameterInitialMaxStreamDataBidiRemote,
		TransportParameterInitialMaxStreamDataUni,
		TransportParameterInitialMaxStreamsUni,
	}
	// Apple keeps the order, and starts at a random parameter
	starts := make(map[TransportParameter]struct{})
	for range 200 {
		params := slices.Clone(list)
		AppleTransportParameterOrder(params)
		start := slices.Index(list, params[0])
		for i, param := range params {
			require.Equal(t, list[(start+i)%len(list)], param)
		}
		starts[params[0]] = struct{}{}
	}
	require.Len(t, starts, len(list))
	AppleTransportParameterOrder(nil)

	// Chromium shuffles
	var shuffled bool
	for range 200 {
		params := slices.Clone(list)
		QuicheTransportParameterOrder(params)
		require.ElementsMatch(t, list, params)
		if !slices.Equal(list, params) && slices.Index(list, params[0]) != -1 {
			next := list[(slices.Index(list, params[0])+1)%len(list)]
			shuffled = shuffled || params[1] != next
		}
	}
	require.True(t, shuffled)
}

func TestChaosProtectionLegacy(t *testing.T) {
	data := make([]byte, 472)
	numCrypto, numPing := make(map[int]int), make(map[int]int)
	for range 2000 {
		p := packetPacker{rand: *rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64()))}
		p.behavior.ChaosProtection = ChaosProtectionQuicheSinglePacket
		f := &wire.CryptoFrame{Data: data}
		pl := payload{length: f.Length(protocol.Version1), frames: []ackhandler.Frame{{Frame: f}}}
		const size = 1211
		pl, _ = p.chaosProtect(pl, size-pl.length, protocol.Version1)
		raw, err := appendChaosPayload(nil, pl.chaos, protocol.Version1)
		require.NoError(t, err)
		require.Len(t, raw, size)
		var crypto, ping, length int
		for _, item := range pl.chaos {
			switch f := item.frame.(type) {
			case *wire.CryptoFrame:
				crypto++
				length += len(f.Data)
			case *wire.PingFrame:
				ping++
			}
		}
		require.Equal(t, len(data), length)
		numCrypto[crypto]++
		numPing[ping]++
	}
	// Chrome 120 was seen sending a ClientHello in a single CRYPTO frame, and packets without a PING frame
	require.NotZero(t, numCrypto[1])
	require.NotZero(t, numPing[0])
	require.NotZero(t, numPing[9])
	require.Zero(t, numPing[10])
	for n := range numCrypto {
		require.LessOrEqual(t, n, 11)
	}

	// a packet that is full is left alone
	p := packetPacker{rand: *rand.New(rand.NewPCG(1, 2))}
	p.behavior.ChaosProtection = ChaosProtectionQuicheSinglePacket
	f := &wire.CryptoFrame{Data: data}
	pl := payload{length: f.Length(protocol.Version1), frames: []ackhandler.Frame{{Frame: f}}}
	pl, padding := p.chaosProtect(pl, 0, protocol.Version1)
	require.Empty(t, pl.chaos)
	require.Zero(t, padding)
}
