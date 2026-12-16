package http3

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/nukilabs/http"
	"github.com/nukilabs/quic-go"
	"github.com/nukilabs/quic-go/quicvarint"

	"github.com/stretchr/testify/require"
)

func isGreaseIdentifier(id uint64) bool { return id >= 0x21 && (id-0x21)%0x1f == 0 }

func TestGreaseValues(t *testing.T) {
	ids := make(map[uint64]struct{})
	var numLargeValues int
	for range 100 {
		id, val := greaseValues(0)
		require.True(t, isGreaseIdentifier(id))
		// both are derived from 32-bit numbers
		require.LessOrEqual(t, (id-0x21)/0x1f, uint64(1<<32-1))
		require.LessOrEqual(t, val, uint64(1<<32-1))
		if val >= 1<<30 {
			numLargeValues++
		}
		ids[id] = struct{}{}
	}
	require.Greater(t, len(ids), 90)
	// the value is not limited to what fits into a 4-byte varint
	require.Greater(t, numLargeValues, 30)

	// an explicit value is kept
	id, val := greaseValues(1337)
	require.True(t, isGreaseIdentifier(id))
	require.EqualValues(t, 1337, val)
}

func TestAppendGreaseFrame(t *testing.T) {
	lengths := make(map[uint64]struct{})
	for range 200 {
		b := appendGreaseFrame([]byte{0xff}, GreaseFrameQuiche)
		require.Equal(t, byte(0xff), b[0])
		typ, n, err := quicvarint.Parse(b[1:])
		require.NoError(t, err)
		require.True(t, isGreaseIdentifier(typ))
		l, m, err := quicvarint.Parse(b[1+n:])
		require.NoError(t, err)
		require.LessOrEqual(t, l, uint64(3))
		require.Len(t, b, 1+n+m+int(l))
		// the length of the payload follows from the frame type, as it does in Chromium
		require.Equal(t, (typ-0x21)/0x1f%4, l)
		lengths[l] = struct{}{}
	}
	require.Len(t, lengths, 4)

	// Firefox draws the frame type from (almost) all 62 bits, and sends up to 7 bytes
	lengths = make(map[uint64]struct{})
	for range 200 {
		b := appendGreaseFrame(nil, GreaseFrameNeqo)
		typ, n, err := quicvarint.Parse(b)
		require.NoError(t, err)
		require.True(t, isGreaseIdentifier(typ))
		require.Equal(t, 8, n)
		l, m, err := quicvarint.Parse(b[n:])
		require.NoError(t, err)
		require.LessOrEqual(t, l, uint64(7))
		require.Len(t, b, n+m+int(l))
		lengths[l] = struct{}{}
	}
	require.Len(t, lengths, 8)

	require.Equal(t, []byte{0xff}, appendGreaseFrame([]byte{0xff}, GreaseFrameNone))
}

func TestPriorityUpdateFrame(t *testing.T) {
	b := appendPriorityUpdateFrame(nil, 0, "u=0, i")
	// type (4 bytes), length, stream ID, field value
	require.Equal(t, append([]byte{0x80, 0x0f, 0x07, 0x00, 7, 0}, "u=0, i"...), b)

	b = appendPriorityUpdateFrame(nil, 1<<20, "u=1")
	fp := &frameParser{r: bytes.NewReader(b)}
	f, err := fp.ParseNext(nil)
	require.NoError(t, err)
	require.Equal(t, &priorityUpdateFrame{ElementID: 1 << 20, PriorityFieldValue: "u=1"}, f)
}

func TestPriorityFieldValue(t *testing.T) {
	for _, tc := range []struct {
		header   string
		expected string
	}{
		{"u=0, i", "u=0, i"},
		{"i, u=0", "u=0, i"},
		{"u=1", "u=1"},
		{"u=7,i=?1", "u=7, i"},
		{"i", "i"},
		{"u=3, i", "i"},
		{"u=2, i=?0", "u=2"},
		// the default priority
		{"", ""},
		{"u=3", ""},
		{"u=3, i=?0", ""},
	} {
		urgency, incremental := parsePriority(tc.header)
		require.Equal(t, tc.expected, priorityFieldValue(urgency, incremental, ", "), "header %q", tc.header)
		// Firefox doesn't put a space between the parameters
		require.Equal(t, strings.ReplaceAll(tc.expected, ", ", ","), priorityFieldValue(urgency, incremental, ","), "header %q", tc.header)
	}
}

func TestClientChromiumWireImage(t *testing.T) {
	tr := &Transport{
		GreaseFrame:      GreaseFrameQuiche,
		PriorityUpdates:  PriorityUpdatesQuiche,
		HuffmanIfShorter: true,
	}
	clientConn, serverConn := newConnPair(t)
	cc := tr.NewClientConn(clientConn)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// The control stream starts with the SETTINGS frame, followed by a frame of a reserved type.
	controlStr, err := serverConn.AcceptUniStream(ctx)
	require.NoError(t, err)
	controlStr.SetReadDeadline(time.Now().Add(5 * time.Second))
	r := quicvarint.NewReader(controlStr)
	typ, err := quicvarint.Read(r)
	require.NoError(t, err)
	require.EqualValues(t, streamTypeControlStream, typ)
	fp := &frameParser{r: controlStr}
	f, err := fp.ParseNext(nil)
	require.NoError(t, err)
	require.IsType(t, &settingsFrame{}, f)
	typ, err = quicvarint.Read(r)
	require.NoError(t, err)
	require.True(t, isGreaseIdentifier(typ), "frame type %#x", typ)
	l, err := quicvarint.Read(r)
	require.NoError(t, err)
	require.LessOrEqual(t, l, uint64(3))
	_, err = io.ReadFull(controlStr, make([]byte, l))
	require.NoError(t, err)

	doRequest := func(priority string) *quic.Stream {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://quic-go.net/", nil)
		require.NoError(t, err)
		req.Header = http.Header{"sec-ch-ua-mobile": {"?0"}, "sec-fetch-site": {"none"}}
		if priority != "" {
			// not the canonical key, to make sure the header is still found
			req.Header["priority"] = []string{priority}
		}
		go cc.RoundTrip(req)
		str, err := serverConn.AcceptStream(ctx)
		require.NoError(t, err)
		return str
	}

	// A request that asks for a priority other than the default is announced by a PRIORITY_UPDATE frame.
	str := doRequest("u=0, i")
	f, err = fp.ParseNext(nil)
	require.NoError(t, err)
	require.Equal(t, &priorityUpdateFrame{ElementID: uint64(str.StreamID()), PriorityFieldValue: "u=0, i"}, f)

	// Strings are Huffman-encoded only if that makes them shorter.
	str.SetReadDeadline(time.Now().Add(5 * time.Second))
	f, err = (&frameParser{r: str}).ParseNext(nil)
	require.NoError(t, err)
	require.IsType(t, &headersFrame{}, f)
	fieldSection := make([]byte, f.(*headersFrame).Length)
	_, err = io.ReadFull(str, fieldSection)
	require.NoError(t, err)
	require.Contains(t, string(fieldSection), "\x02?0")     // "?0" is sent as is
	require.NotContains(t, string(fieldSection), "none")    // "none" is shorter when Huffman-encoded
	require.NotContains(t, string(fieldSection), "sec-ch-") // so are the names
	var sawMobile bool
	for _, hf := range decodeQpackHeaderFields(t, fieldSection) {
		if hf.Name == "sec-ch-ua-mobile" {
			sawMobile = true
			require.Equal(t, "?0", hf.Value)
		}
	}
	require.True(t, sawMobile)

	// A request with the default priority isn't: the next frame belongs to the request after it.
	doRequest("u=3")
	str = doRequest("u=1")
	f, err = fp.ParseNext(nil)
	require.NoError(t, err)
	require.Equal(t, &priorityUpdateFrame{ElementID: uint64(str.StreamID()), PriorityFieldValue: "u=1"}, f)

	// Without the header field, which Chrome didn't send before version 124, the priority of the request is used.
	str = doRequest("")
	f, err = fp.ParseNext(nil)
	require.NoError(t, err)
	require.Equal(t, &priorityUpdateFrame{ElementID: uint64(str.StreamID()), PriorityFieldValue: "u=0, i"}, f)
}

func TestClientNoPriorityUpdatesByDefault(t *testing.T) {
	clientConn, serverConn := newConnPair(t)
	cc := (&Transport{}).NewClientConn(clientConn)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	controlStr, err := serverConn.AcceptUniStream(ctx)
	require.NoError(t, err)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://quic-go.net/", nil)
	require.NoError(t, err)
	req.Header.Set("Priority", "u=0, i")
	go cc.RoundTrip(req)
	_, err = serverConn.AcceptStream(ctx)
	require.NoError(t, err)

	// the control stream carries the SETTINGS frame, and nothing else
	typ, err := quicvarint.Read(quicvarint.NewReader(controlStr))
	require.NoError(t, err)
	require.EqualValues(t, streamTypeControlStream, typ)
	fp := &frameParser{r: controlStr}
	f, err := fp.ParseNext(nil)
	require.NoError(t, err)
	require.IsType(t, &settingsFrame{}, f)
	controlStr.SetReadDeadline(time.Now().Add(scaleDuration(50 * time.Millisecond)))
	_, err = controlStr.Read(make([]byte, 1))
	require.Error(t, err)
	require.NotErrorIs(t, err, io.EOF)
}

func TestClientFirefoxWireImage(t *testing.T) {
	tr := &Transport{
		GreaseFrame:          GreaseFrameNeqo,
		PriorityUpdates:      PriorityUpdatesNeqo,
		AnnounceQPACKStreams: true,
		AdditionalSettings:   map[uint64]uint64{SettingQpackMaxTableCapacity: 65536, SettingQpackBlockedStreams: 20},
	}
	clientConn, serverConn := newConnPair(t)
	cc := tr.NewClientConn(clientConn)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// The control stream starts with the SETTINGS frame, followed by a frame of a reserved type.
	controlStr, err := serverConn.AcceptUniStream(ctx)
	require.NoError(t, err)
	controlStr.SetReadDeadline(time.Now().Add(5 * time.Second))
	r := quicvarint.NewReader(controlStr)
	typ, err := quicvarint.Read(r)
	require.NoError(t, err)
	require.EqualValues(t, streamTypeControlStream, typ)
	fp := &frameParser{r: controlStr}
	f, err := fp.ParseNext(nil)
	require.NoError(t, err)
	require.IsType(t, &settingsFrame{}, f)
	typ, err = quicvarint.Read(r)
	require.NoError(t, err)
	require.True(t, isGreaseIdentifier(typ), "frame type %#x", typ)
	require.Greater(t, typ, uint64(1<<40))
	l, err := quicvarint.Read(r)
	require.NoError(t, err)
	require.LessOrEqual(t, l, uint64(7))
	_, err = io.ReadFull(controlStr, make([]byte, l))
	require.NoError(t, err)

	// The QPACK encoder and decoder streams are announced right away, in this order.
	for _, streamType := range []uint64{streamTypeQPACKEncoderStream, streamTypeQPACKDecoderStream} {
		str, err := serverConn.AcceptUniStream(ctx)
		require.NoError(t, err)
		str.SetReadDeadline(time.Now().Add(5 * time.Second))
		typ, err := quicvarint.Read(quicvarint.NewReader(str))
		require.NoError(t, err)
		require.Equal(t, streamType, typ)
	}

	// The PRIORITY_UPDATE frame doesn't have a space between the parameters.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://quic-go.net/", nil)
	require.NoError(t, err)
	req.Header = http.Header{"priority": {"u=0, i"}}
	go cc.RoundTrip(req)
	str, err := serverConn.AcceptStream(ctx)
	require.NoError(t, err)
	f, err = fp.ParseNext(nil)
	require.NoError(t, err)
	require.Equal(t, &priorityUpdateFrame{ElementID: uint64(str.StreamID()), PriorityFieldValue: "u=0,i"}, f)
	// the header field is sent as is
	str.SetReadDeadline(time.Now().Add(5 * time.Second))
	f, err = (&frameParser{r: str}).ParseNext(nil)
	require.NoError(t, err)
	require.IsType(t, &headersFrame{}, f)
	fieldSection := make([]byte, f.(*headersFrame).Length)
	_, err = io.ReadFull(str, fieldSection)
	require.NoError(t, err)
	var sawPriority bool
	for _, hf := range decodeQpackHeaderFields(t, fieldSection) {
		if hf.Name == "priority" {
			sawPriority = true
			require.Equal(t, "u=0, i", hf.Value)
		}
	}
	require.True(t, sawPriority)
}
