package wire

import (
	"bytes"
	"encoding/binary"
	mrand "math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/nukilabs/quic-go/internal/protocol"
	"github.com/nukilabs/quic-go/quicvarint"

	"github.com/stretchr/testify/require"
)

type rawTransportParameter struct {
	id  uint64
	val []byte
}

func parseRawTransportParameters(t *testing.T, data []byte) []rawTransportParameter {
	t.Helper()
	var params []rawTransportParameter
	for len(data) > 0 {
		id, n, err := quicvarint.Parse(data)
		require.NoError(t, err)
		data = data[n:]
		l, n, err := quicvarint.Parse(data)
		require.NoError(t, err)
		data = data[n:]
		params = append(params, rawTransportParameter{id: id, val: data[:l]})
		data = data[l:]
	}
	return params
}

func testTransportParameters() *TransportParameters {
	return &TransportParameters{
		InitialMaxStreamDataBidiLocal:  6 << 20,
		InitialMaxStreamDataBidiRemote: 6 << 20,
		InitialMaxStreamDataUni:        6 << 20,
		InitialMaxData:                 15 << 20,
		MaxIdleTimeout:                 30 * time.Second,
		MaxBidiStreamNum:               100,
		MaxUniStreamNum:                103,
		InitialSourceConnectionID:      protocol.ParseConnectionID([]byte{1, 2, 3}),
		AckDelayExponent:               protocol.DefaultAckDelayExponent,
		MaxAckDelay:                    protocol.DefaultMaxAckDelay,
		ActiveConnectionIDLimit:        protocol.DefaultActiveConnectionIDLimit,
		MaxUDPPayloadSize:              1472,
		MaxDatagramFrameSize:           protocol.InvalidByteCount,
		VersionInformation: VersionInformation{
			ChosenVersion:     protocol.Version1,
			AvailableVersions: []protocol.Version{protocol.Version1},
		},
	}
}

func isReservedVersion(v uint32) bool { return v&0x0f0f0f0f == 0x0a0a0a0a }

// The parameters of Chrome: shuffled, with a reserved parameter and a reserved version.
func TestTransportParameterListShuffled(t *testing.T) {
	params := testTransportParameters()
	params.List = &TransportParameterList{
		Parameters: []TransportParameter{
			TransportParameterMaxIdleTimeout,
			TransportParameterVarint{ID: 0x03, Value: 1472},
			TransportParameterInitialMaxData,
			TransportParameterInitialMaxStreamDataBidiLocal,
			TransportParameterInitialMaxStreamDataBidiRemote,
			TransportParameterInitialMaxStreamDataUni,
			TransportParameterInitialMaxStreamsBidi,
			TransportParameterInitialMaxStreamsUni,
			TransportParameterInitialSourceConnectionID,
			TransportParameterVarint{ID: 0x20, Value: 65536},
			TransportParameterBytes{ID: 0x3128, Value: []byte("ORIG")},
			TransportParameterVersionInformation{Versions: []protocol.Version{VersionGREASE, protocol.Version1}, Order: func(v []protocol.Version) { mrand.Shuffle(len(v), func(i, j int) { v[i], v[j] = v[j], v[i] }) }},
			TransportParameterGREASE{},
		},
		Order: func(p []TransportParameter) { mrand.Shuffle(len(p), func(i, j int) { p[i], p[j] = p[j], p[i] }) },
	}
	require.NoError(t, params.List.Validate())

	orders := make(map[string]struct{})
	greaseIDs := make(map[uint64]struct{})
	greaseFirst := make(map[bool]struct{})
	for range 50 {
		data := params.Marshal(protocol.PerspectiveClient)

		// a server understands them
		var p TransportParameters
		require.NoError(t, p.Unmarshal(data, protocol.PerspectiveClient))
		require.Equal(t, params.InitialMaxStreamDataBidiLocal, p.InitialMaxStreamDataBidiLocal)
		require.Equal(t, params.InitialMaxData, p.InitialMaxData)
		require.Equal(t, params.MaxIdleTimeout, p.MaxIdleTimeout)
		require.Equal(t, params.MaxBidiStreamNum, p.MaxBidiStreamNum)
		require.Equal(t, params.MaxUniStreamNum, p.MaxUniStreamNum)
		require.EqualValues(t, 1472, p.MaxUDPPayloadSize)
		require.EqualValues(t, 65536, p.MaxDatagramFrameSize)
		require.Equal(t, protocol.DefaultMaxAckDelay, p.MaxAckDelay)
		require.EqualValues(t, protocol.DefaultActiveConnectionIDLimit, p.ActiveConnectionIDLimit)
		require.Equal(t, protocol.Version1, p.VersionInformation.ChosenVersion)

		raw := parseRawTransportParameters(t, data)
		require.Len(t, raw, 13)
		var order []byte
		var numGrease int
		for _, param := range raw {
			order = quicvarint.Append(order, param.id)
			switch {
			case param.id == 0x3128:
				require.Equal(t, []byte("ORIG"), param.val)
			case param.id == 0x11:
				require.Len(t, param.val, 12)
				require.EqualValues(t, protocol.Version1, binary.BigEndian.Uint32(param.val))
				first, second := binary.BigEndian.Uint32(param.val[4:]), binary.BigEndian.Uint32(param.val[8:])
				require.NotEqual(t, isReservedVersion(first), isReservedVersion(second))
				require.True(t, first == uint32(protocol.Version1) || second == uint32(protocol.Version1))
				greaseFirst[isReservedVersion(first)] = struct{}{}
			case param.id%31 == 27:
				numGrease++
				greaseIDs[param.id] = struct{}{}
				require.LessOrEqual(t, len(param.val), 15)
			}
		}
		require.Equal(t, 1, numGrease)
		orders[string(order)] = struct{}{}
	}
	require.Greater(t, len(orders), 40)
	require.Greater(t, len(greaseIDs), 40)
	require.Len(t, greaseFirst, 2)
}

// The parameters of Firefox: in a fixed order, with fixed values for parameters quic-go has other values for.
func TestTransportParameterListOrdered(t *testing.T) {
	params := testTransportParameters()
	params.EnableResetStreamAt = true
	params.List = &TransportParameterList{Parameters: []TransportParameter{
		TransportParameterMaxIdleTimeout,
		TransportParameterInitialMaxData,
		TransportParameterVarint{ID: 0x0b, Value: 20},
		TransportParameterVarint{ID: 0x0e, Value: 8},
		TransportParameterInitialSourceConnectionID,
		TransportParameterVersionInformation{Versions: []protocol.Version{VersionGREASE, protocol.Version2, protocol.Version1}},
		TransportParameterResetStreamAt,
		TransportParameterDisableActiveMigration, // not enabled: left out
		TransportParameterMaxDatagramFrameSize,   // not enabled: left out
		TransportParameterVarint{ID: 0xff02de1a, Value: 1000},
		TransportParameterVarint{ID: 0x20, Value: 65535},
	}}
	require.NoError(t, params.List.Validate())
	limit, ok := params.List.ActiveConnectionIDLimit()
	require.True(t, ok)
	require.EqualValues(t, 8, limit)

	data := params.Marshal(protocol.PerspectiveClient)
	raw := parseRawTransportParameters(t, data)
	var ids []uint64
	for _, param := range raw {
		ids = append(ids, param.id)
	}
	require.Equal(t, []uint64{0x01, 0x04, 0x0b, 0x0e, 0x0f, 0x11, 0x1d, 0xff02de1a, 0x20}, ids)
	require.Equal(t, []byte{1, 2, 3}, raw[4].val)
	versions := raw[5].val
	require.Len(t, versions, 16)
	require.EqualValues(t, protocol.Version1, binary.BigEndian.Uint32(versions))
	require.True(t, isReservedVersion(binary.BigEndian.Uint32(versions[4:])))
	require.EqualValues(t, protocol.Version2, binary.BigEndian.Uint32(versions[8:]))
	require.EqualValues(t, protocol.Version1, binary.BigEndian.Uint32(versions[12:]))
	require.Empty(t, raw[6].val)
	require.Equal(t, []byte{0x43, 0xe8}, raw[7].val)

	var p TransportParameters
	require.NoError(t, p.Unmarshal(data, protocol.PerspectiveClient))
	require.Equal(t, 20*time.Millisecond, p.MaxAckDelay)
	require.EqualValues(t, 8, p.ActiveConnectionIDLimit)
	require.True(t, p.EnableResetStreamAt)
	require.EqualValues(t, 65535, p.MaxDatagramFrameSize)

	// the same list every time, apart from the reserved version
	other := params.Marshal(protocol.PerspectiveClient)
	require.Len(t, other, len(data))
	require.True(t, bytes.Equal(data[:20], other[:20]))

	// servers, and clients without a list, are not affected
	require.NotEqual(t, len(data), len(params.Marshal(protocol.PerspectiveServer)))
}

func TestTransportParameterListValidation(t *testing.T) {
	require.Error(t, (&TransportParameterList{Parameters: []TransportParameter{TransportParameterID(0x3128)}}).Validate())
	require.Error(t, (&TransportParameterList{Parameters: []TransportParameter{nil}}).Validate())
	// parameters that only a server sends
	require.Error(t, (&TransportParameterList{Parameters: []TransportParameter{TransportParameterID(0x02)}}).Validate())
	require.NoError(t, (&TransportParameterList{Parameters: []TransportParameter{
		TransportParameterMaxIdleTimeout, TransportParameterGREASE{}, TransportParameterBytes{ID: 0x1d},
	}}).Validate())
}

func TestTransportParameterListOrder(t *testing.T) {
	params := testTransportParameters()
	var got int
	params.List = &TransportParameterList{
		Parameters: []TransportParameter{
			TransportParameterInitialMaxData,
			TransportParameterInitialMaxStreamDataBidiLocal,
			TransportParameterMaxDatagramFrameSize, // not enabled: left out
			TransportParameterVarint{ID: 0x0e, Value: 64},
			TransportParameterInitialSourceConnectionID,
		},
		Order: func(p []TransportParameter) {
			got = len(p)
			slices.Reverse(p)
		},
	}
	require.NoError(t, params.List.Validate())
	for range 2 {
		raw := parseRawTransportParameters(t, params.Marshal(protocol.PerspectiveClient))
		var ids []uint64
		for _, param := range raw {
			ids = append(ids, param.id)
		}
		// the list itself is not modified
		require.Equal(t, []uint64{0x0f, 0x0e, 0x05, 0x04}, ids)
		require.Equal(t, 4, got)
	}
}
