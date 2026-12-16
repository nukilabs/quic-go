package self_test

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/nukilabs/quic-go"
	"github.com/nukilabs/quic-go/qlog"
	"github.com/nukilabs/quic-go/qlogwriter"

	"github.com/stretchr/testify/require"
)

func TestHoldSending(t *testing.T) {
	ln, err := quic.Listen(newUDPConnLocalhost(t), getTLSConfig(), getQuicConfig(nil))
	require.NoError(t, err)
	defer ln.Close()

	counter, tracer := newPacketTracer()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, err := quic.Dial(ctx, newUDPConnLocalhost(t), ln.Addr(), getTLSClientConfig(), getQuicConfig(&quic.Config{
		Tracer: func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return tracer },
	}))
	require.NoError(t, err)
	defer client.CloseWithError(0, "")
	server, err := ln.Accept(ctx)
	require.NoError(t, err)
	defer server.CloseWithError(0, "")

	str1, err := client.OpenUniStreamSync(ctx)
	require.NoError(t, err)
	str2, err := client.OpenUniStreamSync(ctx)
	require.NoError(t, err)

	// Data written to two streams while sending is held ends up in the same packet,
	// in the order in which it was written, no matter how long it takes to write it.
	const rounds = 10
	for range rounds {
		release := client.HoldSending()
		_, err := str2.Write([]byte("foo"))
		require.NoError(t, err)
		time.Sleep(scaleDuration(5 * time.Millisecond))
		_, err = str1.Write([]byte("bar"))
		require.NoError(t, err)
		release()
		// the next hold waits until this data was sent
	}

	for _, expected := range []string{"bar", "foo"} {
		str, err := server.AcceptUniStream(ctx)
		require.NoError(t, err)
		str.SetReadDeadline(time.Now().Add(5 * time.Second))
		data := make([]byte, 3*rounds)
		_, err = io.ReadFull(str, data)
		require.NoError(t, err)
		require.Equal(t, expected, string(data[:3]))
	}

	var numPackets int
	for _, p := range counter.getSentShortHeaderPackets() {
		var streams []quic.StreamID
		for _, f := range p.frames {
			if sf, ok := f.Frame.(*qlog.StreamFrame); ok {
				streams = append(streams, sf.StreamID)
			}
		}
		if len(streams) == 0 {
			continue
		}
		numPackets++
		require.Equal(t, []quic.StreamID{str2.StreamID(), str1.StreamID()}, streams)
	}
	require.Equal(t, rounds, numPackets)

	// A write that is too large to be buffered needs packets to be sent to make progress.
	// It ends the hold, instead of blocking forever.
	str3, err := client.OpenUniStreamSync(ctx)
	require.NoError(t, err)
	require.NoError(t, str3.SetWriteDeadline(time.Now().Add(5*time.Second)))
	errChan := make(chan error, 1)
	go func() {
		serverStr, err := server.AcceptUniStream(ctx)
		if err != nil {
			errChan <- err
			return
		}
		_, err = io.Copy(io.Discard, serverStr)
		errChan <- err
	}()
	release := client.HoldSending()
	_, err = str3.Write(GeneratePRData(100 << 10))
	require.NoError(t, err)
	require.NoError(t, str3.Close())
	release()
	select {
	case err := <-errChan:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("timeout")
	}

	// sending works as usual afterwards
	_, err = str1.Write([]byte("baz"))
	require.NoError(t, err)
	require.NoError(t, str1.Close())
}
