package handshake

import (
	"testing"

	"github.com/nukilabs/quic-go/internal/protocol"
	"github.com/nukilabs/quic-go/internal/utils"

	"github.com/stretchr/testify/require"
)

func TestChangeVersion(t *testing.T) {
	connID := protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6, 7, 8})
	cs := newCryptoSetup(connID, nil, utils.NewRTTStats(), nil, utils.DefaultLogger, protocol.PerspectiveClient, protocol.Version1)
	sealer, _ := NewInitialAEAD(connID, protocol.PerspectiveServer, protocol.Version2)
	hdr, msg := []byte("header"), []byte("message")
	sealed := sealer.Seal(nil, msg, 1, hdr)

	opener, err := cs.GetInitialOpener()
	require.NoError(t, err)
	_, err = opener.Open(nil, sealed, 1, hdr)
	require.Error(t, err)

	// 0-RTT keys aren't used in another version
	zeroRTTSealer, _ := NewInitialAEAD(connID, protocol.PerspectiveClient, protocol.Version1)
	cs.zeroRTTSealer = zeroRTTSealer
	_, err = cs.Get0RTTSealer()
	require.NoError(t, err)

	cs.ChangeVersion(connID, protocol.Version2, false)
	require.Equal(t, protocol.Version2, cs.version)
	require.Equal(t, protocol.Version2, cs.aead.version)
	opener, err = cs.GetInitialOpener()
	require.NoError(t, err)
	opened, err := opener.Open(nil, sealed, 1, hdr)
	require.NoError(t, err)
	require.Equal(t, msg, opened)
	_, err = cs.Get0RTTSealer()
	require.ErrorIs(t, err, ErrKeysDropped)
	require.NotNil(t, cs.zeroRTTSealer) // still needed to tell whether the server accepted 0-RTT

	// switching back, when the packet couldn't be opened
	cs.ChangeVersion(connID, protocol.Version1, true)
	_, err = cs.Get0RTTSealer()
	require.NoError(t, err)
	opener, err = cs.GetInitialOpener()
	require.NoError(t, err)
	_, err = opener.Open(nil, sealed, 1, hdr)
	require.Error(t, err)
}
