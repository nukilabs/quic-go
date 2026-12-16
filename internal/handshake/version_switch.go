package handshake

import "github.com/nukilabs/quic-go/internal/protocol"

// ChangeVersion switches to a different QUIC version (RFC 9368, Section 2.3).
// It must be called before any keys other than the Initial keys are installed:
// the Initial keys are derived again for connID, and all later keys use the new version.
//
// 0-RTT keys belong to the version of the first Initial packet. No 0-RTT packets are sent in another version,
// the data is sent in 1-RTT packets instead. Whether the server accepted the 0-RTT packets sent so far
// is decided by the handshake as usual.
func (h *cryptoSetup) ChangeVersion(connID protocol.ConnectionID, v protocol.Version, original bool) {
	h.zeroRTTStopped = !original
	h.version = v
	h.aead.version = v
	h.initialSealer, h.initialOpener = NewInitialAEAD(connID, h.perspective, v)
}
