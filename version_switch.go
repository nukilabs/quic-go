package quic

import (
	"slices"

	"github.com/nukilabs/quic-go/internal/handshake"
	"github.com/nukilabs/quic-go/internal/protocol"
	"github.com/nukilabs/quic-go/internal/udp"
	"github.com/nukilabs/quic-go/internal/wire"
	"github.com/nukilabs/quic-go/qlog"
)

// compatibleVersions returns the versions that the fingerprint offers to the server in the
// version_information transport parameter, and that the connection is able to switch to.
func (f *Fingerprint) compatibleVersions() []protocol.Version {
	list := f.transportParameterList()
	if list == nil {
		return nil
	}
	var versions []protocol.Version
	for _, param := range list.Parameters {
		vi, ok := param.(wire.TransportParameterVersionInformation)
		if !ok {
			continue
		}
		for _, v := range vi.Versions {
			if protocol.IsSupportedVersion(protocol.SupportedVersions, v) && !slices.Contains(versions, v) {
				versions = append(versions, v)
			}
		}
	}
	return versions
}

// maybeSwitchVersion implements the client side of compatible version negotiation (RFC 9368, Section 2.3):
// a server may answer the client's Initial packets in another version that the client offered.
// It may do so after having sent packets in the original version, as it only learns about the offer once
// it has received the whole ClientHello. The connection only switches if the packet can be opened
// with the Initial keys of that version.
func (c *Conn) maybeSwitchVersion(hdr *wire.Header, data []byte) bool {
	if c.perspective != protocol.PerspectiveClient || c.versionSwitched {
		return false
	}
	if hdr.Type != protocol.PacketTypeInitial || !slices.Contains(c.config.Fingerprint.compatibleVersions(), hdr.Version) {
		return false
	}
	cs, ok := c.cryptoStreamHandler.(interface {
		ChangeVersion(connID protocol.ConnectionID, v protocol.Version, original bool)
		GetHandshakeOpener() (handshake.LongHeaderOpener, error)
	})
	if !ok {
		return false
	}
	// The version is settled once the ServerHello was processed, as the Handshake keys depend on it.
	if _, err := cs.GetHandshakeOpener(); err == nil {
		return false
	}
	// The Initial keys are derived from the connection ID of the client's first Initial packet,
	// or from the server's connection ID if there was a Retry.
	connID := c.origDestConnID
	if c.receivedRetry {
		connID = c.retrySrcConnID
	}
	cs.ChangeVersion(connID, hdr.Version, false)
	if _, err := c.unpacker.UnpackLongHeader(hdr, slices.Clone(data)); err != nil {
		cs.ChangeVersion(connID, c.version, true)
		return false
	}
	c.logger.Infof("Server selected QUIC version %s. Switching from %s.", hdr.Version, c.version)
	c.version = hdr.Version
	c.connState.Version = hdr.Version
	c.versionSwitched = true
	return true
}

// queueForVersionSwitch keeps a Handshake packet in a version that the client offered,
// if it arrives before the Initial packet that makes the connection switch to that version.
func (c *Conn) queueForVersionSwitch(p receivedPacket, hdr *wire.Header, checksum qlog.DatagramPayloadChecksum) bool {
	if c.perspective != protocol.PerspectiveClient || c.versionSwitched || c.handshakeComplete {
		return false
	}
	if hdr.Type != protocol.PacketTypeHandshake || !slices.Contains(c.config.Fingerprint.compatibleVersions(), hdr.Version) {
		return false
	}
	// The packet is processed like a new datagram later, so it gets a buffer of its own.
	buf := udp.GetPacketBuffer()
	buf.Data = append(buf.Data[:0], p.data...)
	p.buffer = buf
	p.data = buf.Data
	c.tryQueueingUndecryptablePacket(p, qlog.PacketTypeHandshake, checksum)
	return true
}
