package quic

import (
	"time"

	"github.com/nukilabs/quic-go/internal/ackhandler"
	"github.com/nukilabs/quic-go/internal/handshake"
	"github.com/nukilabs/quic-go/internal/monotime"
	"github.com/nukilabs/quic-go/internal/protocol"
)

// flightSettleTime is how long a client with [FlightNeqo] waits for the rest of the
// server's handshake flight before it sends anything, see handleFlight.
const flightSettleTime = time.Millisecond

// maxActiveConnIDsLimit is the highest active_connection_id_limit a [Fingerprint] can make the connection honor.
const maxActiveConnIDsLimit = 16

// shouldSendFirstHandshakeACK reports, once, that sending should take precedence over
// processing more received packets: quiche acknowledges the first Handshake packet right away,
// before it processes the rest of the server's flight (which takes a while: the certificate is verified).
// It only applies to [FlightQuiche].
func (c *Conn) shouldSendFirstHandshakeACK() bool {
	if c.sentFirstHandshakeACK || !c.rcvdHandshakePacket || c.handshakeComplete ||
		c.config.behavior(c.perspective).Flight != FlightQuiche {
		return false
	}
	c.sentFirstHandshakeACK = true
	return true
}

// deferFirstACK holds back the acknowledgment for the 1-RTT packets that the server
// sent along with its handshake flight. It applies to [FlightQuiche] and [FirstRequestBeforeAck].
//
// quiche can't decrypt these packets when they arrive. It processes them from an alarm, which
// only fires after everything that was waiting for the handshake has been written: the HTTP/3
// control stream and the first request. The acknowledgment therefore follows the first request,
// instead of preceding it.
// The same order is established here, by releasing the acknowledgment once data was sent on a
// request stream. If there is no request, it is sent when the usual maximum ACK delay
// has passed since the handshake completed.
func (c *Conn) deferFirstACK() {
	if c.firstACKDeadline.IsZero() {
		return
	}
	if !monotime.Now().Before(c.firstACKDeadline) {
		c.firstACKDeadline = 0
		c.receivedPacketHandler.ReleaseAppDataAck()
		return
	}
	c.receivedPacketHandler.DeferAppDataAck(c.firstACKDeadline)
}

func (c *Conn) maybeReleaseFirstACK(frames []ackhandler.StreamFrame) {
	if c.sentRequestData && c.firstACKDeadline.IsZero() {
		return
	}
	for _, f := range frames {
		if f.Frame.StreamID%4 == 0 { // a request stream: client-initiated and bidirectional
			c.sentRequestData = true
			if !c.firstACKDeadline.IsZero() {
				c.firstACKDeadline = 0
				c.receivedPacketHandler.ReleaseAppDataAck()
			}
			return
		}
	}
}

// tlsHandshakeTypeFinished is the type of the TLS message that ends the server's handshake flight.
const tlsHandshakeTypeFinished = 20

// A flightScanner follows the TLS messages in the data of the Handshake CRYPTO stream,
// to find the end of the server's handshake flight.
type flightScanner struct {
	header    [4]byte // message type, and the length of the message in 3 bytes
	headerLen int
	remaining int // bytes left of the message
}

// scan reports if the data ends the flight: the Finished message is complete.
func (s *flightScanner) scan(data []byte) bool {
	for len(data) > 0 {
		if s.headerLen < len(s.header) {
			n := copy(s.header[s.headerLen:], data)
			s.headerLen += n
			data = data[n:]
			if s.headerLen < len(s.header) {
				return false
			}
			s.remaining = int(s.header[1])<<16 | int(s.header[2])<<8 | int(s.header[3])
		}
		n := min(s.remaining, len(data))
		s.remaining -= n
		data = data[n:]
		if s.remaining == 0 {
			s.headerLen = 0
			if s.header[0] == tlsHandshakeTypeFinished {
				return true
			}
		}
	}
	return false
}

// holdsBackFlight says if a TLS message of the server is kept for later, instead of being processed
// right away. See handleFlight.
func (c *Conn) holdsBackFlight(encLevel protocol.EncryptionLevel) bool {
	return encLevel == protocol.EncryptionHandshake && !c.flightReleased && c.acksFlightFirst()
}

// acksFlightFirst says if the server's handshake flight is acknowledged before it is processed, see handleFlight.
func (c *Conn) acksFlightFirst() bool {
	if c.perspective != protocol.PerspectiveClient {
		return false
	}
	flight := c.config.behavior(c.perspective).Flight
	return flight == FlightNeqo || flight == FlightApple
}

// handleFlight handles the packets that were received, like handlePackets does.
//
// With [FlightNeqo] and [FlightApple], the server's handshake flight is acknowledged the way Firefox and Safari do it:
// once, and before the flight is processed. Firefox reads all the datagrams the server sent before it sends
// anything itself, and it verifies the certificate on another thread, which takes far longer than
// sending the acknowledgment does.
// The TLS messages of the flight are therefore held back until the flight is complete. The datagrams of a flight
// are sent back to back, but they don't necessarily arrive before the first one was processed, so the
// client waits a moment for the next one. Then the acknowledgment is sent, and the messages are processed.
func (c *Conn) handleFlight() (wasProcessed bool, _ error) {
	if c.flightReleased || !c.acksFlightFirst() {
		return c.handlePackets()
	}
	var timer *time.Timer
	for first := true; ; first = false {
		processed, err := c.handlePackets()
		if err != nil {
			return false, err
		}
		if processed {
			wasProcessed = true
		} else if first {
			return false, nil
		}
		// The handshake keys are available once the ServerHello was processed.
		// Until then, there's no flight to wait for.
		if !c.rcvdHandshakeKeys() {
			return wasProcessed, nil
		}
		if c.flightComplete {
			return true, c.releaseFlight()
		}
		// The wait starts over with every datagram. A wake-up that didn't come with one doesn't end it.
		switch {
		case timer == nil:
			timer = time.NewTimer(flightSettleTime)
			defer timer.Stop()
		case processed:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(flightSettleTime)
		}
		select {
		case <-c.notifyReceivedPacket:
		case <-timer.C:
			// The rest of the flight is late, or lost. Acknowledge what arrived.
			return true, c.releaseFlight()
		case <-c.closeChan:
			return wasProcessed, nil
		}
	}
}

// releaseFlight acknowledges the part of the server's flight that arrived, and then processes it.
func (c *Conn) releaseFlight() error {
	c.flightReleased = true
	// A resumed session doesn't need the certificate to be verified. neqo then processes the flight right away,
	// and acknowledges it in the datagram that carries its Finished.
	if resumed := c.cryptoStreamHandler.ConnectionState().DidResume; !resumed && c.sendHold.beginSend() {
		err := c.triggerSending(monotime.Now())
		// Apple acknowledges the Initial and the Handshake packets in a datagram each.
		if err == nil && c.config.behavior(c.perspective).Flight == FlightApple {
			err = c.triggerSending(monotime.Now())
		}
		c.sendHold.endSend()
		if err != nil {
			return err
		}
	}
	handshakeWasComplete := c.handshakeComplete
	messages := c.flightMessages
	c.flightMessages = nil
	for _, data := range messages {
		if err := c.cryptoStreamHandler.HandleMessage(data, protocol.EncryptionHandshake); err != nil {
			return err
		}
	}
	// TLS messages that follow are processed as they arrive
	for {
		data := c.cryptoStreamManager.GetCryptoData(protocol.EncryptionHandshake)
		if data == nil {
			break
		}
		if err := c.cryptoStreamHandler.HandleMessage(data, protocol.EncryptionHandshake); err != nil {
			return err
		}
	}
	now := monotime.Now()
	if err := c.handleHandshakeEvents(now); err != nil {
		return err
	}
	if !handshakeWasComplete && c.handshakeComplete {
		if err := c.handleHandshakeComplete(now); err != nil {
			return err
		}
	}
	// The server's first 1-RTT packets can be decrypted now.
	// Firefox acknowledges them in the datagram that carries its Finished.
	queue := c.undecryptablePacketsToProcess
	c.undecryptablePacketsToProcess = nil
	for _, p := range queue {
		if _, err := c.handleOnePacket(p.receivedPacket, p.checksum, activePathID); err != nil {
			return err
		}
	}
	// So can the ones that arrived while the flight was processed.
	_, err := c.handlePackets()
	return err
}

// rcvdHandshakeKeys says if the keys for Handshake packets are available.
func (c *Conn) rcvdHandshakeKeys() bool {
	cs, ok := c.cryptoStreamHandler.(interface {
		GetHandshakeSealer() (handshake.LongHeaderSealer, error)
	})
	if !ok {
		return false
	}
	_, err := cs.GetHandshakeSealer()
	return err == nil
}

// earlyDataWait is how long a neqo client that resumes a session waits for the application's early data,
// before it sends its first flight without it.
const earlyDataWait = 5 * time.Millisecond

// startEarlyDataFlight prepares the first flight of a neqo client that attempts 0-RTT.
//
// In Firefox, the HTTP/3 layer has opened its streams by the time the first packets are built, so the
// 0-RTT packet that carries them shares a datagram with the last Initial packet. It also carries a
// NEW_CONNECTION_ID frame: neqo issues as many connection IDs as the default active_connection_id_limit
// allows, since the server's limit isn't known before the handshake.
//
// Safari queues its request along with the control stream: both are sent in one 0-RTT packet.
func (c *Conn) startEarlyDataFlight() {
	if c.perspective != protocol.PerspectiveClient {
		return
	}
	flight := c.config.behavior(c.perspective).Flight
	if flight != FlightNeqo && flight != FlightApple {
		return
	}
	c.earlyDataDeadline = monotime.Now().Add(earlyDataWait)
	time.AfterFunc(earlyDataWait, c.scheduleSending)
	if flight == FlightApple {
		return
	}
	if err := c.connIDGenerator.SetMaxActiveConnIDs(protocol.DefaultActiveConnectionIDLimit); err != nil {
		c.logger.Debugf("Issuing a connection ID for early data failed: %s", err)
	}
}

// waitsForEarlyData says if the first flight has to wait for the application to queue its early data.
// The application gets earlyDataWait to open a stream, and may then use [Conn.HoldSending] to complete its data.
func (c *Conn) waitsForEarlyData(now monotime.Time) bool {
	if c.earlyDataDeadline.IsZero() {
		return false
	}
	behavior := c.config.behavior(c.perspective)
	requestOnly := behavior.Flight == FlightApple || behavior.EarlyRequestFirst || behavior.FirstRequest == FirstRequestWithSetup
	if c.framer.HasStreamData(requestOnly) || !now.Before(c.earlyDataDeadline) {
		c.earlyDataDeadline = 0
		if behavior.EarlyRequestFirst {
			c.framer.PrioritizeRequests()
		}
		return false
	}
	if requestOnly {
		// the request shares a packet with the control stream, which was written during an earlier hold
		c.sendHold.skipFlush()
	}
	return true
}

// HasStreamData says if a stream has data to send.
// With requestOnly, only bidirectional streams count.
func (f *framer) HasStreamData(requestOnly bool) bool {
	f.mutex.Lock()
	defer f.mutex.Unlock()

	for id := range f.activeStreams {
		if !requestOnly || id%4 == 0 { // client-initiated and bidirectional
			return true
		}
	}
	return false
}

// keepsInitialKeys says if the Initial keys outlive the first Handshake packet.
// Apple's QUIC stack still acknowledges the server's Initial packets after it sent its Finished.
// The keys are dropped when the handshake is confirmed.
func (c *Conn) keepsInitialKeys() bool {
	return c.config.behavior(c.perspective).Flight == FlightApple
}

// Rejected0RTT says if the server rejected the 0-RTT data of this connection.
// Everything that was sent in 0-RTT packets is lost then, and the streams return [Err0RTTRejected],
// until [Conn.NextConnection] is called.
func (c *Conn) Rejected0RTT() bool {
	c.streamsMap.mutex.Lock()
	defer c.streamsMap.mutex.Unlock()
	return c.streamsMap.reset
}

// PrioritizeRequests moves the client-initiated bidirectional streams to the front of their queues.
func (f *framer) PrioritizeRequests() {
	f.mutex.Lock()
	defer f.mutex.Unlock()

	for urgency := range f.incrementalStreams {
		queue := &f.incrementalStreams[urgency]
		var others []streamQueueEntry
		for n := queue.Len(); n > 0; n-- {
			if e := queue.PopFront(); e.id%4 == 0 {
				queue.PushBack(e)
			} else {
				others = append(others, e)
			}
		}
		for _, e := range others {
			queue.PushBack(e)
		}
	}
}
