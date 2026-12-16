package quic

import "sync"

// A sendHold makes the run loop of a connection hold back packets, see [Conn.HoldSending].
//
// It is held between acquire and release. After that, it is flushing until the run loop sent packets.
// The hold can't be acquired while it is flushing, or while the run loop is sending packets:
// data written during a hold is never picked up by a packet that was being put together already.
type sendHold struct {
	mx       sync.Mutex
	held     bool
	broken   bool          // a stream write blocked while sending was held
	flushing bool          // the data of a released hold is waiting to be sent
	sending  bool          // the run loop is sending packets
	idle     chan struct{} // closed when the hold can be acquired. nil if nobody is waiting.
}

// acquire waits until the hold can be acquired, and takes it.
// It returns false if done was closed first.
func (h *sendHold) acquire(done <-chan struct{}) bool {
	for {
		h.mx.Lock()
		if !h.held && !h.flushing && !h.sending {
			h.held = true
			h.broken = false
			h.mx.Unlock()
			return true
		}
		if h.idle == nil {
			h.idle = make(chan struct{})
		}
		idle := h.idle
		h.mx.Unlock()
		select {
		case <-idle:
		case <-done:
			return false
		}
	}
}

// release ends the hold. The caller has to schedule sending.
func (h *sendHold) release() {
	h.mx.Lock()
	h.held = false
	h.flushing = true
	h.mx.Unlock()
}

// breakHold makes the run loop send packets although sending is held.
// It reports if the caller has to schedule sending.
func (h *sendHold) breakHold() bool {
	h.mx.Lock()
	defer h.mx.Unlock()
	if !h.held || h.broken {
		return false
	}
	h.broken = true
	return true
}

// beginSend is called by the run loop before it sends packets.
// It returns false if packets have to be held back.
func (h *sendHold) beginSend() bool {
	h.mx.Lock()
	defer h.mx.Unlock()
	if h.held && !h.broken {
		return false
	}
	h.sending = true
	return true
}

// endSend is called by the run loop after it sent packets.
func (h *sendHold) endSend() {
	h.mx.Lock()
	defer h.mx.Unlock()
	h.sending = false
	if h.held { // the hold was broken: it's still held
		return
	}
	h.flushing = false
	if h.idle != nil {
		close(h.idle)
		h.idle = nil
	}
}

// skipFlush lets the next hold begin although the data of the last one wasn't sent yet.
// The data of both holds then shares a packet.
func (h *sendHold) skipFlush() {
	h.mx.Lock()
	defer h.mx.Unlock()
	if h.held || !h.flushing {
		return
	}
	h.flushing = false
	if h.idle != nil {
		close(h.idle)
		h.idle = nil
	}
}
