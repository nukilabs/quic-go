package http3

import (
	"context"
	"errors"
	"fmt"
	"github.com/nukilabs/http"
	"github.com/nukilabs/http/httptrace"
	"io"
	"log/slog"
	"net"
	"net/textproto"
	"strings"
	"sync"
	"time"

	"github.com/nukilabs/quic-go"
	"github.com/nukilabs/quic-go/qlogwriter"
	"github.com/nukilabs/quic-go/quicvarint"
)

const (
	// MethodGet0RTT allows a GET request to be sent using 0-RTT.
	// Note that 0-RTT doesn't provide replay protection and should only be used for idempotent requests.
	MethodGet0RTT = "GET_0RTT"
	// MethodHead0RTT allows a HEAD request to be sent using 0-RTT.
	// Note that 0-RTT doesn't provide replay protection and should only be used for idempotent requests.
	MethodHead0RTT = "HEAD_0RTT"
)

const (
	defaultUserAgent              = "quic-go HTTP/3"
	defaultMaxResponseHeaderBytes = 10 * 1 << 20 // 10 MB
)

var errGoAway = errors.New("connection in graceful shutdown")

type errConnUnusable struct{ e error }

func (e *errConnUnusable) Unwrap() error { return e.e }
func (e *errConnUnusable) Error() string { return fmt.Sprintf("http3: conn unusable: %s", e.e.Error()) }

const max1xxResponses = 5 // arbitrary bound on number of informational responses

var defaultQuicConfig = &quic.Config{
	MaxIncomingStreams: -1, // don't allow the server to create bidirectional streams
	KeepAlivePeriod:    10 * time.Second,
}

// ClientConn is an HTTP/3 client doing requests to a single remote server.
type ClientConn struct {
	conn    *quic.Conn
	rawConn *rawConn

	// Additional HTTP/3 settings.
	// It is invalid to specify any settings defined by RFC 9114 (HTTP/3) and RFC 9297 (HTTP Datagrams).
	additionalSettings map[uint64]uint64

	// additionalSettingsOrder specifies the order in which the additional settings are sent.
	additionalSettingsOrder []uint64

	// disableCompression, if true, prevents the Transport from requesting compression with an
	// "Accept-Encoding: gzip" request header when the Request contains no existing Accept-Encoding value.
	// If the Transport requests gzip on its own and gets a gzipped response, it's transparently
	// decoded in the Response.Body.
	// However, if the user explicitly requested gzip it is not automatically uncompressed.
	disableCompression bool

	streamMx     sync.Mutex
	maxStreamID  quic.StreamID // set once a GOAWAY frame is received
	goAwayCtx    context.Context
	goAwayCancel context.CancelFunc

	qlogger qlogwriter.Recorder
	logger  *slog.Logger

	requestWriter *requestWriter

	// priorityUpdates selects if and how PRIORITY_UPDATE frames are sent.
	// controlStr is set once controlStrReady is closed, unless opening the control stream failed.
	priorityUpdates PriorityUpdates
	controlStrReady chan struct{}
	controlStrMx    sync.Mutex
	controlStr      *quic.SendStream
}

// wireOptions are details of what the client sends that don't change its behavior.
type wireOptions struct {
	greaseFrame          GreaseFrame
	maxPushID            uint64
	priorityUpdates      PriorityUpdates
	huffmanIfShorter     bool
	announceQPACKStreams bool
}

var _ http.RoundTripper = &ClientConn{}

func newClientConn(
	conn *quic.Conn,
	enableDatagrams bool,
	additionalSettings map[uint64]uint64,
	additionalSettingsOrder []uint64,
	pseudoHeaderOrder []string,
	wireOpts wireOptions,
	maxResponseHeaderBytes int,
	disableCompression bool,
	logger *slog.Logger,
) *ClientConn {
	var qlogger qlogwriter.Recorder
	if qlogTrace := conn.QlogTrace(); qlogTrace != nil {
		qlogger = qlogTrace.AddProducer()
	}
	c := &ClientConn{
		conn:                    conn,
		additionalSettings:      additionalSettings,
		additionalSettingsOrder: additionalSettingsOrder,
		disableCompression:      disableCompression,
		maxStreamID:             invalidStreamID,
		logger:                  logger,
		qlogger:                 qlogger,
		priorityUpdates:         wireOpts.priorityUpdates,
		controlStrReady:         make(chan struct{}),
	}
	c.goAwayCtx, c.goAwayCancel = context.WithCancel(context.Background())
	if maxResponseHeaderBytes <= 0 {
		maxResponseHeaderBytes = defaultMaxResponseHeaderBytes
	}
	c.requestWriter = newRequestWriter(pseudoHeaderOrder, wireOpts.huffmanIfShorter)
	c.rawConn = newRawConn(
		conn,
		enableDatagrams,
		maxResponseHeaderBytes,
		additionalSettings[SettingQpackMaxTableCapacity],
		c.onStreamsEmpty,
		c.handleControlStream,
		qlogger,
		c.logger,
	)
	c.rawConn.greaseFrame = wireOpts.greaseFrame
	// send the SETTINGs frame, using 0-RTT data, if possible
	go func() {
		defer close(c.controlStrReady)
		// Everything that is sent when the connection is set up goes into a single packet,
		// which is sent ahead of the first request.
		release := c.conn.HoldSending()
		defer func() { release() }()
		str, err := c.rawConn.openControlStream(&settingsFrame{
			Datagram:            enableDatagrams,
			Other:               additionalSettings,
			Order:               additionalSettingsOrder,
			MaxFieldSectionSize: int64(maxResponseHeaderBytes),
		})
		if err != nil {
			if c.logger != nil {
				c.logger.Debug("setting up connection failed", "error", err)
			}
			c.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeInternalError), "")
			return
		}
		c.controlStr = str
		c.rawConn.openQPACKStreams(wireOpts.announceQPACKStreams)
		if wireOpts.maxPushID != 0 {
			release()
			release = c.conn.HoldSending()
			b := quicvarint.Append(nil, 0xd)
			b = quicvarint.Append(b, 2)
			str.Write(quicvarint.AppendWithLen(b, wireOpts.maxPushID, 2))
		}
	}()
	return c
}

// OpenRequestStream opens a new request stream on the HTTP/3 connection.
func (c *ClientConn) OpenRequestStream(ctx context.Context) (*RequestStream, error) {
	return c.openRequestStream(ctx, nil)
}

func (c *ClientConn) openRequestStream(ctx context.Context, reqDone chan<- struct{}) (*RequestStream, error) {
	// RFC 9114 Section 5.2 prohibits opening any new request streams after GOAWAY.
	// The stream ID only identifies requests that were already in flight and might still be processed.
	if c.goAwayCtx.Err() != nil {
		return nil, errGoAway
	}

	openCtx, cancel := context.WithCancelCause(ctx)
	// A request blocked in OpenStreamSync has no request stream yet, so it is not in flight.
	stop := context.AfterFunc(c.goAwayCtx, func() { cancel(errGoAway) })
	str, err := c.conn.OpenStreamSync(openCtx)
	stop()
	cancel(nil)
	if err != nil {
		if context.Cause(openCtx) == errGoAway {
			return nil, errGoAway
		}
		return nil, maybeReplaceError(err)
	}

	// Check again in case GOAWAY raced with OpenStreamSync.
	if c.goAwayCtx.Err() != nil {
		str.CancelRead(quic.StreamErrorCode(ErrCodeRequestCanceled))
		str.CancelWrite(quic.StreamErrorCode(ErrCodeRequestCanceled))
		return nil, errGoAway
	}

	hstr := c.rawConn.TrackStream(str)
	trace := httptrace.ContextClientTrace(ctx)
	return newRequestStream(
		newStream(hstr, c.rawConn, trace, c.qlogger),
		c.rawConn,
		c.requestWriter,
		reqDone,
		c.disableCompression,
	), nil
}

func (c *ClientConn) handleUnidirectionalStream(str *quic.ReceiveStream) {
	c.rawConn.handleUnidirectionalStream(str, false)
}

func (c *ClientConn) handleControlStream(str *quic.ReceiveStream, fp *frameParser) {
	for {
		f, err := fp.ParseNext(c.qlogger)
		if err != nil {
			if errors.Is(err, errPriorityUpdateForPush) {
				c.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeFrameUnexpected), "")
				return
			}
			_, isStreamError := errors.AsType[*quic.StreamError](err)
			if err == io.EOF || isStreamError {
				c.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeClosedCriticalStream), "")
				return
			}
			c.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeFrameError), "")
			return
		}
		// GOAWAY is the only frame allowed at this point:
		// * unexpected frames are ignored by the frame parser
		// * we don't support any extension that might add support for more frames
		goaway, ok := f.(*goAwayFrame)
		if !ok {
			c.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeFrameUnexpected), "")
			return
		}
		if goaway.StreamID%4 != 0 { // client-initiated, bidirectional streams
			c.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeIDError), "")
			return
		}
		c.streamMx.Lock()
		// the server is not allowed to increase the Stream ID in subsequent GOAWAY frames
		if c.maxStreamID != invalidStreamID && goaway.StreamID > c.maxStreamID {
			c.streamMx.Unlock()
			c.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeIDError), "")
			return
		}
		c.maxStreamID = goaway.StreamID
		c.goAwayCancel()
		c.streamMx.Unlock()

		hasActiveStreams := c.rawConn.HasActiveStreams()
		// immediately close the connection if there are currently no active requests
		if !hasActiveStreams {
			c.CloseWithError(quic.ApplicationErrorCode(ErrCodeNoError), "")
			return
		}
	}
}

func (c *ClientConn) onStreamsEmpty() {
	c.streamMx.Lock()
	defer c.streamMx.Unlock()

	// The server is performing a graceful shutdown.
	if c.maxStreamID != invalidStreamID {
		c.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeNoError), "")
	}
}

func (c *ClientConn) hasActiveStreams() bool {
	return c.rawConn.HasActiveStreams()
}

// RoundTrip executes a request and returns a response
func (c *ClientConn) RoundTrip(req *http.Request) (*http.Response, error) {
	rsp, err := c.roundTrip(req)
	if err != nil && req.Context().Err() != nil {
		// if the context was canceled, return the context cancellation error
		err = req.Context().Err()
	}
	return rsp, err
}

func (c *ClientConn) roundTrip(req *http.Request) (*http.Response, error) {
	// Immediately send out this request, if this is a 0-RTT request.
	switch req.Method {
	case MethodGet0RTT:
		// don't modify the original request
		reqCopy := *req
		req = &reqCopy
		req.Method = http.MethodGet
	case MethodHead0RTT:
		// don't modify the original request
		reqCopy := *req
		req = &reqCopy
		req.Method = http.MethodHead
	default:
		// wait for the handshake to complete
		select {
		case <-c.conn.HandshakeComplete():
		case <-req.Context().Done():
			return nil, req.Context().Err()
		}
	}

	// Don't open a stream for an Extended CONNECT request the server didn't enable.
	if isExtendedConnectRequest(req) {
		if err := c.rawConn.WaitForExtendedConnect(req.Context()); err != nil {
			return nil, err
		}
	}

	c.rawConn.AddQlogProducer()
	defer c.rawConn.RemoveQlogProducer()

	reqDone := make(chan struct{})
	str, err := c.openRequestStream(req.Context(), reqDone)
	if err != nil {
		return nil, &errConnUnusable{e: err}
	}

	// Request Cancellation:
	// This go routine keeps running even after RoundTripOpt() returns.
	// It is shut down when the application is done processing the body.
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-req.Context().Done():
			str.CancelWrite(quic.StreamErrorCode(ErrCodeRequestCanceled))
			str.CancelRead(quic.StreamErrorCode(ErrCodeRequestCanceled))
		case <-reqDone:
		}
	}()

	rsp, err := c.doRequest(req, str)
	if err != nil { // if any error occurred
		close(reqDone)
		<-done
		return nil, err
	}
	return rsp, nil
}

// ReceivedSettings returns a channel that is closed once the server's HTTP/3 settings were received.
// The settings can be obtained from [ClientConn.Settings] after the channel is closed.
func (c *ClientConn) ReceivedSettings() <-chan struct{} {
	return c.rawConn.ReceivedSettings()
}

// Settings returns the HTTP/3 settings for this connection.
// It is only valid to call this method after the channel returned by [ClientConn.ReceivedSettings] is closed.
func (c *ClientConn) Settings() *Settings {
	return c.rawConn.Settings()
}

// CloseWithError closes the connection with the given error code and message.
// It is invalid to call this function after the connection was closed.
func (c *ClientConn) CloseWithError(code quic.ApplicationErrorCode, msg string) error {
	return c.conn.CloseWithError(code, msg)
}

// Context returns a context that is cancelled when the connection is closed.
func (c *ClientConn) Context() context.Context {
	return c.conn.Context()
}

// LocalAddr returns the local address of the underlying QUIC connection.
func (c *ClientConn) LocalAddr() net.Addr {
	return c.conn.LocalAddr()
}

// RemoteAddr returns the remote address of the underlying QUIC connection.
func (c *ClientConn) RemoteAddr() net.Addr {
	return c.conn.RemoteAddr()
}

// cancelingReader reads from the io.Reader.
// It cancels writing on the stream if any error other than io.EOF occurs.
type cancelingReader struct {
	r   io.Reader
	str *RequestStream
}

func (r *cancelingReader) Read(b []byte) (int, error) {
	n, err := r.r.Read(b)
	if err != nil && err != io.EOF {
		r.str.CancelWrite(quic.StreamErrorCode(ErrCodeRequestCanceled))
	}
	return n, err
}

func (c *ClientConn) sendRequestBody(str *RequestStream, body io.ReadCloser, contentLength int64) error {
	defer body.Close()
	buf := make([]byte, bodyCopyBufferSize)
	sr := &cancelingReader{str: str, r: body}
	if contentLength == -1 {
		_, err := io.CopyBuffer(str, sr, buf)
		return err
	}

	// make sure we don't send more bytes than the content length
	n, err := io.CopyBuffer(str, io.LimitReader(sr, contentLength), buf)
	if err != nil {
		return err
	}
	var extra int64
	extra, err = io.CopyBuffer(io.Discard, sr, buf)
	n += extra
	if n > contentLength {
		str.CancelWrite(quic.StreamErrorCode(ErrCodeRequestCanceled))
		return fmt.Errorf("http: ContentLength=%d with Body length %d", contentLength, n)
	}
	return err
}

// sendPriorityUpdate sends a PRIORITY_UPDATE frame for a request on the control stream,
// if the priority that the request asks for in its Priority header field isn't the default one.
// Without that header field, [PriorityUpdatesQuiche] uses the Priority of the request.
// It is not an error if the frame can't be sent: the server still learns the priority from the header field.
func (c *ClientConn) sendPriorityUpdate(req *http.Request, id quic.StreamID) {
	separator := ", "
	switch c.priorityUpdates {
	case PriorityUpdatesNone:
		return
	case PriorityUpdatesNeqo:
		separator = ","
	}
	// The header map may hold the field under a non-canonical key.
	var value string
	for k, vv := range req.Header {
		if len(vv) > 0 && strings.EqualFold(k, "priority") {
			value = vv[0]
			break
		}
	}
	var urgency int8
	var incremental bool
	switch {
	case value != "":
		urgency, incremental = parsePriority(value)
	case c.priorityUpdates == PriorityUpdatesQuiche:
		// Chromium derives the priority from the one it assigned to the request, and did so before it
		// started to send the Priority header field: the most important requests get urgency 0.
		// Requests are incremental by default.
		urgency, incremental = int8(min(req.Priority, 7)), true
	default:
		return
	}
	value = priorityFieldValue(urgency, incremental, separator)
	if value == "" {
		return
	}
	select {
	case <-c.controlStrReady:
	case <-c.conn.Context().Done():
		return
	}
	if c.controlStr == nil {
		return
	}
	b := appendPriorityUpdateFrame(make([]byte, 0, 16+len(value)), id, value)
	c.controlStrMx.Lock()
	defer c.controlStrMx.Unlock()
	if _, err := c.controlStr.Write(b); err != nil && c.logger != nil {
		c.logger.Debug("error writing PRIORITY_UPDATE frame", "error", err)
	}
}

func (c *ClientConn) doRequest(req *http.Request, str *RequestStream) (*http.Response, error) {
	trace := httptrace.ContextClientTrace(req.Context())
	var sendingReqFailed bool
	// The SETTINGS frame is sent in a packet of its own, ahead of the first request.
	select {
	case <-c.controlStrReady:
	case <-c.conn.Context().Done():
	}
	// The PRIORITY_UPDATE frame, the request header and (absent a request body) the FIN
	// are sent in a single packet. Chromium sends the PRIORITY_UPDATE frame first, Firefox the request header.
	releaseSending := c.conn.HoldSending()
	if c.priorityUpdates != PriorityUpdatesNeqo {
		c.sendPriorityUpdate(req, str.StreamID())
	}
	if err := str.sendRequestHeader(req); err != nil {
		traceWroteRequest(trace, err)
		if c.logger != nil {
			c.logger.Debug("error writing request", "error", err)
		}
		sendingReqFailed = true
	}
	if c.priorityUpdates == PriorityUpdatesNeqo && !sendingReqFailed {
		c.sendPriorityUpdate(req, str.StreamID())
	}
	if sendingReqFailed || req.Body != nil {
		releaseSending()
	}
	if !sendingReqFailed {
		if req.Body == nil {
			traceWroteRequest(trace, nil)
			str.Close()
			releaseSending()
		} else {
			// send the request body asynchronously
			go func() {
				defer str.Close()
				contentLength := int64(-1)
				// According to the documentation for http.Request.ContentLength,
				// a value of 0 with a non-nil Body is also treated as unknown content length.
				if req.ContentLength > 0 {
					contentLength = req.ContentLength
				}
				err := c.sendRequestBody(str, req.Body, contentLength)
				traceWroteRequest(trace, err)
				if err != nil {
					if c.logger != nil {
						c.logger.Debug("error writing request", "error", err)
					}
					return
				}

				if len(req.Trailer) > 0 {
					if err := str.sendRequestTrailer(req); err != nil {
						if c.logger != nil {
							c.logger.Debug("error writing trailers", "error", err)
						}
					}
				}
			}()
		}
	}

	// copy from net/http: support 1xx responses
	var num1xx int // number of informational 1xx headers received
	var res *http.Response
	for {
		var err error
		res, err = str.ReadResponse()
		if err != nil {
			return nil, err
		}
		resCode := res.StatusCode
		if 100 <= resCode && resCode <= 199 {
			num1xx++
			if num1xx > max1xxResponses {
				str.CancelRead(quic.StreamErrorCode(ErrCodeExcessiveLoad))
				str.CancelWrite(quic.StreamErrorCode(ErrCodeExcessiveLoad))
				return nil, errors.New("http3: too many 1xx informational responses")
			}
			traceGot1xxResponse(trace, resCode, textproto.MIMEHeader(res.Header))
			if resCode == http.StatusContinue {
				traceGot100Continue(trace)
			}
			continue
		}
		break
	}
	connState := c.conn.ConnectionState().TLS
	res.TLS = &connState
	res.Request = req
	return res, nil
}

// RawClientConn is a low-level HTTP/3 client connection.
// It allows the application to take control of the stream accept loops,
// giving the application the ability to handle streams originating from the server.
type RawClientConn struct {
	*ClientConn
}

// HandleUnidirectionalStream handles an incoming unidirectional stream.
func (c *RawClientConn) HandleUnidirectionalStream(str *quic.ReceiveStream) {
	c.rawConn.handleUnidirectionalStream(str, false)
}

// HandleBidirectionalStream handles an incoming bidirectional stream.
func (c *ClientConn) HandleBidirectionalStream(str *quic.Stream) {
	// According to RFC 9114, the server is not allowed to open bidirectional streams.
	c.rawConn.CloseWithError(
		quic.ApplicationErrorCode(ErrCodeStreamCreationError),
		fmt.Sprintf("server opened bidirectional stream %d", str.StreamID()),
	)
}
