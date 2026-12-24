package wire

import (
	"fmt"
	"io"
	"sync"
	"sync/atomic"

	"github.com/WillBeebe/pgwire/wire/internal/fariwire"
)

const (
	// ProtocolVersion3 is PostgreSQL wire protocol v3.0 (196608 = 3<<16).
	ProtocolVersion3 int32 = 3 << 16

	// SSLRequestCode is the PostgreSQL SSL negotiation startup request code (80877103).
	SSLRequestCode int32 = 1234<<16 | 5679

	// CancelRequestCode is the PostgreSQL query cancellation request code (80877102).
	CancelRequestCode int32 = 1234<<16 | 5678

	// GSSENCRequestCode is the PostgreSQL GSSAPI encryption request code (80877104).
	GSSENCRequestCode int32 = 1234<<16 | 5680

	// DefaultMaxFrameSize is the default upper bound on a single PostgreSQL wire frame (64 MiB).
	DefaultMaxFrameSize = 64 << 20

	// MinFrameSize is the minimum valid length of a PostgreSQL wire frame header (4 bytes).
	MinFrameSize = 4

	// MinStartupFrameSize is the minimum valid length of an untagged startup frame (8 bytes).
	MinStartupFrameSize = 8
)

// PostgreSQL wire format codes, object types, transaction states, and SSL responses.
const (
	FormatText   int16 = 0
	FormatBinary int16 = 1

	ObjectStatement byte = 'S'
	ObjectPortal    byte = 'P'

	TxIdle          byte = 'I'
	TxInTransaction byte = 'T'
	TxFailed        byte = 'E'

	SSLAllowed  byte = 'S'
	SSLRejected byte = 'N'
)

// Frontend message type tags (excluding untagged StartupMessage, SSLRequest, CancelRequest).
const (
	TagPasswordMessage byte = 'p' // Shared by PasswordMessage, SASLInitialResponse, SASLResponse
	TagQuery           byte = 'Q'
	TagParse           byte = 'P'
	TagBind            byte = 'B'
	TagExecute         byte = 'E'
	TagDescribe        byte = 'D'
	TagClose           byte = 'C'
	TagFlush           byte = 'H'
	TagSync            byte = 'S'
	TagTerminate       byte = 'X'
	TagCopyData        byte = 'd' // Shared with backend
	TagCopyDone        byte = 'c' // Shared with backend
	TagCopyFail        byte = 'f'
)

// Backend message type tags.
const (
	TagAuthentication       byte = 'R'
	TagBackendKeyData       byte = 'K'
	TagBindComplete         byte = '2'
	TagCloseComplete        byte = '3'
	TagCommandComplete      byte = 'C'
	TagCopyInResponse       byte = 'G'
	TagCopyOutResponse      byte = 'H'
	TagCopyBothResponse     byte = 'W'
	TagDataRow              byte = 'D'
	TagEmptyQueryResponse   byte = 'I'
	TagErrorResponse        byte = 'E'
	TagNoData               byte = 'n'
	TagNoticeResponse       byte = 'N'
	TagNotificationResponse byte = 'A'
	TagParameterDescription byte = 't'
	TagParameterStatus      byte = 'S'
	TagParseComplete        byte = '1'
	TagPortalSuspended      byte = 's'
	TagReadyForQuery        byte = 'Z'
	TagRowDescription       byte = 'T'
)

// AuthMode selects how incoming frontend 'p' messages are interpreted by a
// server or decoder.
type AuthMode int32

const (
	// AuthModePassword decodes 'p' frames as PasswordMessage (default).
	AuthModePassword AuthMode = iota
	// AuthModeSASLInitial decodes 'p' frames as SASLInitialResponse.
	AuthModeSASLInitial
	// AuthModeSASL decodes 'p' frames as SASLResponse.
	AuthModeSASL
)

// FrontendMessage is implemented by all PostgreSQL v3 frontend messages.
type FrontendMessage interface {
	isFrontendMessage()
	// MessageType returns the 1-byte wire tag, or 0 for untagged startup-style packets.
	MessageType() byte
	Encode() ([]byte, error)
	AppendEncode(dst []byte) ([]byte, error)
}

// BackendMessage is implemented by all PostgreSQL v3 backend messages.
type BackendMessage interface {
	isBackendMessage()
	// MessageType returns the 1-byte wire tag.
	MessageType() byte
	Encode() ([]byte, error)
	AppendEncode(dst []byte) ([]byte, error)
}

// EncodeFrontend serializes a FrontendMessage into its wire frame bytes.
func EncodeFrontend(msg FrontendMessage) ([]byte, error) {
	if msg == nil {
		return nil, fmt.Errorf("%w: nil frontend message", ErrMalformedMessage)
	}
	return msg.Encode()
}

// EncodeBackend serializes a BackendMessage into its wire frame bytes.
func EncodeBackend(msg BackendMessage) ([]byte, error) {
	if msg == nil {
		return nil, fmt.Errorf("%w: nil backend message", ErrMalformedMessage)
	}
	return msg.Encode()
}

func resolveMaxFrameSize(maxSize int, minAllowed int) (int, error) {
	out, err := fariwire.TryResolveMaxFrameSize(int64(maxSize), int64(minAllowed))
	if err != nil {
		return 0, wrapFariTrap(err)
	}
	if !out.Ok {
		return 0, mapFariError(out.ErrCode, out.ErrMsg)
	}
	return int(out.Val), nil
}

// ReadFrame reads a single tagged PostgreSQL wire frame (1-byte tag + 4-byte
// big-endian inclusive length + payload) from r. If maxSize is 0,
// DefaultMaxFrameSize is used.
func ReadFrame(r io.Reader, maxSize int) (byte, []byte, error) {
	limit, err := resolveMaxFrameSize(maxSize, MinFrameSize)
	if err != nil {
		return 0, nil, err
	}
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	info, err := fariwire.TryValidateTaggedFrameHeader(hdr[:], int64(limit))
	if err != nil {
		return 0, nil, wrapFariTrap(err)
	}
	if !info.Ok {
		return 0, nil, mapFariError(info.ErrCode, info.ErrMsg)
	}
	if info.PayloadLen == 0 {
		return info.Tag, nil, nil
	}
	payload := make([]byte, info.PayloadLen)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return info.Tag, payload, nil
}

// ReadStartupFrame reads a single untagged PostgreSQL startup-style frame
// (4-byte big-endian inclusive length + payload) from r. If maxSize is 0,
// DefaultMaxFrameSize is used.
func ReadStartupFrame(r io.Reader, maxSize int) ([]byte, error) {
	limit, err := resolveMaxFrameSize(maxSize, MinStartupFrameSize)
	if err != nil {
		return nil, err
	}
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	info, err := fariwire.TryValidateStartupFrameHeader(hdr[:], int64(limit))
	if err != nil {
		return nil, wrapFariTrap(err)
	}
	if !info.Ok {
		return nil, mapFariError(info.ErrCode, info.ErrMsg)
	}
	payload := make([]byte, info.PayloadLen)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// DecodeFrame extracts one tagged wire frame from the start of data without
// copying, returning the tag, payload slice, remaining bytes, and any framing error.
func DecodeFrame(data []byte, maxSize int) (tag byte, payload []byte, rest []byte, err error) {
	hdr := data
	if len(hdr) > 5 {
		hdr = data[:5]
	}
	info, trapErr := fariwire.TryInspectTaggedFrame(hdr, int64(len(data)), int64(maxSize))
	if trapErr != nil {
		return 0, nil, nil, wrapFariTrap(trapErr)
	}
	if !info.Ok {
		return 0, nil, nil, mapFariError(info.ErrCode, info.ErrMsg)
	}
	return info.Tag, data[info.PayloadStart:info.TotalLen], data[info.TotalLen:], nil
}

// DecodeStartupFrame extracts one untagged startup-style frame from the start of data.
func DecodeStartupFrame(data []byte, maxSize int) (payload []byte, rest []byte, err error) {
	hdr := data
	if len(hdr) > 4 {
		hdr = data[:4]
	}
	info, trapErr := fariwire.TryInspectStartupFrame(hdr, int64(len(data)), int64(maxSize))
	if trapErr != nil {
		return nil, nil, wrapFariTrap(trapErr)
	}
	if !info.Ok {
		return nil, nil, mapFariError(info.ErrCode, info.ErrMsg)
	}
	return data[info.PayloadStart:info.TotalLen], data[info.TotalLen:], nil
}

// WriteFrame writes a tagged PostgreSQL wire frame to w.
func WriteFrame(w io.Writer, tag byte, payload []byte) error {
	hdr, err := fariwire.TryBuildTaggedFrameHeader(tag, int64(len(payload)), 0)
	if err != nil {
		return wrapFariTrap(err)
	}
	if !hdr.Ok {
		return mapFariError(hdr.ErrCode, hdr.ErrMsg)
	}
	buf := make([]byte, 0, len(hdr.Data)+len(payload))
	buf = append(buf, hdr.Data...)
	buf = append(buf, payload...)
	return writeAll(w, buf)
}

// WriteStartupFrame writes an untagged startup-style frame to w.
func WriteStartupFrame(w io.Writer, payload []byte) error {
	hdr, err := fariwire.TryBuildStartupFrameHeader(int64(len(payload)), 0)
	if err != nil {
		return wrapFariTrap(err)
	}
	if !hdr.Ok {
		return mapFariError(hdr.ErrCode, hdr.ErrMsg)
	}
	buf := make([]byte, 0, len(hdr.Data)+len(payload))
	buf = append(buf, hdr.Data...)
	buf = append(buf, payload...)
	return writeAll(w, buf)
}

// ReadSSLResponse reads the single-byte server response ('S' or 'N') after SSLRequest.
func ReadSSLResponse(r io.Reader) (bool, error) {
	var b [1]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return false, err
	}
	out, err := fariwire.TryDecodeSslResponse(b[0])
	if err != nil {
		return false, wrapFariTrap(err)
	}
	if !out.Ok {
		return false, mapFariError(out.ErrCode, out.ErrMsg)
	}
	return out.Supported, nil
}

// WriteSSLResponse writes the single-byte server response ('S' or 'N') to an SSLRequest.
func WriteSSLResponse(w io.Writer, supported bool) error {
	code, err := fariwire.TryEncodeSslResponse(supported)
	if err != nil {
		return wrapFariTrap(err)
	}
	b := [1]byte{code}
	return writeAll(w, b[:])
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

// Reader reads and decodes PostgreSQL v3 frames from an underlying io.Reader
// with a configurable maximum frame size guard. Reader is safe for concurrent use.
type Reader struct {
	mu           sync.Mutex
	r            io.Reader
	maxFrameSize atomic.Int64
	authMode     atomic.Int32
}

// NewReader constructs a Reader enforcing DefaultMaxFrameSize.
func NewReader(r io.Reader) *Reader {
	rd := &Reader{r: r}
	rd.maxFrameSize.Store(DefaultMaxFrameSize)
	return rd
}

// NewReaderWithLimit constructs a Reader with a custom maximum frame size.
func NewReaderWithLimit(r io.Reader, maxFrameSize int) (*Reader, error) {
	limit, err := resolveMaxFrameSize(maxFrameSize, MinFrameSize)
	if err != nil {
		return nil, err
	}
	rd := &Reader{r: r}
	rd.maxFrameSize.Store(int64(limit))
	return rd, nil
}

// MaxFrameSize returns the configured maximum allowed wire frame length in bytes.
func (r *Reader) MaxFrameSize() int {
	return int(r.maxFrameSize.Load())
}

// SetMaxFrameSize updates the maximum allowed wire frame length in bytes.
func (r *Reader) SetMaxFrameSize(maxSize int) error {
	limit, err := resolveMaxFrameSize(maxSize, MinFrameSize)
	if err != nil {
		return err
	}
	r.maxFrameSize.Store(int64(limit))
	return nil
}

// AuthMode returns the mode used when ReadFrontend decodes tag 'p' messages.
func (r *Reader) AuthMode() AuthMode {
	return AuthMode(r.authMode.Load())
}

// SetAuthMode sets the mode used when ReadFrontend decodes tag 'p' messages.
func (r *Reader) SetAuthMode(mode AuthMode) {
	r.authMode.Store(int32(mode))
}

// ReadFrame reads a raw tagged PostgreSQL frame enforcing MaxFrameSize.
func (r *Reader) ReadFrame() (byte, []byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return ReadFrame(r.r, r.MaxFrameSize())
}

// ReadStartupFrame reads a raw untagged startup frame enforcing MaxFrameSize.
func (r *Reader) ReadStartupFrame() ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return ReadStartupFrame(r.r, r.MaxFrameSize())
}

// ReadBackend reads and decodes the next PostgreSQL backend message.
func (r *Reader) ReadBackend() (BackendMessage, error) {
	tag, payload, err := r.ReadFrame()
	if err != nil {
		return nil, err
	}
	return DecodeBackend(tag, payload)
}

// ReadFrontend reads and decodes the next tagged PostgreSQL frontend message.
func (r *Reader) ReadFrontend() (FrontendMessage, error) {
	tag, payload, err := r.ReadFrame()
	if err != nil {
		return nil, err
	}
	return DecodeFrontendAuth(tag, payload, r.AuthMode())
}

// ReadStartup reads and decodes an untagged frontend startup-phase message
// (*StartupMessage, *SSLRequest, or *CancelRequest).
func (r *Reader) ReadStartup() (FrontendMessage, error) {
	payload, err := r.ReadStartupFrame()
	if err != nil {
		return nil, err
	}
	return DecodeStartup(payload)
}

// Writer encodes and writes PostgreSQL v3 messages to an underlying io.Writer
// with optional frame size guarding and single-write batching. Writer is safe
// for concurrent use.
type Writer struct {
	mu           sync.Mutex
	w            io.Writer
	buf          []byte
	maxFrameSize atomic.Int64
}

// NewWriter constructs a Writer enforcing DefaultMaxFrameSize.
func NewWriter(w io.Writer) *Writer {
	wr := &Writer{w: w}
	wr.maxFrameSize.Store(DefaultMaxFrameSize)
	return wr
}

// NewWriterWithLimit constructs a Writer with a custom maximum frame size.
func NewWriterWithLimit(w io.Writer, maxFrameSize int) (*Writer, error) {
	limit, err := resolveMaxFrameSize(maxFrameSize, MinFrameSize)
	if err != nil {
		return nil, err
	}
	wr := &Writer{w: w}
	wr.maxFrameSize.Store(int64(limit))
	return wr, nil
}

// MaxFrameSize returns the configured maximum allowed wire frame length in bytes.
func (w *Writer) MaxFrameSize() int {
	return int(w.maxFrameSize.Load())
}

// SetMaxFrameSize updates the maximum allowed wire frame length in bytes.
func (w *Writer) SetMaxFrameSize(maxSize int) error {
	limit, err := resolveMaxFrameSize(maxSize, MinFrameSize)
	if err != nil {
		return err
	}
	w.maxFrameSize.Store(int64(limit))
	return nil
}

// WriteFrame writes a raw tagged PostgreSQL frame enforcing MaxFrameSize.
func (w *Writer) WriteFrame(tag byte, payload []byte) error {
	limit := w.MaxFrameSize()
	hdr, err := fariwire.TryBuildTaggedFrameHeader(tag, int64(len(payload)), int64(limit))
	if err != nil {
		return wrapFariTrap(err)
	}
	if !hdr.Ok {
		return mapFariError(hdr.ErrCode, hdr.ErrMsg)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf = append(w.buf[:0], hdr.Data...)
	w.buf = append(w.buf, payload...)
	return writeAll(w.w, w.buf)
}

// WriteStartupFrame writes a raw untagged startup frame enforcing MaxFrameSize.
func (w *Writer) WriteStartupFrame(payload []byte) error {
	limit := w.MaxFrameSize()
	hdr, err := fariwire.TryBuildStartupFrameHeader(int64(len(payload)), int64(limit))
	if err != nil {
		return wrapFariTrap(err)
	}
	if !hdr.Ok {
		return mapFariError(hdr.ErrCode, hdr.ErrMsg)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf = append(w.buf[:0], hdr.Data...)
	w.buf = append(w.buf, payload...)
	return writeAll(w.w, w.buf)
}

func checkFrameWriteLimit(frameLen int, limit int) error {
	out, err := fariwire.TryCheckFrameLenLimit(int64(frameLen), int64(limit))
	if err != nil {
		return wrapFariTrap(err)
	}
	if !out.Ok {
		return mapFariError(out.ErrCode, out.ErrMsg)
	}
	return nil
}

// WriteFrontend serializes and writes one or more frontend messages in a single
// contiguous write.
func (w *Writer) WriteFrontend(msgs ...FrontendMessage) error {
	if len(msgs) == 0 {
		return nil
	}
	limit := w.MaxFrameSize()
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf = w.buf[:0]
	for _, msg := range msgs {
		if msg == nil {
			return fmt.Errorf("%w: nil frontend message", ErrMalformedMessage)
		}
		prev := len(w.buf)
		next, err := msg.AppendEncode(w.buf)
		if err != nil {
			return err
		}
		w.buf = next
		frameLen := len(w.buf) - prev
		if msg.MessageType() != 0 {
			frameLen--
		}
		if err := checkFrameWriteLimit(frameLen, limit); err != nil {
			return err
		}
	}
	return writeAll(w.w, w.buf)
}

// WriteBackend serializes and writes one or more backend messages in a single
// contiguous write.
func (w *Writer) WriteBackend(msgs ...BackendMessage) error {
	if len(msgs) == 0 {
		return nil
	}
	limit := w.MaxFrameSize()
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf = w.buf[:0]
	for _, msg := range msgs {
		if msg == nil {
			return fmt.Errorf("%w: nil backend message", ErrMalformedMessage)
		}
		prev := len(w.buf)
		next, err := msg.AppendEncode(w.buf)
		if err != nil {
			return err
		}
		w.buf = next
		frameLen := len(w.buf) - prev - 1
		if err := checkFrameWriteLimit(frameLen, limit); err != nil {
			return err
		}
	}
	return writeAll(w.w, w.buf)
}
