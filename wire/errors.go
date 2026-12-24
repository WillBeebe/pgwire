package wire

import (
	"errors"
	"fmt"

	"github.com/WillBeebe/pgwire/wire/internal/fariwire"
)

// Sentinel errors returned by wire framing, encoding, and decoding functions.
var (
	// ErrFrameTooLarge indicates a message frame length exceeds the configured limit
	// or the 32-bit signed PostgreSQL wire length maximum.
	ErrFrameTooLarge = errors.New("wire: frame exceeds maximum size")

	// ErrInvalidFrameLength indicates a frame header length smaller than the
	// protocol minimum (4 bytes for tagged frames, 8 bytes for startup frames) or
	// an invalid size limit.
	ErrInvalidFrameLength = errors.New("wire: invalid frame length")

	// ErrMalformedMessage indicates a message payload violates PostgreSQL v3
	// wire protocol encoding rules.
	ErrMalformedMessage = errors.New("wire: malformed message")

	// ErrUnknownMessageType indicates an unrecognized PostgreSQL v3 message tag.
	ErrUnknownMessageType = errors.New("wire: unknown message type")

	// ErrUnsupportedProtocol indicates an unsupported protocol or special request
	// code in a startup frame.
	ErrUnsupportedProtocol = errors.New("wire: unsupported protocol version")

	// ErrUnsupportedAuth indicates an unrecognized Authentication* subtype code.
	ErrUnsupportedAuth = errors.New("wire: unsupported authentication method")
)

// PostgreSQL ErrorResponse and NoticeResponse field identifier codes.
const (
	FieldSeverity            byte = 'S'
	FieldSeverityUnlocalized byte = 'V'
	FieldCode                byte = 'C'
	FieldMessage             byte = 'M'
	FieldDetail              byte = 'D'
	FieldHint                byte = 'H'
	FieldPosition            byte = 'P'
	FieldInternalPosition    byte = 'p'
	FieldInternalQuery       byte = 'q'
	FieldWhere               byte = 'W'
	FieldSchemaName          byte = 's'
	FieldTableName           byte = 't'
	FieldColumnName          byte = 'c'
	FieldDataTypeName        byte = 'd'
	FieldConstraintName      byte = 'n'
	FieldFile                byte = 'F'
	FieldLine                byte = 'L'
	FieldRoutine             byte = 'R'
)

// PGError represents a PostgreSQL ErrorResponse ('E') backend message as a
// structured error implementing both error and BackendMessage.
type PGError struct {
	Severity            string
	SeverityUnlocalized string
	Code                string
	Message             string
	Detail              string
	Hint                string
	Position            int32
	InternalPosition    int32
	InternalQuery       string
	Where               string
	SchemaName          string
	TableName           string
	ColumnName          string
	DataTypeName        string
	ConstraintName      string
	File                string
	Line                int32
	Routine             string
	Extra               map[byte]string
}

// ErrorResponse is an alias for PGError matching the PostgreSQL message name.
type ErrorResponse = PGError

func (*PGError) isBackendMessage() {}

// MessageType returns TagErrorResponse ('E').
func (*PGError) MessageType() byte { return TagErrorResponse }

// Error implements the standard Go error interface.
func (e *PGError) Error() string {
	if e == nil {
		return "<nil>"
	}
	return formatDiagnostic(e)
}

// Encode serializes the ErrorResponse into a complete PostgreSQL wire frame.
func (e *PGError) Encode() ([]byte, error) {
	return e.AppendEncode(nil)
}

// AppendEncode appends the serialized ErrorResponse wire frame to dst.
func (e *PGError) AppendEncode(dst []byte) ([]byte, error) {
	if e == nil {
		return nil, fmt.Errorf("%w: nil PGError", ErrMalformedMessage)
	}
	out, err := fariwire.TryEncodeDiagnosticFrame(TagErrorResponse, pgErrorToFari(e, false))
	return appendBytesOutcome(dst, out, err)
}

// NoticeResponse represents a PostgreSQL NoticeResponse ('N') backend message.
// It shares the exact field layout of PGError without implementing error.
type NoticeResponse PGError

func (*NoticeResponse) isBackendMessage() {}

// MessageType returns TagNoticeResponse ('N').
func (*NoticeResponse) MessageType() byte { return TagNoticeResponse }

// String returns a human-readable formatting of the notice.
func (n *NoticeResponse) String() string {
	if n == nil {
		return "<nil>"
	}
	return formatDiagnostic((*PGError)(n))
}

// Encode serializes the NoticeResponse into a complete PostgreSQL wire frame.
func (n *NoticeResponse) Encode() ([]byte, error) {
	return n.AppendEncode(nil)
}

// AppendEncode appends the serialized NoticeResponse wire frame to dst.
func (n *NoticeResponse) AppendEncode(dst []byte) ([]byte, error) {
	if n == nil {
		return nil, fmt.Errorf("%w: nil NoticeResponse", ErrMalformedMessage)
	}
	out, err := fariwire.TryEncodeDiagnosticFrame(TagNoticeResponse, pgErrorToFari((*PGError)(n), false))
	return appendBytesOutcome(dst, out, err)
}

func formatDiagnostic(e *PGError) string {
	out, err := fariwire.TryFormatDiagnostic(pgErrorToFari(e, false))
	if err == nil && out.Ok {
		return out.Val
	}
	out, err = fariwire.TryFormatDiagnostic(pgErrorToFari(e, true))
	if err == nil && out.Ok {
		return out.Val
	}
	return "postgres diagnostic"
}
