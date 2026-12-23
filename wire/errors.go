package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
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
	return appendDiagnosticFrame(dst, TagErrorResponse, e)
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
	return appendDiagnosticFrame(dst, TagNoticeResponse, (*PGError)(n))
}

func formatDiagnostic(e *PGError) string {
	sev := e.Severity
	if sev == "" {
		sev = e.SeverityUnlocalized
	}
	var b strings.Builder
	if sev != "" {
		b.WriteString(sev)
		if e.Message != "" || e.Code != "" {
			b.WriteString(": ")
		}
	}
	if e.Message != "" {
		b.WriteString(e.Message)
	}
	if e.Code != "" {
		if e.Message != "" {
			b.WriteString(" ")
		}
		b.WriteString("(SQLSTATE ")
		b.WriteString(e.Code)
		b.WriteByte(')')
	}
	if b.Len() == 0 {
		return "postgres diagnostic"
	}
	return b.String()
}

func appendDiagnosticFrame(dst []byte, tag byte, e *PGError) ([]byte, error) {
	start := len(dst)
	dst = append(dst, tag, 0, 0, 0, 0)

	stringFields := []struct {
		code byte
		val  string
	}{
		{FieldSeverity, e.Severity},
		{FieldSeverityUnlocalized, e.SeverityUnlocalized},
		{FieldCode, e.Code},
		{FieldMessage, e.Message},
		{FieldDetail, e.Detail},
		{FieldHint, e.Hint},
		{FieldInternalQuery, e.InternalQuery},
		{FieldWhere, e.Where},
		{FieldSchemaName, e.SchemaName},
		{FieldTableName, e.TableName},
		{FieldColumnName, e.ColumnName},
		{FieldDataTypeName, e.DataTypeName},
		{FieldConstraintName, e.ConstraintName},
		{FieldFile, e.File},
		{FieldRoutine, e.Routine},
	}

	var err error
	for _, f := range stringFields {
		if f.val == "" {
			continue
		}
		dst = append(dst, f.code)
		dst, err = appendCString(dst, f.val)
		if err != nil {
			return nil, err
		}
	}

	intFields := []struct {
		code byte
		val  int32
	}{
		{FieldPosition, e.Position},
		{FieldInternalPosition, e.InternalPosition},
		{FieldLine, e.Line},
	}
	for _, f := range intFields {
		if f.val < 0 {
			return nil, fmt.Errorf("%w: negative diagnostic integer field %q (%d)", ErrMalformedMessage, f.code, f.val)
		}
		if f.val == 0 {
			continue
		}
		dst = append(dst, f.code)
		dst = strconv.AppendInt(dst, int64(f.val), 10)
		dst = append(dst, 0)
	}

	if len(e.Extra) > 0 {
		keys := make([]byte, 0, len(e.Extra))
		for k := range e.Extra {
			if k == 0 {
				return nil, fmt.Errorf("%w: invalid diagnostic field code 0", ErrMalformedMessage)
			}
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			dst = append(dst, k)
			dst, err = appendCString(dst, e.Extra[k])
			if err != nil {
				return nil, err
			}
		}
	}

	dst = append(dst, 0)

	frameLen := len(dst) - start - 1
	if frameLen > math.MaxInt32 {
		return nil, fmt.Errorf("%w: diagnostic frame length %d", ErrFrameTooLarge, frameLen)
	}
	binary.BigEndian.PutUint32(dst[start+1:start+5], uint32(frameLen))
	return dst, nil
}

func decodeDiagnosticFields(payload []byte) (*PGError, error) {
	e := &PGError{}
	rem := payload
	for {
		if len(rem) == 0 {
			return nil, fmt.Errorf("%w: diagnostic message missing terminator", ErrMalformedMessage)
		}
		code := rem[0]
		rem = rem[1:]
		if code == 0 {
			if len(rem) != 0 {
				return nil, fmt.Errorf("%w: %d trailing bytes after diagnostic terminator", ErrMalformedMessage, len(rem))
			}
			return e, nil
		}
		val, rest, err := readCString(rem)
		if err != nil {
			return nil, fmt.Errorf("%w: diagnostic field %q: %v", ErrMalformedMessage, code, err)
		}
		rem = rest

		switch code {
		case FieldSeverity:
			e.Severity = val
		case FieldSeverityUnlocalized:
			e.SeverityUnlocalized = val
		case FieldCode:
			e.Code = val
		case FieldMessage:
			e.Message = val
		case FieldDetail:
			e.Detail = val
		case FieldHint:
			e.Hint = val
		case FieldPosition:
			n, err := parseDiagnosticInt32(code, val)
			if err != nil {
				return nil, err
			}
			e.Position = n
		case FieldInternalPosition:
			n, err := parseDiagnosticInt32(code, val)
			if err != nil {
				return nil, err
			}
			e.InternalPosition = n
		case FieldInternalQuery:
			e.InternalQuery = val
		case FieldWhere:
			e.Where = val
		case FieldSchemaName:
			e.SchemaName = val
		case FieldTableName:
			e.TableName = val
		case FieldColumnName:
			e.ColumnName = val
		case FieldDataTypeName:
			e.DataTypeName = val
		case FieldConstraintName:
			e.ConstraintName = val
		case FieldFile:
			e.File = val
		case FieldLine:
			n, err := parseDiagnosticInt32(code, val)
			if err != nil {
				return nil, err
			}
			e.Line = n
		case FieldRoutine:
			e.Routine = val
		default:
			if e.Extra == nil {
				e.Extra = make(map[byte]string)
			}
			e.Extra[code] = val
		}
	}
}

func parseDiagnosticInt32(code byte, val string) (int32, error) {
	n, err := strconv.ParseInt(val, 10, 32)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%w: invalid integer for diagnostic field %q: %q", ErrMalformedMessage, code, val)
	}
	return int32(n), nil
}
