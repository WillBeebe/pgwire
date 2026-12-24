package wire

import (
	"fmt"
	"io"
	"strings"

	"github.com/WillBeebe/pgwire/wire/internal/fariwire"
)

func mapFariError(code int64, msg string) error {
	switch code {
	case 0:
		return nil
	case 1:
		return fmt.Errorf("%w: %s", ErrFrameTooLarge, msg)
	case 2:
		return fmt.Errorf("%w: %s", ErrInvalidFrameLength, msg)
	case 3:
		return fmt.Errorf("%w: %s", ErrMalformedMessage, msg)
	case 4:
		return fmt.Errorf("%w: %s", ErrUnknownMessageType, msg)
	case 5:
		return fmt.Errorf("%w: %s", ErrUnsupportedProtocol, msg)
	case 6:
		return fmt.Errorf("%w: %s", ErrUnsupportedAuth, msg)
	case 7:
		return io.ErrUnexpectedEOF
	default:
		return fmt.Errorf("%w: %s", ErrMalformedMessage, msg)
	}
}

func wrapFariTrap(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if strings.Contains(msg, "invalid UTF-8") || strings.Contains(msg, "seq length") {
		return fmt.Errorf("%w: %s", ErrMalformedMessage, msg)
	}
	if (strings.Contains(msg, "bytes length") && strings.Contains(msg, "exceeds")) ||
		(strings.Contains(msg, "utf8 length") && strings.Contains(msg, "exceeds")) ||
		strings.Contains(msg, "capacity exceeded") ||
		strings.Contains(msg, "alloc") {
		return fmt.Errorf("%w: %s", ErrFrameTooLarge, msg)
	}
	return fmt.Errorf("%w: %s", ErrMalformedMessage, msg)
}

func appendBytesOutcome(dst []byte, out fariwire.BytesOutcome, err error) ([]byte, error) {
	if err != nil {
		return nil, wrapFariTrap(err)
	}
	if !out.Ok {
		return nil, mapFariError(out.ErrCode, out.ErrMsg)
	}
	return append(dst, out.Data...), nil
}

func checkInt16Count(n int, label string) error {
	out, err := fariwire.TryValidateInt16Count(int64(n), label)
	if err != nil {
		return wrapFariTrap(err)
	}
	if !out.Ok {
		return mapFariError(out.ErrCode, out.ErrMsg)
	}
	return nil
}

func checkMaxCount(n int, maxAllowed int64, errMsg string) error {
	out, err := fariwire.TryValidateMaxCount(int64(n), maxAllowed, errMsg)
	if err != nil {
		return wrapFariTrap(err)
	}
	if !out.Ok {
		return mapFariError(out.ErrCode, out.ErrMsg)
	}
	return nil
}

func checkPayloadInt32Len(n int, label string) error {
	out, err := fariwire.TryValidatePayloadInt32Len(int64(n), label)
	if err != nil {
		return wrapFariTrap(err)
	}
	if !out.Ok {
		return mapFariError(out.ErrCode, out.ErrMsg)
	}
	return nil
}

func nonNilBytes(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

func nilIfEmpty[T any](s []T) []T {
	if len(s) == 0 {
		return nil
	}
	return s
}

func toFariOptBytesSlice(in [][]byte) []fariwire.F5Option[[]byte] {
	if len(in) == 0 {
		return []fariwire.F5Option[[]byte]{}
	}
	out := make([]fariwire.F5Option[[]byte], len(in))
	for i, v := range in {
		if v != nil {
			out[i] = fariwire.F5Option[[]byte]{Some: true, Val: v}
		}
	}
	return out
}

func fromFariOptBytesSlice(in []fariwire.F5Option[[]byte]) [][]byte {
	if len(in) == 0 {
		return nil
	}
	out := make([][]byte, len(in))
	for i, v := range in {
		if v.Some {
			out[i] = nonNilBytes(v.Val)
		}
	}
	return out
}

func sanitizeStr(s string, sanitize bool) string {
	if !sanitize {
		return s
	}
	return strings.ToValidUTF8(s, "\ufffd")
}

func pgErrorToFari(e *PGError, sanitize bool) fariwire.DiagMsg {
	extra := make([]fariwire.DiagExtra, 0, len(e.Extra))
	for k, v := range e.Extra {
		extra = append(extra, fariwire.DiagExtra{
			Code: k,
			Val:  sanitizeStr(v, sanitize),
		})
	}
	return fariwire.DiagMsg{
		Severity:            sanitizeStr(e.Severity, sanitize),
		SeverityUnlocalized: sanitizeStr(e.SeverityUnlocalized, sanitize),
		Code:                sanitizeStr(e.Code, sanitize),
		Message:             sanitizeStr(e.Message, sanitize),
		Detail:              sanitizeStr(e.Detail, sanitize),
		Hint:                sanitizeStr(e.Hint, sanitize),
		Position:            e.Position,
		InternalPosition:    e.InternalPosition,
		InternalQuery:       sanitizeStr(e.InternalQuery, sanitize),
		WhereCtx:            sanitizeStr(e.Where, sanitize),
		SchemaName:          sanitizeStr(e.SchemaName, sanitize),
		TableName:           sanitizeStr(e.TableName, sanitize),
		ColumnName:          sanitizeStr(e.ColumnName, sanitize),
		DataTypeName:        sanitizeStr(e.DataTypeName, sanitize),
		ConstraintName:      sanitizeStr(e.ConstraintName, sanitize),
		FileName:            sanitizeStr(e.File, sanitize),
		Line:                e.Line,
		Routine:             sanitizeStr(e.Routine, sanitize),
		Extra:               extra,
	}
}

func fariToPGError(d fariwire.DiagMsg) *PGError {
	var extra map[byte]string
	if len(d.Extra) > 0 {
		extra = make(map[byte]string, len(d.Extra))
		for _, item := range d.Extra {
			extra[item.Code] = item.Val
		}
	}
	return &PGError{
		Severity:            d.Severity,
		SeverityUnlocalized: d.SeverityUnlocalized,
		Code:                d.Code,
		Message:             d.Message,
		Detail:              d.Detail,
		Hint:                d.Hint,
		Position:            d.Position,
		InternalPosition:    d.InternalPosition,
		InternalQuery:       d.InternalQuery,
		Where:               d.WhereCtx,
		SchemaName:          d.SchemaName,
		TableName:           d.TableName,
		ColumnName:          d.ColumnName,
		DataTypeName:        d.DataTypeName,
		ConstraintName:      d.ConstraintName,
		File:                d.FileName,
		Line:                d.Line,
		Routine:             d.Routine,
		Extra:               extra,
	}
}
