package oids

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"

	"github.com/WillBeebe/pgwire/oids/internal/farioids"
)

func nonNilCopy(b []byte) []byte {
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

func smallBytesArg(b []byte, format Format) ([]byte, error) {
	if !format.Valid() {
		return nil, fmt.Errorf("%w: %d", ErrInvalidFormat, format)
	}
	if len(b) <= 1024 {
		return b, nil
	}
	if format == FormatBinary {
		return nil, fmt.Errorf("%w: unexpected binary length %d", ErrInvalidLength, len(b))
	}
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) > 1024 {
		return nil, fmt.Errorf("%w: text input length %d exceeds 1024", ErrInvalidValue, len(trimmed))
	}
	return trimmed, nil
}

// --- Bool (16) ---

// EncodeBool encodes a PostgreSQL bool in text ("t"/"f") or binary (0x01/0x00) format.
func EncodeBool(v bool, format Format) ([]byte, error) {
	res := farioids.EncodeBool(v, int16(format))
	if err := fariErrToGo(res.Err, fmt.Sprintf("format=%d", format)); err != nil {
		return nil, err
	}
	return nonNilCopy(res.Val), nil
}

// DecodeBool decodes a PostgreSQL bool from text or binary format.
// Returns ErrNullValue if b is nil.
func DecodeBool(b []byte, format Format) (bool, error) {
	if b == nil {
		return false, ErrNullValue
	}
	arg, err := smallBytesArg(b, format)
	if err != nil {
		return false, err
	}
	res := farioids.DecodeBool(arg, int16(format))
	if err := fariErrToGo(res.Err, fmt.Sprintf("invalid bool %q", string(b))); err != nil {
		return false, err
	}
	return res.Val, nil
}

// --- Bytea (17) ---

// EncodeBytea encodes a PostgreSQL bytea value in text (\x lowercase hex) or
// raw binary format. A nil slice encodes as SQL NULL (nil, nil), whereas a
// non-nil empty slice ([]byte{}) encodes as non-null empty (\x or []byte{}).
func EncodeBytea(v []byte, format Format) ([]byte, error) {
	if !format.Valid() {
		return nil, fmt.Errorf("%w: %d", ErrInvalidFormat, format)
	}
	if v == nil {
		return nil, nil
	}
	if format == FormatBinary {
		return nonNilCopy(v), nil
	}
	res, err := farioids.TryEncodeByteaText(v)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOverflow, err)
	}
	if err := fariErrToGo(res.Err, "bytea text encode"); err != nil {
		return nil, err
	}
	return nonNilCopy(res.Val), nil
}

// DecodeBytea decodes a PostgreSQL bytea value from text (\x hex or PG escape
// format) or raw binary format. Returns ErrNullValue when b is nil.
func DecodeBytea(b []byte, format Format) ([]byte, error) {
	if b == nil {
		return nil, ErrNullValue
	}
	if !format.Valid() {
		return nil, fmt.Errorf("%w: %d", ErrInvalidFormat, format)
	}
	if format == FormatBinary {
		return nonNilCopy(b), nil
	}
	res, err := farioids.TryDecodeBytea(b, int16(format))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidLength, err)
	}
	if err := fariErrToGo(res.Err, "bytea decode"); err != nil {
		return nil, err
	}
	return nonNilCopy(res.Val), nil
}

// DecodeByteaHex decodes PostgreSQL \x hex-encoded bytea text (requiring the \x prefix).
func DecodeByteaHex(b []byte) ([]byte, error) {
	if b == nil {
		return nil, ErrNullValue
	}
	res, err := farioids.TryDecodeByteaHex(b)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidLength, err)
	}
	if err := fariErrToGo(res.Err, "bytea hex decode"); err != nil {
		return nil, err
	}
	return nonNilCopy(res.Val), nil
}

// --- Int8 (20) ---

// EncodeInt8 encodes a PostgreSQL int8 (int64) in text or 8-byte big-endian binary format.
func EncodeInt8(v int64, format Format) ([]byte, error) {
	res := farioids.EncodeSignedInt(v, 8, int16(format))
	if err := fariErrToGo(res.Err, fmt.Sprintf("format=%d", format)); err != nil {
		return nil, err
	}
	return nonNilCopy(res.Val), nil
}

// DecodeInt8 decodes a PostgreSQL int8 (int64) from text or 8-byte big-endian binary format.
func DecodeInt8(b []byte, format Format) (int64, error) {
	if b == nil {
		return 0, ErrNullValue
	}
	arg, err := smallBytesArg(b, format)
	if err != nil {
		return 0, err
	}
	res := farioids.DecodeInt8(arg, int16(format))
	if err := fariErrToGo(res.Err, fmt.Sprintf("int8 %q", string(b))); err != nil {
		return 0, err
	}
	return res.Val, nil
}

// --- Int2 (21) ---

// EncodeInt2 encodes a PostgreSQL int2 (int16) in text or 2-byte big-endian binary format.
func EncodeInt2(v int16, format Format) ([]byte, error) {
	res := farioids.EncodeSignedInt(int64(v), 2, int16(format))
	if err := fariErrToGo(res.Err, fmt.Sprintf("format=%d", format)); err != nil {
		return nil, err
	}
	return nonNilCopy(res.Val), nil
}

// DecodeInt2 decodes a PostgreSQL int2 (int16) from text or 2-byte big-endian binary format.
func DecodeInt2(b []byte, format Format) (int16, error) {
	if b == nil {
		return 0, ErrNullValue
	}
	arg, err := smallBytesArg(b, format)
	if err != nil {
		return 0, err
	}
	res := farioids.DecodeInt2(arg, int16(format))
	if err := fariErrToGo(res.Err, fmt.Sprintf("int2 %q", string(b))); err != nil {
		return 0, err
	}
	return int16(res.Val), nil
}

// --- Int4 (23) ---

// EncodeInt4 encodes a PostgreSQL int4 (int32) in text or 4-byte big-endian binary format.
func EncodeInt4(v int32, format Format) ([]byte, error) {
	res := farioids.EncodeSignedInt(int64(v), 4, int16(format))
	if err := fariErrToGo(res.Err, fmt.Sprintf("format=%d", format)); err != nil {
		return nil, err
	}
	return nonNilCopy(res.Val), nil
}

// DecodeInt4 decodes a PostgreSQL int4 (int32) from text or 4-byte big-endian binary format.
func DecodeInt4(b []byte, format Format) (int32, error) {
	if b == nil {
		return 0, ErrNullValue
	}
	arg, err := smallBytesArg(b, format)
	if err != nil {
		return 0, err
	}
	res := farioids.DecodeInt4(arg, int16(format))
	if err := fariErrToGo(res.Err, fmt.Sprintf("int4 %q", string(b))); err != nil {
		return 0, err
	}
	return int32(res.Val), nil
}

// --- Text (25) and Varchar (1043) ---

// EncodeText encodes a PostgreSQL text string in text or binary format,
// returning a non-nil empty slice for "".
func EncodeText(v string, format Format) ([]byte, error) {
	if !farioids.IsValidFormat(int16(format)) {
		return nil, fmt.Errorf("%w: %d", ErrInvalidFormat, format)
	}
	out := make([]byte, len(v))
	copy(out, v)
	return out, nil
}

// DecodeText decodes a PostgreSQL text string from text or binary format.
// Returns ErrNullValue when b is nil; returns "", nil for an empty non-nil slice.
func DecodeText(b []byte, format Format) (string, error) {
	if b == nil {
		return "", ErrNullValue
	}
	if !farioids.IsValidFormat(int16(format)) {
		return "", fmt.Errorf("%w: %d", ErrInvalidFormat, format)
	}
	return string(b), nil
}

// EncodeVarchar encodes a PostgreSQL varchar string in text or binary format.
func EncodeVarchar(v string, format Format) ([]byte, error) {
	return EncodeText(v, format)
}

// DecodeVarchar decodes a PostgreSQL varchar string from text or binary format.
func DecodeVarchar(b []byte, format Format) (string, error) {
	return DecodeText(b, format)
}

// --- Oid (26) ---

// EncodeOid encodes a PostgreSQL oid (uint32) in text or 4-byte big-endian binary format.
func EncodeOid(v OID, format Format) ([]byte, error) {
	res := farioids.EncodeOidVal(uint32(v), int16(format))
	if err := fariErrToGo(res.Err, fmt.Sprintf("format=%d", format)); err != nil {
		return nil, err
	}
	return nonNilCopy(res.Val), nil
}

// DecodeOid decodes a PostgreSQL oid (uint32) from text or 4-byte big-endian binary format.
func DecodeOid(b []byte, format Format) (OID, error) {
	if b == nil {
		return 0, ErrNullValue
	}
	arg, err := smallBytesArg(b, format)
	if err != nil {
		return 0, err
	}
	res := farioids.DecodeOidVal(arg, int16(format))
	if err := fariErrToGo(res.Err, fmt.Sprintf("oid %q", string(b))); err != nil {
		return 0, err
	}
	return OID(res.Val), nil
}

// --- Float4 (700) and Float8 (701) ---

func encodeFloatText(f float64, bitSize int) []byte {
	if sp := farioids.FormatFloatSpecial(math.IsNaN(f), math.IsInf(f, 1), math.IsInf(f, -1)); sp.Some {
		return []byte(sp.Val)
	}
	return strconv.AppendFloat(make([]byte, 0, 24), f, 'g', -1, bitSize)
}

func parseFloatText(b []byte, bitSize int) (float64, error) {
	arg, err := smallBytesArg(b, FormatText)
	if err != nil {
		return 0, err
	}
	cls := farioids.ClassifyFloatText(arg)
	if err := fariErrToGo(cls.Err, fmt.Sprintf("float%d", bitSize)); err != nil {
		return 0, err
	}
	switch {
	case cls.IsNan:
		return math.NaN(), nil
	case cls.IsPosInf:
		return math.Inf(1), nil
	case cls.IsNegInf:
		return math.Inf(-1), nil
	}
	f, err := strconv.ParseFloat(cls.Trimmed, bitSize)
	if err != nil {
		if errors.Is(err, strconv.ErrRange) {
			return 0, fmt.Errorf("%w: float%d %q out of range", ErrOverflow, bitSize, cls.Trimmed)
		}
		return 0, fmt.Errorf("%w: invalid float%d %q", ErrInvalidValue, bitSize, cls.Trimmed)
	}
	return f, nil
}

// EncodeFloat4 encodes a PostgreSQL float4 (float32) in text or 4-byte IEEE-754 binary format.
func EncodeFloat4(v float32, format Format) ([]byte, error) {
	if !farioids.IsValidFormat(int16(format)) {
		return nil, fmt.Errorf("%w: %d", ErrInvalidFormat, format)
	}
	if format == FormatText {
		return encodeFloatText(float64(v), 32), nil
	}
	out := make([]byte, 4)
	binary.BigEndian.PutUint32(out, math.Float32bits(v))
	return out, nil
}

// DecodeFloat4 decodes a PostgreSQL float4 (float32) from text or 4-byte IEEE-754 binary format.
func DecodeFloat4(b []byte, format Format) (float32, error) {
	if b == nil {
		return 0, ErrNullValue
	}
	if !farioids.IsValidFormat(int16(format)) {
		return 0, fmt.Errorf("%w: %d", ErrInvalidFormat, format)
	}
	if format == FormatText {
		f, err := parseFloatText(b, 32)
		if err != nil {
			return 0, err
		}
		return float32(f), nil
	}
	if len(b) != 4 {
		return 0, fmt.Errorf("%w: float4 requires 4 bytes, got %d", ErrInvalidLength, len(b))
	}
	return math.Float32frombits(binary.BigEndian.Uint32(b)), nil
}

// EncodeFloat8 encodes a PostgreSQL float8 (float64) in text or 8-byte IEEE-754 binary format.
func EncodeFloat8(v float64, format Format) ([]byte, error) {
	if !farioids.IsValidFormat(int16(format)) {
		return nil, fmt.Errorf("%w: %d", ErrInvalidFormat, format)
	}
	if format == FormatText {
		return encodeFloatText(v, 64), nil
	}
	out := make([]byte, 8)
	binary.BigEndian.PutUint64(out, math.Float64bits(v))
	return out, nil
}

// DecodeFloat8 decodes a PostgreSQL float8 (float64) from text or 8-byte IEEE-754 binary format.
func DecodeFloat8(b []byte, format Format) (float64, error) {
	if b == nil {
		return 0, ErrNullValue
	}
	if !farioids.IsValidFormat(int16(format)) {
		return 0, fmt.Errorf("%w: %d", ErrInvalidFormat, format)
	}
	if format == FormatText {
		return parseFloatText(b, 64)
	}
	if len(b) != 8 {
		return 0, fmt.Errorf("%w: float8 requires 8 bytes, got %d", ErrInvalidLength, len(b))
	}
	return math.Float64frombits(binary.BigEndian.Uint64(b)), nil
}

// --- Timestamp (1114) and Timestamptz (1184) ---

func timeComponentsUTC(t time.Time) (int64, int64, int64, int64, int64, int64, int64) {
	return int64(t.Year()), int64(t.Month()), int64(t.Day()), int64(t.Hour()), int64(t.Minute()), int64(t.Second()), int64(t.Nanosecond() / 1000)
}

func wallClockUTC(t time.Time) time.Time {
	return time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), time.UTC)
}

func encodeTimeBinary(t time.Time) ([]byte, error) {
	res := farioids.UnixToPgMicros(t.Unix(), int32(t.Nanosecond()))
	if err := fariErrToGo(res.Err, fmt.Sprintf("timestamp %s", t.Format(time.RFC3339))); err != nil {
		return nil, err
	}
	return EncodeInt8(res.Val, FormatBinary)
}

func decodeTimeBinary(b []byte) (time.Time, error) {
	micros, err := DecodeInt8(b, FormatBinary)
	if err != nil {
		return time.Time{}, err
	}
	sp := farioids.PgMicrosToUnix(micros)
	if err := fariErrToGo(sp.Err, "timestamp binary"); err != nil {
		return time.Time{}, err
	}
	return time.Unix(sp.UnixSec, int64(sp.Nsec)).UTC(), nil
}

func decodeTimeText(b []byte, allowDateOnly, asWallClock bool) (time.Time, error) {
	arg, err := smallBytesArg(b, FormatText)
	if err != nil {
		return time.Time{}, err
	}
	sp := farioids.ParseTimestampText(arg, allowDateOnly, asWallClock)
	if err := fariErrToGo(sp.Err, fmt.Sprintf("invalid timestamp %q", string(b))); err != nil {
		return time.Time{}, err
	}
	return time.Unix(sp.UnixSec, int64(sp.Nsec)).UTC(), nil
}

// EncodeTimestamp encodes a PostgreSQL timestamp (without time zone, OID 1114)
// using t's wall-clock components in text ("2006-01-02 15:04:05.999999") or
// 8-byte big-endian microseconds since 2000-01-01 00:00:00.
func EncodeTimestamp(t time.Time, format Format) ([]byte, error) {
	wt := wallClockUTC(t).Truncate(time.Microsecond)
	switch format {
	case FormatText:
		y, m, d, h, min, s, us := timeComponentsUTC(wt)
		res, err := farioids.TryFormatTimestampText(y, m, d, h, min, s, us, false)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidValue, err)
		}
		if !res.Ok {
			return nil, fariErrToGo(res.Err, "timestamp text encode")
		}
		return []byte(res.Val), nil
	case FormatBinary:
		return encodeTimeBinary(wt)
	default:
		return nil, fmt.Errorf("%w: %d", ErrInvalidFormat, format)
	}
}

// DecodeTimestamp decodes a PostgreSQL timestamp (OID 1114) in UTC wall-clock form.
func DecodeTimestamp(b []byte, format Format) (time.Time, error) {
	if b == nil {
		return time.Time{}, ErrNullValue
	}
	switch format {
	case FormatText:
		return decodeTimeText(b, true, true)
	case FormatBinary:
		if len(b) != 8 {
			return time.Time{}, fmt.Errorf("%w: timestamp requires 8 bytes, got %d", ErrInvalidLength, len(b))
		}
		return decodeTimeBinary(b)
	default:
		return time.Time{}, fmt.Errorf("%w: %d", ErrInvalidFormat, format)
	}
}

// EncodeTimestamptz encodes a PostgreSQL timestamptz (with time zone, OID 1184)
// as a UTC instant in text ("2006-01-02 15:04:05.999999-07:00") or 8-byte
// big-endian microseconds since 2000-01-01 00:00:00 UTC.
func EncodeTimestamptz(t time.Time, format Format) ([]byte, error) {
	ut := t.UTC().Truncate(time.Microsecond)
	switch format {
	case FormatText:
		y, m, d, h, min, s, us := timeComponentsUTC(ut)
		res, err := farioids.TryFormatTimestampText(y, m, d, h, min, s, us, true)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidValue, err)
		}
		if !res.Ok {
			return nil, fariErrToGo(res.Err, "timestamptz text encode")
		}
		return []byte(res.Val), nil
	case FormatBinary:
		return encodeTimeBinary(ut)
	default:
		return nil, fmt.Errorf("%w: %d", ErrInvalidFormat, format)
	}
}

// DecodeTimestamptz decodes a PostgreSQL timestamptz (OID 1184) normalized to UTC.
func DecodeTimestamptz(b []byte, format Format) (time.Time, error) {
	if b == nil {
		return time.Time{}, ErrNullValue
	}
	switch format {
	case FormatText:
		return decodeTimeText(b, false, false)
	case FormatBinary:
		if len(b) != 8 {
			return time.Time{}, fmt.Errorf("%w: timestamptz requires 8 bytes, got %d", ErrInvalidLength, len(b))
		}
		return decodeTimeBinary(b)
	default:
		return time.Time{}, fmt.Errorf("%w: %d", ErrInvalidFormat, format)
	}
}

// --- UUID (2950) ---

// EncodeUUID encodes a 16-byte UUID in canonical lowercase hyphenated text
// format (36 bytes) or raw 16-byte binary format.
func EncodeUUID(u [16]byte, format Format) ([]byte, error) {
	switch format {
	case FormatText:
		return []byte(farioids.EncodeUuidText(u[:])), nil
	case FormatBinary:
		return nonNilCopy(u[:]), nil
	default:
		return nil, fmt.Errorf("%w: %d", ErrInvalidFormat, format)
	}
}

// DecodeUUID decodes a UUID from PostgreSQL text format (canonical 8-4-4-4-12,
// braced {...}, or 32-hex) or 16-byte binary format.
func DecodeUUID(b []byte, format Format) ([16]byte, error) {
	var out [16]byte
	if b == nil {
		return out, ErrNullValue
	}
	switch format {
	case FormatText:
		arg, err := smallBytesArg(b, FormatText)
		if err != nil {
			return out, err
		}
		res := farioids.DecodeUuidText(arg)
		if err := fariErrToGo(res.Err, fmt.Sprintf("uuid %q", string(b))); err != nil {
			return out, err
		}
		copy(out[:], res.Val)
		return out, nil
	case FormatBinary:
		if len(b) != 16 {
			return out, fmt.Errorf("%w: uuid requires 16 bytes, got %d", ErrInvalidLength, len(b))
		}
		copy(out[:], b)
		return out, nil
	default:
		return out, fmt.Errorf("%w: %d", ErrInvalidFormat, format)
	}
}
