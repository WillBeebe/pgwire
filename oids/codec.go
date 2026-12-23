package oids

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

const (
	pgEpochUnix    int64 = 946684800 // 2000-01-01 00:00:00 UTC
	maxSecForMicro       = math.MaxInt64 / 1_000_000
	minSecForMicro       = math.MinInt64 / 1_000_000
)

// --- Bool (16) ---

// EncodeBool encodes a PostgreSQL bool in text ("t"/"f") or binary (0x01/0x00) format.
func EncodeBool(v bool, format Format) ([]byte, error) {
	switch format {
	case FormatText:
		if v {
			return []byte("t"), nil
		}
		return []byte("f"), nil
	case FormatBinary:
		if v {
			return []byte{1}, nil
		}
		return []byte{0}, nil
	default:
		return nil, fmt.Errorf("%w: %d", ErrInvalidFormat, format)
	}
}

// DecodeBool decodes a PostgreSQL bool from text or binary format.
// Returns ErrNullValue if b is nil.
func DecodeBool(b []byte, format Format) (bool, error) {
	if b == nil {
		return false, ErrNullValue
	}
	switch format {
	case FormatText:
		s := strings.ToLower(strings.TrimSpace(string(b)))
		switch s {
		case "t", "true", "y", "yes", "on", "1":
			return true, nil
		case "f", "false", "n", "no", "off", "0":
			return false, nil
		default:
			return false, fmt.Errorf("%w: invalid bool %q", ErrInvalidValue, string(b))
		}
	case FormatBinary:
		if len(b) != 1 {
			return false, fmt.Errorf("%w: bool requires 1 byte, got %d", ErrInvalidLength, len(b))
		}
		switch b[0] {
		case 0:
			return false, nil
		case 1:
			return true, nil
		default:
			return false, fmt.Errorf("%w: invalid binary bool byte 0x%02x", ErrInvalidValue, b[0])
		}
	default:
		return false, fmt.Errorf("%w: %d", ErrInvalidFormat, format)
	}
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
	switch format {
	case FormatText:
		out := make([]byte, 2+hex.EncodedLen(len(v)))
		out[0] = '\\'
		out[1] = 'x'
		hex.Encode(out[2:], v)
		return out, nil
	case FormatBinary:
		out := make([]byte, len(v))
		copy(out, v)
		return out, nil
	default:
		return nil, fmt.Errorf("%w: %d", ErrInvalidFormat, format)
	}
}

// DecodeBytea decodes a PostgreSQL bytea value from text (\x hex or PG escape
// format) or raw binary format. Returns ErrNullValue when b is nil.
func DecodeBytea(b []byte, format Format) ([]byte, error) {
	if b == nil {
		return nil, ErrNullValue
	}
	switch format {
	case FormatText:
		if len(b) >= 2 && b[0] == '\\' && b[1] == 'x' {
			return DecodeByteaHex(b)
		}
		return decodeByteaEscape(b)
	case FormatBinary:
		out := make([]byte, len(b))
		copy(out, b)
		return out, nil
	default:
		return nil, fmt.Errorf("%w: %d", ErrInvalidFormat, format)
	}
}

// DecodeByteaHex decodes PostgreSQL \x hex-encoded bytea text (requiring the \x prefix).
func DecodeByteaHex(b []byte) ([]byte, error) {
	if b == nil {
		return nil, ErrNullValue
	}
	if len(b) < 2 || b[0] != '\\' || b[1] != 'x' {
		return nil, fmt.Errorf("%w: bytea hex must start with \\x", ErrInvalidValue)
	}
	src := b[2:]
	if len(src)%2 != 0 {
		return nil, fmt.Errorf("%w: odd hex digit count %d", ErrInvalidLength, len(src))
	}
	out := make([]byte, hex.DecodedLen(len(src)))
	if _, err := hex.Decode(out, src); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidValue, err)
	}
	return out, nil
}

func decodeByteaEscape(b []byte) ([]byte, error) {
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); {
		if b[i] != '\\' {
			out = append(out, b[i])
			i++
			continue
		}
		if i+1 >= len(b) {
			return nil, fmt.Errorf("%w: dangling backslash in bytea", ErrInvalidValue)
		}
		if b[i+1] == '\\' {
			out = append(out, '\\')
			i += 2
			continue
		}
		if i+3 < len(b) && isOctalDigit(b[i+1]) && isOctalDigit(b[i+2]) && isOctalDigit(b[i+3]) {
			v := (int(b[i+1]-'0') << 6) | (int(b[i+2]-'0') << 3) | int(b[i+3]-'0')
			if v > 255 {
				return nil, fmt.Errorf("%w: bytea octal escape \\%s exceeds 255", ErrOverflow, string(b[i+1:i+4]))
			}
			out = append(out, byte(v))
			i += 4
			continue
		}
		return nil, fmt.Errorf("%w: invalid escape sequence in bytea", ErrInvalidValue)
	}
	return out, nil
}

func isOctalDigit(c byte) bool {
	return c >= '0' && c <= '7'
}

// --- Integer helpers ---

func parseSignedInt(b []byte, bitSize int) (int64, error) {
	s := strings.TrimSpace(string(b))
	if s == "" {
		return 0, fmt.Errorf("%w: empty integer", ErrInvalidValue)
	}
	n, err := strconv.ParseInt(s, 10, bitSize)
	if err != nil {
		if errors.Is(err, strconv.ErrRange) {
			return 0, fmt.Errorf("%w: int%d %q out of range", ErrOverflow, bitSize, s)
		}
		return 0, fmt.Errorf("%w: invalid int%d %q", ErrInvalidValue, bitSize, s)
	}
	return n, nil
}

// --- Int8 (20) ---

// EncodeInt8 encodes a PostgreSQL int8 (int64) in text or 8-byte big-endian binary format.
func EncodeInt8(v int64, format Format) ([]byte, error) {
	switch format {
	case FormatText:
		return strconv.AppendInt(make([]byte, 0, 20), v, 10), nil
	case FormatBinary:
		out := make([]byte, 8)
		binary.BigEndian.PutUint64(out, uint64(v))
		return out, nil
	default:
		return nil, fmt.Errorf("%w: %d", ErrInvalidFormat, format)
	}
}

// DecodeInt8 decodes a PostgreSQL int8 (int64) from text or 8-byte big-endian binary format.
func DecodeInt8(b []byte, format Format) (int64, error) {
	if b == nil {
		return 0, ErrNullValue
	}
	switch format {
	case FormatText:
		return parseSignedInt(b, 64)
	case FormatBinary:
		if len(b) != 8 {
			return 0, fmt.Errorf("%w: int8 requires 8 bytes, got %d", ErrInvalidLength, len(b))
		}
		return int64(binary.BigEndian.Uint64(b)), nil
	default:
		return 0, fmt.Errorf("%w: %d", ErrInvalidFormat, format)
	}
}

// --- Int2 (21) ---

// EncodeInt2 encodes a PostgreSQL int2 (int16) in text or 2-byte big-endian binary format.
func EncodeInt2(v int16, format Format) ([]byte, error) {
	switch format {
	case FormatText:
		return strconv.AppendInt(make([]byte, 0, 6), int64(v), 10), nil
	case FormatBinary:
		out := make([]byte, 2)
		binary.BigEndian.PutUint16(out, uint16(v))
		return out, nil
	default:
		return nil, fmt.Errorf("%w: %d", ErrInvalidFormat, format)
	}
}

// DecodeInt2 decodes a PostgreSQL int2 (int16) from text or 2-byte big-endian binary format.
func DecodeInt2(b []byte, format Format) (int16, error) {
	if b == nil {
		return 0, ErrNullValue
	}
	switch format {
	case FormatText:
		n, err := parseSignedInt(b, 16)
		if err != nil {
			return 0, err
		}
		return int16(n), nil
	case FormatBinary:
		if len(b) != 2 {
			return 0, fmt.Errorf("%w: int2 requires 2 bytes, got %d", ErrInvalidLength, len(b))
		}
		return int16(binary.BigEndian.Uint16(b)), nil
	default:
		return 0, fmt.Errorf("%w: %d", ErrInvalidFormat, format)
	}
}

// --- Int4 (23) ---

// EncodeInt4 encodes a PostgreSQL int4 (int32) in text or 4-byte big-endian binary format.
func EncodeInt4(v int32, format Format) ([]byte, error) {
	switch format {
	case FormatText:
		return strconv.AppendInt(make([]byte, 0, 11), int64(v), 10), nil
	case FormatBinary:
		out := make([]byte, 4)
		binary.BigEndian.PutUint32(out, uint32(v))
		return out, nil
	default:
		return nil, fmt.Errorf("%w: %d", ErrInvalidFormat, format)
	}
}

// DecodeInt4 decodes a PostgreSQL int4 (int32) from text or 4-byte big-endian binary format.
func DecodeInt4(b []byte, format Format) (int32, error) {
	if b == nil {
		return 0, ErrNullValue
	}
	switch format {
	case FormatText:
		n, err := parseSignedInt(b, 32)
		if err != nil {
			return 0, err
		}
		return int32(n), nil
	case FormatBinary:
		if len(b) != 4 {
			return 0, fmt.Errorf("%w: int4 requires 4 bytes, got %d", ErrInvalidLength, len(b))
		}
		return int32(binary.BigEndian.Uint32(b)), nil
	default:
		return 0, fmt.Errorf("%w: %d", ErrInvalidFormat, format)
	}
}

// --- Text (25) and Varchar (1043) ---

// EncodeText encodes a PostgreSQL text string in text or binary format,
// returning a non-nil empty slice for "".
func EncodeText(v string, format Format) ([]byte, error) {
	if !format.Valid() {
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
	if !format.Valid() {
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
	switch format {
	case FormatText:
		return strconv.AppendUint(make([]byte, 0, 10), uint64(v), 10), nil
	case FormatBinary:
		out := make([]byte, 4)
		binary.BigEndian.PutUint32(out, uint32(v))
		return out, nil
	default:
		return nil, fmt.Errorf("%w: %d", ErrInvalidFormat, format)
	}
}

// DecodeOid decodes a PostgreSQL oid (uint32) from text or 4-byte big-endian binary format.
func DecodeOid(b []byte, format Format) (OID, error) {
	if b == nil {
		return 0, ErrNullValue
	}
	switch format {
	case FormatText:
		s := strings.TrimSpace(string(b))
		if s == "" {
			return 0, fmt.Errorf("%w: empty oid", ErrInvalidValue)
		}
		n, err := strconv.ParseUint(s, 10, 32)
		if err != nil {
			if errors.Is(err, strconv.ErrRange) {
				return 0, fmt.Errorf("%w: oid %q out of uint32 range", ErrOverflow, s)
			}
			return 0, fmt.Errorf("%w: invalid oid %q", ErrInvalidValue, s)
		}
		return OID(n), nil
	case FormatBinary:
		if len(b) != 4 {
			return 0, fmt.Errorf("%w: oid requires 4 bytes, got %d", ErrInvalidLength, len(b))
		}
		return OID(binary.BigEndian.Uint32(b)), nil
	default:
		return 0, fmt.Errorf("%w: %d", ErrInvalidFormat, format)
	}
}

// --- Float4 (700) and Float8 (701) ---

func encodeFloatText(f float64, bitSize int) []byte {
	switch {
	case math.IsNaN(f):
		return []byte("NaN")
	case math.IsInf(f, 1):
		return []byte("Infinity")
	case math.IsInf(f, -1):
		return []byte("-Infinity")
	default:
		return strconv.AppendFloat(make([]byte, 0, 24), f, 'g', -1, bitSize)
	}
}

func parseFloatText(b []byte, bitSize int) (float64, error) {
	s := strings.TrimSpace(string(b))
	if s == "" {
		return 0, fmt.Errorf("%w: empty float%d", ErrInvalidValue, bitSize)
	}
	f, err := strconv.ParseFloat(s, bitSize)
	if err != nil {
		if errors.Is(err, strconv.ErrRange) {
			return 0, fmt.Errorf("%w: float%d %q out of range", ErrOverflow, bitSize, s)
		}
		return 0, fmt.Errorf("%w: invalid float%d %q", ErrInvalidValue, bitSize, s)
	}
	return f, nil
}

// EncodeFloat4 encodes a PostgreSQL float4 (float32) in text or 4-byte IEEE-754 binary format.
func EncodeFloat4(v float32, format Format) ([]byte, error) {
	switch format {
	case FormatText:
		return encodeFloatText(float64(v), 32), nil
	case FormatBinary:
		out := make([]byte, 4)
		binary.BigEndian.PutUint32(out, math.Float32bits(v))
		return out, nil
	default:
		return nil, fmt.Errorf("%w: %d", ErrInvalidFormat, format)
	}
}

// DecodeFloat4 decodes a PostgreSQL float4 (float32) from text or 4-byte IEEE-754 binary format.
func DecodeFloat4(b []byte, format Format) (float32, error) {
	if b == nil {
		return 0, ErrNullValue
	}
	switch format {
	case FormatText:
		f, err := parseFloatText(b, 32)
		if err != nil {
			return 0, err
		}
		return float32(f), nil
	case FormatBinary:
		if len(b) != 4 {
			return 0, fmt.Errorf("%w: float4 requires 4 bytes, got %d", ErrInvalidLength, len(b))
		}
		return math.Float32frombits(binary.BigEndian.Uint32(b)), nil
	default:
		return 0, fmt.Errorf("%w: %d", ErrInvalidFormat, format)
	}
}

// EncodeFloat8 encodes a PostgreSQL float8 (float64) in text or 8-byte IEEE-754 binary format.
func EncodeFloat8(v float64, format Format) ([]byte, error) {
	switch format {
	case FormatText:
		return encodeFloatText(v, 64), nil
	case FormatBinary:
		out := make([]byte, 8)
		binary.BigEndian.PutUint64(out, math.Float64bits(v))
		return out, nil
	default:
		return nil, fmt.Errorf("%w: %d", ErrInvalidFormat, format)
	}
}

// DecodeFloat8 decodes a PostgreSQL float8 (float64) from text or 8-byte IEEE-754 binary format.
func DecodeFloat8(b []byte, format Format) (float64, error) {
	if b == nil {
		return 0, ErrNullValue
	}
	switch format {
	case FormatText:
		return parseFloatText(b, 64)
	case FormatBinary:
		if len(b) != 8 {
			return 0, fmt.Errorf("%w: float8 requires 8 bytes, got %d", ErrInvalidLength, len(b))
		}
		return math.Float64frombits(binary.BigEndian.Uint64(b)), nil
	default:
		return 0, fmt.Errorf("%w: %d", ErrInvalidFormat, format)
	}
}

// --- Timestamp (1114) and Timestamptz (1184) ---

var timestampLayouts = []string{
	"2006-01-02 15:04:05.999999999",
	"2006-01-02T15:04:05.999999999",
	"2006-01-02 15:04:05.999999999Z07:00",
	"2006-01-02 15:04:05.999999999-07:00",
	"2006-01-02 15:04:05.999999999-0700",
	"2006-01-02 15:04:05.999999999-07",
	time.RFC3339Nano,
	"2006-01-02",
}

var timestamptzLayouts = []string{
	"2006-01-02 15:04:05.999999999-07:00",
	"2006-01-02 15:04:05.999999999-0700",
	"2006-01-02 15:04:05.999999999-07",
	"2006-01-02 15:04:05.999999999Z07:00",
	"2006-01-02 15:04:05.999999999-07:00:00",
	time.RFC3339Nano,
	"2006-01-02 15:04:05.999999999",
	"2006-01-02T15:04:05.999999999",
}

func wallClockUTC(t time.Time) time.Time {
	return time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), time.UTC)
}

func timeToPGMicros(t time.Time) (int64, error) {
	unixSec := t.Unix()
	if unixSec < minSecForMicro+pgEpochUnix || unixSec > maxSecForMicro+pgEpochUnix {
		return 0, fmt.Errorf("%w: timestamp %s out of PostgreSQL int64 microsecond range", ErrOverflow, t.Format(time.RFC3339))
	}
	sec := unixSec - pgEpochUnix
	usecPart := int64(t.Nanosecond() / 1000)
	base := sec * 1_000_000
	// Reserve math.MaxInt64 for PostgreSQL +infinity sentinel.
	if sec >= 0 && usecPart >= math.MaxInt64-base {
		return 0, fmt.Errorf("%w: timestamp %s overflows int64 microseconds", ErrOverflow, t.Format(time.RFC3339))
	}
	return base + usecPart, nil
}

func pgMicrosToTime(micros int64) (time.Time, error) {
	if micros == math.MaxInt64 || micros == math.MinInt64 {
		return time.Time{}, fmt.Errorf("%w: non-finite PostgreSQL timestamp infinity sentinel", ErrOverflow)
	}
	sec := micros / 1_000_000
	rem := micros % 1_000_000
	if rem < 0 {
		sec--
		rem += 1_000_000
	}
	return time.Unix(pgEpochUnix+sec, rem*1000).UTC(), nil
}

func parseTimeLayouts(b []byte, layouts []string, asWallClock bool) (time.Time, error) {
	s := strings.TrimSpace(string(b))
	if s == "" {
		return time.Time{}, fmt.Errorf("%w: empty timestamp", ErrInvalidValue)
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			if asWallClock {
				return wallClockUTC(t), nil
			}
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("%w: invalid timestamp %q", ErrInvalidValue, s)
}

// EncodeTimestamp encodes a PostgreSQL timestamp (without time zone, OID 1114)
// using t's wall-clock components in text ("2006-01-02 15:04:05.999999") or
// 8-byte big-endian microseconds since 2000-01-01 00:00:00.
func EncodeTimestamp(t time.Time, format Format) ([]byte, error) {
	wt := wallClockUTC(t).Truncate(time.Microsecond)
	switch format {
	case FormatText:
		return []byte(wt.Format("2006-01-02 15:04:05.999999")), nil
	case FormatBinary:
		micros, err := timeToPGMicros(wt)
		if err != nil {
			return nil, err
		}
		out := make([]byte, 8)
		binary.BigEndian.PutUint64(out, uint64(micros))
		return out, nil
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
		return parseTimeLayouts(b, timestampLayouts, true)
	case FormatBinary:
		if len(b) != 8 {
			return time.Time{}, fmt.Errorf("%w: timestamp requires 8 bytes, got %d", ErrInvalidLength, len(b))
		}
		micros := int64(binary.BigEndian.Uint64(b))
		return pgMicrosToTime(micros)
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
		return []byte(ut.Format("2006-01-02 15:04:05.999999-07:00")), nil
	case FormatBinary:
		micros, err := timeToPGMicros(ut)
		if err != nil {
			return nil, err
		}
		out := make([]byte, 8)
		binary.BigEndian.PutUint64(out, uint64(micros))
		return out, nil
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
		return parseTimeLayouts(b, timestamptzLayouts, false)
	case FormatBinary:
		if len(b) != 8 {
			return time.Time{}, fmt.Errorf("%w: timestamptz requires 8 bytes, got %d", ErrInvalidLength, len(b))
		}
		micros := int64(binary.BigEndian.Uint64(b))
		return pgMicrosToTime(micros)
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
		out := make([]byte, 36)
		hex.Encode(out[0:8], u[0:4])
		out[8] = '-'
		hex.Encode(out[9:13], u[4:6])
		out[13] = '-'
		hex.Encode(out[14:18], u[6:8])
		out[18] = '-'
		hex.Encode(out[19:23], u[8:10])
		out[23] = '-'
		hex.Encode(out[24:36], u[10:16])
		return out, nil
	case FormatBinary:
		out := make([]byte, 16)
		copy(out, u[:])
		return out, nil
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
		return parseUUIDText(string(b))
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

func parseUUIDText(s string) ([16]byte, error) {
	var out [16]byte
	trimmed := strings.TrimSpace(s)
	if len(trimmed) >= 2 && trimmed[0] == '{' && trimmed[len(trimmed)-1] == '}' {
		trimmed = trimmed[1 : len(trimmed)-1]
	}
	switch len(trimmed) {
	case 32:
		if _, err := hex.Decode(out[:], []byte(trimmed)); err != nil {
			return out, fmt.Errorf("%w: invalid uuid hex %q", ErrInvalidValue, s)
		}
		return out, nil
	case 36:
		if trimmed[8] != '-' || trimmed[13] != '-' || trimmed[18] != '-' || trimmed[23] != '-' {
			return out, fmt.Errorf("%w: invalid uuid hyphen placement %q", ErrInvalidValue, s)
		}
		var raw [32]byte
		copy(raw[0:8], trimmed[0:8])
		copy(raw[8:12], trimmed[9:13])
		copy(raw[12:16], trimmed[14:18])
		copy(raw[16:20], trimmed[19:23])
		copy(raw[20:32], trimmed[24:36])
		if _, err := hex.Decode(out[:], raw[:]); err != nil {
			return out, fmt.Errorf("%w: invalid uuid hex %q", ErrInvalidValue, s)
		}
		return out, nil
	default:
		return out, fmt.Errorf("%w: invalid uuid length in %q", ErrInvalidLength, s)
	}
}
