package oids

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/WillBeebe/pgwire/oids/internal/farioids"
)

// Sentinel errors returned by PostgreSQL OID codecs.
var (
	ErrNullValue     = errors.New("oids: sql null value")
	ErrUnknownOID    = errors.New("oids: unknown oid")
	ErrInvalidFormat = errors.New("oids: invalid wire format")
	ErrInvalidLength = errors.New("oids: invalid binary length")
	ErrInvalidValue  = errors.New("oids: invalid value encoding")
	ErrOverflow      = errors.New("oids: numeric or range overflow")
	ErrTypeMismatch  = errors.New("oids: incompatible Go value type")
)

// WireValue represents an encoded PostgreSQL parameter or column payload.
// IsNull=true represents SQL NULL (wire length -1 and Raw=nil), which is
// strictly distinct from a non-null empty payload (IsNull=false, Raw=[]byte{}).
type WireValue struct {
	Format Format
	Raw    []byte
	IsNull bool
}

// NullWire constructs a WireValue representing SQL NULL in the given format.
func NullWire(format Format) WireValue {
	return WireValue{
		Format: format,
		Raw:    nil,
		IsNull: true,
	}
}

// NonNullWire constructs a non-null WireValue, normalizing a nil slice to a
// non-nil empty []byte{} so empty payloads never alias SQL NULL.
func NonNullWire(format Format, raw []byte) WireValue {
	if raw == nil {
		return WireValue{
			Format: format,
			Raw:    make([]byte, 0),
			IsNull: false,
		}
	}
	cp := make([]byte, len(raw))
	copy(cp, raw)
	return WireValue{
		Format: format,
		Raw:    cp,
		IsNull: false,
	}
}

// WireFromBytes converts a raw wire slice into a WireValue using Go nil to
// denote SQL NULL and non-nil (including []byte{}) to denote a non-null value.
func WireFromBytes(format Format, raw []byte) WireValue {
	if raw == nil {
		return NullWire(format)
	}
	return NonNullWire(format, raw)
}

func fariErrToGo(code farioids.OidErr, ctx string) error {
	switch code.Tag {
	case "OidNullValue":
		return ErrNullValue
	case "OidUnknownOID":
		return fmt.Errorf("%w: %s", ErrUnknownOID, ctx)
	case "OidInvalidFormat":
		return fmt.Errorf("%w: %s", ErrInvalidFormat, ctx)
	case "OidInvalidLength":
		return fmt.Errorf("%w: %s", ErrInvalidLength, ctx)
	case "OidInvalidValue":
		return fmt.Errorf("%w: %s", ErrInvalidValue, ctx)
	case "OidOverflow":
		return fmt.Errorf("%w: %s", ErrOverflow, ctx)
	case "OidTypeMismatch":
		return fmt.Errorf("%w: %s", ErrTypeMismatch, ctx)
	default:
		return nil
	}
}

// AppendWireField encodes w as a PostgreSQL v3 4-byte length-prefixed field
// (-1 for SQL NULL, otherwise len(w.Raw) followed by payload bytes).
func AppendWireField(dst []byte, w WireValue) ([]byte, error) {
	if err := fariErrToGo(farioids.CheckWireWrite(int16(w.Format), w.IsNull, uint64(len(w.Raw))), fmt.Sprintf("format=%d len=%d", w.Format, len(w.Raw))); err != nil {
		return nil, err
	}
	if w.IsNull {
		return binary.BigEndian.AppendUint32(dst, math.MaxUint32), nil
	}
	dst = binary.BigEndian.AppendUint32(dst, uint32(int32(len(w.Raw))))
	return append(dst, w.Raw...), nil
}

// ReadWireField decodes a single PostgreSQL v3 4-byte length-prefixed field
// from src, returning the WireValue and remaining unread bytes.
func ReadWireField(src []byte, format Format) (WireValue, []byte, error) {
	var lenI32 int32
	if len(src) >= 4 {
		lenI32 = int32(binary.BigEndian.Uint32(src[:4]))
	}
	hdr := farioids.ValidateWireRead(uint64(len(src)), lenI32, int16(format))
	if err := fariErrToGo(hdr.Err, fmt.Sprintf("format=%d src=%d len=%d", format, len(src), lenI32)); err != nil {
		return WireValue{}, nil, err
	}
	rest := src[4:]
	if hdr.IsNull {
		return NullWire(format), rest, nil
	}
	length := int(hdr.PayloadLen)
	return NonNullWire(format, rest[:length]), rest[length:], nil
}

// Value represents a typed PostgreSQL value with explicit SQL NULL support.
// When IsNull is true, Data is nil and the value represents SQL NULL, which is
// strictly distinct from empty string ("") or empty bytes ([]byte{}).
type Value struct {
	OID    OID
	Data   any
	IsNull bool
}

// Null returns an explicit SQL NULL Value for oid.
func Null(oid OID) Value {
	return Value{OID: oid, IsNull: true}
}

// BoolValue constructs a non-null Bool Value.
func BoolValue(v bool) Value { return Value{OID: Bool, Data: v} }

// ByteaValue constructs a Bytea Value. A nil slice produces SQL NULL; a
// non-nil empty slice ([]byte{}) produces a non-null empty Bytea value.
func ByteaValue(v []byte) Value {
	if v == nil {
		return Null(Bytea)
	}
	cp := make([]byte, len(v))
	copy(cp, v)
	return Value{OID: Bytea, Data: cp}
}

// Int8Value constructs a non-null Int8 Value.
func Int8Value(v int64) Value { return Value{OID: Int8, Data: v} }

// Int2Value constructs a non-null Int2 Value.
func Int2Value(v int16) Value { return Value{OID: Int2, Data: v} }

// Int4Value constructs a non-null Int4 Value.
func Int4Value(v int32) Value { return Value{OID: Int4, Data: v} }

// TextValue constructs a non-null Text Value (including empty string "").
func TextValue(v string) Value { return Value{OID: Text, Data: v} }

// OidValue constructs a non-null Oid Value.
func OidValue(v OID) Value { return Value{OID: Oid, Data: v} }

// Float4Value constructs a non-null Float4 Value.
func Float4Value(v float32) Value { return Value{OID: Float4, Data: v} }

// Float8Value constructs a non-null Float8 Value.
func Float8Value(v float64) Value { return Value{OID: Float8, Data: v} }

// VarcharValue constructs a non-null Varchar Value (including empty string "").
func VarcharValue(v string) Value { return Value{OID: Varchar, Data: v} }

// TimestampValue constructs a non-null Timestamp Value.
func TimestampValue(v time.Time) Value { return Value{OID: Timestamp, Data: v} }

// TimestamptzValue constructs a non-null Timestamptz Value.
func TimestamptzValue(v time.Time) Value { return Value{OID: Timestamptz, Data: v} }

// UUIDValue constructs a non-null UUID Value.
func UUIDValue(v [16]byte) Value { return Value{OID: UUID, Data: v} }

func valueAs[T any](v Value) (T, bool) {
	if v.IsNull {
		var zero T
		return zero, false
	}
	x, ok := v.Data.(T)
	return x, ok
}

// AsBool returns the bool value if non-null and of type bool.
func (v Value) AsBool() (bool, bool) { return valueAs[bool](v) }

// AsBytea returns a copy of the byte slice if non-null and of type []byte.
func (v Value) AsBytea() ([]byte, bool) {
	b, ok := valueAs[[]byte](v)
	if !ok || b == nil {
		return nil, false
	}
	cp := make([]byte, len(b))
	copy(cp, b)
	return cp, true
}

// AsInt8 returns the int64 value if non-null and of type int64.
func (v Value) AsInt8() (int64, bool) { return valueAs[int64](v) }

// AsInt2 returns the int16 value if non-null and of type int16.
func (v Value) AsInt2() (int16, bool) { return valueAs[int16](v) }

// AsInt4 returns the int32 value if non-null and of type int32.
func (v Value) AsInt4() (int32, bool) { return valueAs[int32](v) }

// AsText returns the string value if non-null and of type string.
func (v Value) AsText() (string, bool) { return valueAs[string](v) }

// AsOid returns the OID value if non-null and of type OID or uint32.
func (v Value) AsOid() (OID, bool) {
	if v.IsNull {
		return 0, false
	}
	switch x := v.Data.(type) {
	case OID:
		return x, true
	case uint32:
		return OID(x), true
	default:
		return 0, false
	}
}

// AsFloat4 returns the float32 value if non-null and of type float32.
func (v Value) AsFloat4() (float32, bool) { return valueAs[float32](v) }

// AsFloat8 returns the float64 value if non-null and of type float64.
func (v Value) AsFloat8() (float64, bool) { return valueAs[float64](v) }

// AsTimestamp returns the time.Time value if non-null and of type time.Time.
func (v Value) AsTimestamp() (time.Time, bool) { return valueAs[time.Time](v) }

// AsUUID returns the [16]byte UUID value if non-null and of type [16]byte.
func (v Value) AsUUID() ([16]byte, bool) { return valueAs[[16]byte](v) }
