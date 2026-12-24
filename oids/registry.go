package oids

import (
	"fmt"
	"reflect"
	"time"

	"github.com/WillBeebe/pgwire/oids/internal/farioids"
)

// Codec encodes and decodes PostgreSQL values for a single OID in both text
// and binary formats, preserving explicit SQL NULL semantics.
type Codec interface {
	OID() OID
	Name() string
	Encode(v any, format Format) (WireValue, error)
	Decode(w WireValue) (Value, error)
}

type codecFunc struct {
	oid    OID
	encode func(v any, format Format) ([]byte, error)
	decode func(b []byte, format Format) (any, error)
}

func (c codecFunc) OID() OID     { return c.oid }
func (c codecFunc) Name() string { return c.oid.Name() }

func (c codecFunc) Encode(v any, format Format) (WireValue, error) {
	if !format.Valid() {
		return WireValue{}, fmt.Errorf("%w: %d", ErrInvalidFormat, format)
	}
	unwrapped, isNull, err := unwrapInput(c.oid, v)
	if err != nil {
		return WireValue{}, err
	}
	if isNull {
		return NullWire(format), nil
	}
	raw, err := c.encode(unwrapped, format)
	if err != nil {
		return WireValue{}, err
	}
	if raw == nil {
		return NullWire(format), nil
	}
	return NonNullWire(format, raw), nil
}

func (c codecFunc) Decode(w WireValue) (Value, error) {
	if !w.Format.Valid() {
		return Value{}, fmt.Errorf("%w: %d", ErrInvalidFormat, w.Format)
	}
	if w.IsNull {
		return Null(c.oid), nil
	}
	raw := w.Raw
	if raw == nil {
		raw = make([]byte, 0)
	}
	val, err := c.decode(raw, w.Format)
	if err != nil {
		return Value{}, err
	}
	return Value{OID: c.oid, Data: val, IsNull: false}, nil
}

func unwrapInput(expected OID, v any) (any, bool, error) {
	if v == nil {
		return nil, true, nil
	}
	if val, ok := v.(Value); ok {
		if val.OID != 0 && val.OID != expected {
			return nil, false, fmt.Errorf("%w: value OID %s cannot encode as %s", ErrTypeMismatch, val.OID, expected)
		}
		if val.IsNull || val.Data == nil {
			return nil, true, nil
		}
		v = val.Data
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Ptr:
		if rv.IsNil() {
			return nil, true, nil
		}
		return unwrapInput(expected, rv.Elem().Interface())
	case reflect.Slice:
		if rv.Type().Elem().Kind() == reflect.Uint8 && rv.IsNil() {
			return nil, true, nil
		}
	}
	return v, false, nil
}

func toBool(v any) (bool, error) {
	if b, ok := v.(bool); ok {
		return b, nil
	}
	return false, fmt.Errorf("%w: expected bool, got %T", ErrTypeMismatch, v)
}

func toBytea(v any) ([]byte, error) {
	switch x := v.(type) {
	case []byte:
		return x, nil
	case string:
		return []byte(x), nil
	default:
		return nil, fmt.Errorf("%w: expected []byte, got %T", ErrTypeMismatch, v)
	}
}

func toString(v any) (string, error) {
	switch x := v.(type) {
	case string:
		return x, nil
	case []byte:
		return string(x), nil
	default:
		return "", fmt.Errorf("%w: expected string, got %T", ErrTypeMismatch, v)
	}
}

func oidForBitSize(bitSize int) (OID, bool) {
	switch bitSize {
	case 16:
		return Int2, true
	case 32:
		return Int4, true
	case 64:
		return Int8, true
	default:
		return 0, false
	}
}

func toSignedInt(v any, bitSize int) (int64, error) {
	targetOID, ok := oidForBitSize(bitSize)
	if !ok {
		return 0, fmt.Errorf("%w: unsupported bit width %d", ErrInvalidValue, bitSize)
	}
	var n int64
	switch x := v.(type) {
	case int:
		n = int64(x)
	case int8:
		n = int64(x)
	case int16:
		n = int64(x)
	case int32:
		n = int64(x)
	case int64:
		n = x
	case uint:
		if err := fariErrToGo(farioids.Uint64FitsOid(uint32(targetOID), uint64(x)), fmt.Sprintf("uint %d overflows %s", x, targetOID)); err != nil {
			return 0, err
		}
		return int64(x), nil
	case uint8:
		n = int64(x)
	case uint16:
		n = int64(x)
	case uint32:
		n = int64(x)
	case uint64:
		if err := fariErrToGo(farioids.Uint64FitsOid(uint32(targetOID), x), fmt.Sprintf("uint64 %d overflows %s", x, targetOID)); err != nil {
			return 0, err
		}
		return int64(x), nil
	default:
		return 0, fmt.Errorf("%w: expected integer, got %T", ErrTypeMismatch, v)
	}
	if err := fariErrToGo(farioids.SignedIntFitsOid(uint32(targetOID), n), fmt.Sprintf("%d overflows %s", n, targetOID)); err != nil {
		return 0, err
	}
	return n, nil
}

func toOID(v any) (OID, error) {
	switch x := v.(type) {
	case OID:
		return x, nil
	case uint32:
		return OID(x), nil
	case uint16:
		return OID(x), nil
	case uint8:
		return OID(x), nil
	case uint:
		if err := fariErrToGo(farioids.Uint64FitsOid(uint32(Oid), uint64(x)), fmt.Sprintf("uint %d overflows oid", x)); err != nil {
			return 0, err
		}
		return OID(x), nil
	case uint64:
		if err := fariErrToGo(farioids.Uint64FitsOid(uint32(Oid), x), fmt.Sprintf("uint64 %d overflows oid", x)); err != nil {
			return 0, err
		}
		return OID(x), nil
	case int:
		if err := fariErrToGo(farioids.SignedIntFitsOid(uint32(Oid), int64(x)), fmt.Sprintf("int %d overflows oid", x)); err != nil {
			return 0, err
		}
		return OID(x), nil
	case int8:
		if err := fariErrToGo(farioids.SignedIntFitsOid(uint32(Oid), int64(x)), fmt.Sprintf("int8 %d overflows oid", x)); err != nil {
			return 0, err
		}
		return OID(x), nil
	case int16:
		if err := fariErrToGo(farioids.SignedIntFitsOid(uint32(Oid), int64(x)), fmt.Sprintf("int16 %d overflows oid", x)); err != nil {
			return 0, err
		}
		return OID(x), nil
	case int32:
		if err := fariErrToGo(farioids.SignedIntFitsOid(uint32(Oid), int64(x)), fmt.Sprintf("int32 %d overflows oid", x)); err != nil {
			return 0, err
		}
		return OID(x), nil
	case int64:
		if err := fariErrToGo(farioids.SignedIntFitsOid(uint32(Oid), x), fmt.Sprintf("int64 %d overflows oid", x)); err != nil {
			return 0, err
		}
		return OID(x), nil
	default:
		return 0, fmt.Errorf("%w: expected OID/uint32, got %T", ErrTypeMismatch, v)
	}
}

func toFloat32(v any) (float32, error) {
	switch x := v.(type) {
	case float32:
		return x, nil
	case float64:
		if err := fariErrToGo(farioids.Float64FitsFloat4(x), fmt.Sprintf("float64 %g overflows float32", x)); err != nil {
			return 0, err
		}
		return float32(x), nil
	default:
		return 0, fmt.Errorf("%w: expected float32, got %T", ErrTypeMismatch, v)
	}
}

func toFloat64(v any) (float64, error) {
	switch x := v.(type) {
	case float64:
		return x, nil
	case float32:
		return float64(x), nil
	default:
		return 0, fmt.Errorf("%w: expected float64, got %T", ErrTypeMismatch, v)
	}
}

func toTime(v any) (time.Time, error) {
	if t, ok := v.(time.Time); ok {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("%w: expected time.Time, got %T", ErrTypeMismatch, v)
}

func toUUID(v any) ([16]byte, error) {
	switch x := v.(type) {
	case [16]byte:
		return x, nil
	case []byte:
		if len(x) != 16 {
			return [16]byte{}, fmt.Errorf("%w: uuid byte slice requires 16 bytes, got %d", ErrInvalidLength, len(x))
		}
		var u [16]byte
		copy(u[:], x)
		return u, nil
	case string:
		return DecodeUUID([]byte(x), FormatText)
	default:
		return [16]byte{}, fmt.Errorf("%w: expected [16]byte UUID, got %T", ErrTypeMismatch, v)
	}
}

var codecRegistry = map[OID]Codec{
	Bool: codecFunc{
		oid: Bool,
		encode: func(v any, f Format) ([]byte, error) {
			b, err := toBool(v)
			if err != nil {
				return nil, err
			}
			return EncodeBool(b, f)
		},
		decode: func(b []byte, f Format) (any, error) {
			return DecodeBool(b, f)
		},
	},
	Bytea: codecFunc{
		oid: Bytea,
		encode: func(v any, f Format) ([]byte, error) {
			raw, err := toBytea(v)
			if err != nil {
				return nil, err
			}
			return EncodeBytea(raw, f)
		},
		decode: func(b []byte, f Format) (any, error) {
			return DecodeBytea(b, f)
		},
	},
	Int8: codecFunc{
		oid: Int8,
		encode: func(v any, f Format) ([]byte, error) {
			n, err := toSignedInt(v, 64)
			if err != nil {
				return nil, err
			}
			return EncodeInt8(n, f)
		},
		decode: func(b []byte, f Format) (any, error) {
			return DecodeInt8(b, f)
		},
	},
	Int2: codecFunc{
		oid: Int2,
		encode: func(v any, f Format) ([]byte, error) {
			n, err := toSignedInt(v, 16)
			if err != nil {
				return nil, err
			}
			return EncodeInt2(int16(n), f)
		},
		decode: func(b []byte, f Format) (any, error) {
			return DecodeInt2(b, f)
		},
	},
	Int4: codecFunc{
		oid: Int4,
		encode: func(v any, f Format) ([]byte, error) {
			n, err := toSignedInt(v, 32)
			if err != nil {
				return nil, err
			}
			return EncodeInt4(int32(n), f)
		},
		decode: func(b []byte, f Format) (any, error) {
			return DecodeInt4(b, f)
		},
	},
	Text: codecFunc{
		oid: Text,
		encode: func(v any, f Format) ([]byte, error) {
			s, err := toString(v)
			if err != nil {
				return nil, err
			}
			return EncodeText(s, f)
		},
		decode: func(b []byte, f Format) (any, error) {
			return DecodeText(b, f)
		},
	},
	Oid: codecFunc{
		oid: Oid,
		encode: func(v any, f Format) ([]byte, error) {
			o, err := toOID(v)
			if err != nil {
				return nil, err
			}
			return EncodeOid(o, f)
		},
		decode: func(b []byte, f Format) (any, error) {
			return DecodeOid(b, f)
		},
	},
	Float4: codecFunc{
		oid: Float4,
		encode: func(v any, f Format) ([]byte, error) {
			fl, err := toFloat32(v)
			if err != nil {
				return nil, err
			}
			return EncodeFloat4(fl, f)
		},
		decode: func(b []byte, f Format) (any, error) {
			return DecodeFloat4(b, f)
		},
	},
	Float8: codecFunc{
		oid: Float8,
		encode: func(v any, f Format) ([]byte, error) {
			fl, err := toFloat64(v)
			if err != nil {
				return nil, err
			}
			return EncodeFloat8(fl, f)
		},
		decode: func(b []byte, f Format) (any, error) {
			return DecodeFloat8(b, f)
		},
	},
	Varchar: codecFunc{
		oid: Varchar,
		encode: func(v any, f Format) ([]byte, error) {
			s, err := toString(v)
			if err != nil {
				return nil, err
			}
			return EncodeVarchar(s, f)
		},
		decode: func(b []byte, f Format) (any, error) {
			return DecodeVarchar(b, f)
		},
	},
	Timestamp: codecFunc{
		oid: Timestamp,
		encode: func(v any, f Format) ([]byte, error) {
			t, err := toTime(v)
			if err != nil {
				return nil, err
			}
			return EncodeTimestamp(t, f)
		},
		decode: func(b []byte, f Format) (any, error) {
			return DecodeTimestamp(b, f)
		},
	},
	Timestamptz: codecFunc{
		oid: Timestamptz,
		encode: func(v any, f Format) ([]byte, error) {
			t, err := toTime(v)
			if err != nil {
				return nil, err
			}
			return EncodeTimestamptz(t, f)
		},
		decode: func(b []byte, f Format) (any, error) {
			return DecodeTimestamptz(b, f)
		},
	},
	UUID: codecFunc{
		oid: UUID,
		encode: func(v any, f Format) ([]byte, error) {
			u, err := toUUID(v)
			if err != nil {
				return nil, err
			}
			return EncodeUUID(u, f)
		},
		decode: func(b []byte, f Format) (any, error) {
			return DecodeUUID(b, f)
		},
	},
}

// LookupCodec returns the built-in Codec for oid, if supported.
func LookupCodec(oid OID) (Codec, bool) {
	c, ok := codecRegistry[oid]
	return c, ok
}

// Encode encodes v according to oid and format into a WireValue with explicit
// SQL NULL handling (nil, typed nil pointers, nil []byte, or Value{IsNull: true}).
func Encode(oid OID, format Format, v any) (WireValue, error) {
	c, ok := codecRegistry[oid]
	if !ok {
		return WireValue{}, fmt.Errorf("%w: %s", ErrUnknownOID, oid)
	}
	return c.Encode(v, format)
}

// EncodeRaw encodes v according to oid and format, returning nil for SQL NULL
// and a non-nil slice (possibly empty []byte{}) for non-null values.
func EncodeRaw(oid OID, format Format, v any) ([]byte, error) {
	w, err := Encode(oid, format, v)
	if err != nil {
		return nil, err
	}
	if w.IsNull {
		return nil, nil
	}
	return w.Raw, nil
}

// Decode decodes w according to oid into a typed Value.
func Decode(oid OID, w WireValue) (Value, error) {
	c, ok := codecRegistry[oid]
	if !ok {
		return Value{}, fmt.Errorf("%w: %s", ErrUnknownOID, oid)
	}
	return c.Decode(w)
}

// DecodeBytes decodes a raw payload according to oid and format, treating a
// nil slice as SQL NULL and a non-nil empty slice ([]byte{}) as a non-null empty payload.
func DecodeBytes(oid OID, format Format, raw []byte) (Value, error) {
	return Decode(oid, WireFromBytes(format, raw))
}
