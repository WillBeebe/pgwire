package driver

import (
	"database/sql/driver"
	"errors"
	"fmt"
	"math"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/WillBeebe/pgwire/oids"
	"github.com/WillBeebe/pgwire/wire"
)

const maxValueUnwrapDepth = 8

var (
	// ErrNamedParametersUnsupported indicates named SQL arguments are not supported.
	ErrNamedParametersUnsupported = errors.New("pgwire: named parameters are not supported; use positional $1, $2, ...")
	// ErrLastInsertIdUnsupported indicates PostgreSQL does not support LastInsertId without RETURNING.
	ErrLastInsertIdUnsupported = errors.New("pgwire: LastInsertId is not supported by PostgreSQL; use RETURNING")
)

func checkNamedValue(nv *driver.NamedValue) error {
	if nv.Name != "" {
		return ErrNamedParametersUnsupported
	}
	v, ok, err := normalizeParamValue(nv.Value, 0)
	if err != nil {
		return err
	}
	if !ok {
		return driver.ErrSkip
	}
	nv.Value = v
	return nil
}

func normalizeParamValue(v any, depth int) (any, bool, error) {
	if depth > maxValueUnwrapDepth {
		return nil, false, fmt.Errorf("pgwire: parameter value unwrap depth exceeded")
	}
	if v == nil {
		return nil, true, nil
	}

	if valuer, ok := v.(driver.Valuer); ok {
		dv, err := valuer.Value()
		if err != nil {
			return nil, false, err
		}
		return normalizeParamValue(dv, depth+1)
	}

	switch x := v.(type) {
	case bool, float32, float64, int16, int32, int64, string, time.Time, oids.Value, oids.OID, [16]byte:
		return x, true, nil
	case []byte:
		if x == nil {
			return nil, true, nil
		}
		return x, true, nil
	case int:
		return int64(x), true, nil
	case int8:
		return int16(x), true, nil
	case uint8:
		return int32(x), true, nil
	case uint16:
		return int32(x), true, nil
	case uint32:
		return int64(x), true, nil
	case uint:
		if uint64(x) > math.MaxInt64 {
			return nil, false, fmt.Errorf("%w: uint %d overflows int64", oids.ErrOverflow, x)
		}
		return int64(x), true, nil
	case uint64:
		if x > math.MaxInt64 {
			return nil, false, fmt.Errorf("%w: uint64 %d overflows int64", oids.ErrOverflow, x)
		}
		return int64(x), true, nil
	}

	rv := reflect.ValueOf(v)
	if rv.Kind() == reflect.Ptr {
		if rv.IsNil() {
			return nil, true, nil
		}
		return normalizeParamValue(rv.Elem().Interface(), depth+1)
	}
	if rv.Kind() == reflect.Slice && rv.Type().Elem().Kind() == reflect.Uint8 && rv.IsNil() {
		return nil, true, nil
	}
	return nil, false, nil
}

func inferOID(v any) oids.OID {
	if v == nil {
		return 0
	}
	switch x := v.(type) {
	case oids.Value:
		return x.OID
	case bool:
		return oids.Bool
	case []byte:
		return oids.Bytea
	case string:
		return oids.Text
	case int8, int16:
		return oids.Int2
	case int32:
		return oids.Int4
	case int, int64, uint, uint8, uint16, uint32, uint64:
		return oids.Int8
	case oids.OID:
		return oids.Oid
	case float32:
		return oids.Float4
	case float64:
		return oids.Float8
	case time.Time:
		return oids.Timestamptz
	case [16]byte:
		return oids.UUID
	default:
		return 0
	}
}

func encodeParameters(args []driver.NamedValue, expectedOIDs []uint32) ([]uint32, [][]byte, error) {
	if len(expectedOIDs) > 0 && len(expectedOIDs) != len(args) {
		return nil, nil, fmt.Errorf("pgwire: expected %d parameters, got %d", len(expectedOIDs), len(args))
	}
	if len(args) == 0 {
		return nil, nil, nil
	}

	paramOIDs := make([]uint32, len(args))
	rawParams := make([][]byte, len(args))

	for i, arg := range args {
		if arg.Name != "" {
			return nil, nil, ErrNamedParametersUnsupported
		}
		var targetOID oids.OID
		if i < len(expectedOIDs) && expectedOIDs[i] != 0 {
			targetOID = oids.OID(expectedOIDs[i])
		} else {
			targetOID = inferOID(arg.Value)
		}
		paramOIDs[i] = uint32(targetOID)

		encoded, err := encodeSingleParam(targetOID, arg.Value)
		if err != nil {
			return nil, nil, fmt.Errorf("pgwire: parameter $%d: %w", i+1, err)
		}
		rawParams[i] = encoded
	}

	return paramOIDs, rawParams, nil
}

func encodeSingleParam(targetOID oids.OID, v any) ([]byte, error) {
	if v == nil {
		return nil, nil
	}
	if ov, ok := v.(oids.Value); ok {
		if ov.IsNull || ov.Data == nil {
			return nil, nil
		}
		if targetOID == 0 {
			targetOID = ov.OID
		}
		if _, ok := oids.LookupCodec(targetOID); ok {
			return oids.EncodeRaw(targetOID, oids.FormatText, ov)
		}
		return formatFallbackText(ov.Data), nil
	}

	if targetOID != 0 {
		if _, ok := oids.LookupCodec(targetOID); ok {
			return oids.EncodeRaw(targetOID, oids.FormatText, v)
		}
	}

	return formatFallbackText(v), nil
}

func formatFallbackText(v any) []byte {
	switch x := v.(type) {
	case string:
		b := make([]byte, len(x))
		copy(b, x)
		return b
	case []byte:
		if x == nil {
			return nil
		}
		b := make([]byte, len(x))
		copy(b, x)
		return b
	case time.Time:
		return []byte(x.Format(time.RFC3339Nano))
	default:
		return []byte(fmt.Sprint(v))
	}
}

func decodeFieldValue(field wire.FieldDescription, raw []byte) (driver.Value, error) {
	if raw == nil {
		return nil, nil
	}
	format := oids.Format(field.Format)
	if !format.Valid() {
		return nil, fmt.Errorf("%w: column %q format %d", oids.ErrInvalidFormat, field.Name, field.Format)
	}

	oid := oids.OID(field.TypeOID)
	if _, ok := oids.LookupCodec(oid); ok {
		val, err := oids.DecodeBytes(oid, format, raw)
		if err != nil {
			return nil, fmt.Errorf("pgwire: column %q (%s): %w", field.Name, oid, err)
		}
		if val.IsNull {
			return nil, nil
		}
		switch x := val.Data.(type) {
		case bool:
			return x, nil
		case []byte:
			if x == nil {
				return []byte{}, nil
			}
			return x, nil
		case int64:
			return x, nil
		case int32:
			return int64(x), nil
		case int16:
			return int64(x), nil
		case oids.OID:
			return int64(x), nil
		case string:
			return x, nil
		case float64:
			return x, nil
		case float32:
			return float64(x), nil
		case time.Time:
			return x, nil
		case [16]byte:
			b, err := oids.EncodeUUID(x, oids.FormatText)
			if err != nil {
				return nil, err
			}
			return string(b), nil
		default:
			return nil, fmt.Errorf("pgwire: unsupported decoded value %T for column %q", val.Data, field.Name)
		}
	}

	if format == oids.FormatText {
		return string(raw), nil
	}
	cp := make([]byte, len(raw))
	copy(cp, raw)
	return cp, nil
}

func columnDatabaseTypeName(f wire.FieldDescription) string {
	return strings.ToUpper(oids.OID(f.TypeOID).Name())
}

func columnScanType(f wire.FieldDescription) reflect.Type {
	switch oids.OID(f.TypeOID) {
	case oids.Bool:
		return reflect.TypeOf(false)
	case oids.Bytea:
		return reflect.TypeOf([]byte(nil))
	case oids.Int8, oids.Oid:
		return reflect.TypeOf(int64(0))
	case oids.Int4:
		return reflect.TypeOf(int32(0))
	case oids.Int2:
		return reflect.TypeOf(int16(0))
	case oids.Float4:
		return reflect.TypeOf(float32(0))
	case oids.Float8:
		return reflect.TypeOf(float64(0))
	case oids.Text, oids.Varchar, oids.UUID:
		return reflect.TypeOf("")
	case oids.Timestamp, oids.Timestamptz:
		return reflect.TypeOf(time.Time{})
	default:
		if oids.Format(f.Format) == oids.FormatText {
			return reflect.TypeOf("")
		}
		return reflect.TypeOf([]byte(nil))
	}
}

func columnTypeLength(f wire.FieldDescription) (int64, bool) {
	switch oids.OID(f.TypeOID) {
	case oids.Text, oids.Bytea:
		return math.MaxInt64, true
	case oids.Varchar:
		if f.TypeModifier > 4 {
			return int64(f.TypeModifier - 4), true
		}
		return math.MaxInt64, true
	default:
		return 0, false
	}
}

func columnPrecisionScale(f wire.FieldDescription) (int64, int64, bool) {
	// PostgreSQL NUMERIC OID is 1700; typmod encodes (precision << 16 | scale) + 4.
	if f.TypeOID == 1700 {
		if f.TypeModifier > 4 {
			mod := f.TypeModifier - 4
			return int64((mod >> 16) & 0xffff), int64(mod & 0xffff), true
		}
		return math.MaxInt64, math.MaxInt64, true
	}
	return 0, 0, false
}

func parseCommandTag(tag string) (int64, bool) {
	fields := strings.Fields(tag)
	switch len(fields) {
	case 3:
		if fields[0] == "INSERT" {
			n, err := strconv.ParseInt(fields[2], 10, 64)
			if err == nil {
				return n, true
			}
		}
	case 2:
		switch fields[0] {
		case "UPDATE", "DELETE", "SELECT", "MERGE", "MOVE", "FETCH", "COPY":
			n, err := strconv.ParseInt(fields[1], 10, 64)
			if err == nil {
				return n, true
			}
		}
	}
	return 0, false
}
