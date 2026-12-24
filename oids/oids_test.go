package oids

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"reflect"
	"sync"
	"testing"
	"time"
)

func TestOIDConstantsAndMetadata(t *testing.T) {
	want := []struct {
		oid     OID
		num     uint32
		name    string
		aliases []string
	}{
		{Bool, 16, "bool", []string{"bool", "BOOL", "boolean"}},
		{Bytea, 17, "bytea", []string{"bytea"}},
		{Int8, 20, "int8", []string{"int8", "bigint"}},
		{Int2, 21, "int2", []string{"int2", "smallint"}},
		{Int4, 23, "int4", []string{"int4", "int", "integer"}},
		{Text, 25, "text", []string{"text"}},
		{Oid, 26, "oid", []string{"oid"}},
		{Float4, 700, "float4", []string{"float4", "real"}},
		{Float8, 701, "float8", []string{"float8", "double precision"}},
		{Varchar, 1043, "varchar", []string{"varchar", "character varying"}},
		{Timestamp, 1114, "timestamp", []string{"timestamp", "timestamp without time zone"}},
		{Timestamptz, 1184, "timestamptz", []string{"timestamptz", "timestamp with time zone"}},
		{UUID, 2950, "uuid", []string{"uuid"}},
	}

	all := All()
	if len(all) != len(want) {
		t.Fatalf("len(All()) = %d, want %d", len(all), len(want))
	}

	for i, tc := range want {
		if tc.oid.Uint32() != tc.num {
			t.Errorf("OID %s = %d, want %d", tc.name, tc.oid, tc.num)
		}
		if all[i] != tc.oid {
			t.Errorf("All()[%d] = %v, want %v", i, all[i], tc.oid)
		}
		if !tc.oid.IsKnown() {
			t.Errorf("%v.IsKnown() = false, want true", tc.oid)
		}
		if tc.oid.Name() != tc.name || tc.oid.String() != tc.name || Name(tc.oid) != tc.name {
			t.Errorf("name mismatch for %d: got (%q, %q, %q), want %q", tc.num, tc.oid.Name(), tc.oid.String(), Name(tc.oid), tc.name)
		}
		if _, ok := LookupCodec(tc.oid); !ok {
			t.Errorf("LookupCodec(%v) = false, want true", tc.oid)
		}
		for _, alias := range tc.aliases {
			got, ok := LookupName(alias)
			if !ok || got != tc.oid {
				t.Errorf("LookupName(%q) = (%v, %v), want (%v, true)", alias, got, ok, tc.oid)
			}
		}
	}

	unknown := OID(999999)
	if unknown.IsKnown() {
		t.Errorf("unknown.IsKnown() = true, want false")
	}
	if got := unknown.Name(); got != "oid(999999)" {
		t.Errorf("unknown.Name() = %q, want %q", got, "oid(999999)")
	}
	if _, ok := LookupName("not_a_pg_type"); ok {
		t.Errorf("LookupName(not_a_pg_type) unexpectedly succeeded")
	}

	// Mutating slice returned by All() must not affect future All() calls.
	all[0] = 0
	if All()[0] != Bool {
		t.Fatalf("All() shares backing slice with internal state")
	}

	if !FormatText.Valid() || FormatText.Int16() != 0 || FormatText.String() != "text" {
		t.Errorf("unexpected FormatText metadata: %+v", FormatText)
	}
	if !FormatBinary.Valid() || FormatBinary.Int16() != 1 || FormatBinary.String() != "binary" {
		t.Errorf("unexpected FormatBinary metadata: %+v", FormatBinary)
	}
	if bad := Format(2); bad.Valid() || bad.String() != "format(2)" {
		t.Errorf("unexpected invalid format behavior: valid=%v str=%q", bad.Valid(), bad.String())
	}
}

func TestRoundTripsTextAndBinary(t *testing.T) {
	u := [16]byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe}
	tsUTC := time.Date(2026, 7, 19, 14, 35, 52, 123456000, time.UTC)
	tsPreEpoch := time.Date(1970, 1, 1, 0, 0, 0, 500000000, time.UTC)
	tsAncient := time.Date(1, 2, 3, 4, 5, 6, 789000, time.UTC)
	tsFuture := time.Date(9999, 12, 31, 23, 59, 59, 999999000, time.UTC)
	ny := time.FixedZone("EDT", -4*3600)
	tsZone := time.Date(2026, 7, 19, 10, 35, 52, 123456000, ny)

	for _, format := range []Format{FormatText, FormatBinary} {
		t.Run(format.String(), func(t *testing.T) {
			// Bool
			for _, v := range []bool{true, false} {
				raw, err := EncodeBool(v, format)
				if err != nil {
					t.Fatalf("EncodeBool(%v): %v", v, err)
				}
				got, err := DecodeBool(raw, format)
				if err != nil || got != v {
					t.Fatalf("DecodeBool(%q) = (%v, %v), want (%v, nil)", raw, got, err, v)
				}
				val, err := DecodeBytes(Bool, format, raw)
				if err != nil || val.IsNull {
					t.Fatalf("DecodeBytes(Bool) = (%+v, %v)", val, err)
				}
				if b, ok := val.AsBool(); !ok || b != v {
					t.Fatalf("AsBool() = (%v, %v), want (%v, true)", b, ok, v)
				}
			}

			// Bytea
			for _, v := range [][]byte{{}, {0x00}, {0x00, 0x01, 0x7f, 0x80, 0xff}, []byte("hello\x00world")} {
				raw, err := EncodeBytea(v, format)
				if err != nil {
					t.Fatalf("EncodeBytea(%x): %v", v, err)
				}
				if format == FormatText && !bytes.HasPrefix(raw, []byte(`\x`)) {
					t.Fatalf("EncodeBytea text %q missing \\x prefix", raw)
				}
				got, err := DecodeBytea(raw, format)
				if err != nil || got == nil || !bytes.Equal(got, v) {
					t.Fatalf("DecodeBytea(%q) = (%#v, %v), want %#v", raw, got, err, v)
				}
			}

			// Int2 bounds
			for _, v := range []int16{math.MinInt16, -1, 0, 1, math.MaxInt16} {
				raw, err := EncodeInt2(v, format)
				if err != nil {
					t.Fatalf("EncodeInt2(%d): %v", v, err)
				}
				got, err := DecodeInt2(raw, format)
				if err != nil || got != v {
					t.Fatalf("DecodeInt2(%q) = (%d, %v), want %d", raw, got, err, v)
				}
			}

			// Int4 bounds
			for _, v := range []int32{math.MinInt32, -123456, 0, 42, math.MaxInt32} {
				raw, err := EncodeInt4(v, format)
				if err != nil {
					t.Fatalf("EncodeInt4(%d): %v", v, err)
				}
				got, err := DecodeInt4(raw, format)
				if err != nil || got != v {
					t.Fatalf("DecodeInt4(%q) = (%d, %v), want %d", raw, got, err, v)
				}
			}

			// Int8 bounds
			for _, v := range []int64{math.MinInt64, -9876543210123, 0, 1, math.MaxInt64} {
				raw, err := EncodeInt8(v, format)
				if err != nil {
					t.Fatalf("EncodeInt8(%d): %v", v, err)
				}
				got, err := DecodeInt8(raw, format)
				if err != nil || got != v {
					t.Fatalf("DecodeInt8(%q) = (%d, %v), want %d", raw, got, err, v)
				}
			}

			// Oid bounds
			for _, v := range []OID{0, Bool, UUID, math.MaxUint32} {
				raw, err := EncodeOid(v, format)
				if err != nil {
					t.Fatalf("EncodeOid(%d): %v", v, err)
				}
				got, err := DecodeOid(raw, format)
				if err != nil || got != v {
					t.Fatalf("DecodeOid(%q) = (%d, %v), want %d", raw, got, err, v)
				}
			}

			// Text & Varchar
			for _, s := range []string{"", "hello", "pgwire UTF-8: π ≈ 3.14 🚀", "line1\nline2\t"} {
				rawT, err := EncodeText(s, format)
				if err != nil || rawT == nil {
					t.Fatalf("EncodeText(%q): (%v, %v)", s, rawT, err)
				}
				gotT, err := DecodeText(rawT, format)
				if err != nil || gotT != s {
					t.Fatalf("DecodeText(%q) = (%q, %v), want %q", rawT, gotT, err, s)
				}

				rawV, err := EncodeVarchar(s, format)
				if err != nil || rawV == nil {
					t.Fatalf("EncodeVarchar(%q): (%v, %v)", s, rawV, err)
				}
				gotV, err := DecodeVarchar(rawV, format)
				if err != nil || gotV != s {
					t.Fatalf("DecodeVarchar(%q) = (%q, %v), want %q", rawV, gotV, err, s)
				}
			}

			// Float4
			for _, f := range []float32{0, -3.5, 1.25e10, math.MaxFloat32, float32(math.Inf(1)), float32(math.Inf(-1))} {
				raw, err := EncodeFloat4(f, format)
				if err != nil {
					t.Fatalf("EncodeFloat4(%v): %v", f, err)
				}
				got, err := DecodeFloat4(raw, format)
				if err != nil || got != f {
					t.Fatalf("DecodeFloat4(%q) = (%v, %v), want %v", raw, got, err, f)
				}
			}
			rawNaN4, err := EncodeFloat4(float32(math.NaN()), format)
			if err != nil {
				t.Fatalf("EncodeFloat4(NaN): %v", err)
			}
			if got, err := DecodeFloat4(rawNaN4, format); err != nil || !math.IsNaN(float64(got)) {
				t.Fatalf("DecodeFloat4(NaN) = (%v, %v)", got, err)
			}

			// Float8
			for _, f := range []float64{0, -math.Pi, 6.02214076e23, math.MaxFloat64, math.Inf(1), math.Inf(-1)} {
				raw, err := EncodeFloat8(f, format)
				if err != nil {
					t.Fatalf("EncodeFloat8(%v): %v", f, err)
				}
				got, err := DecodeFloat8(raw, format)
				if err != nil || got != f {
					t.Fatalf("DecodeFloat8(%q) = (%v, %v), want %v", raw, got, err, f)
				}
			}
			rawNaN8, err := EncodeFloat8(math.NaN(), format)
			if err != nil {
				t.Fatalf("EncodeFloat8(NaN): %v", err)
			}
			if got, err := DecodeFloat8(rawNaN8, format); err != nil || !math.IsNaN(got) {
				t.Fatalf("DecodeFloat8(NaN) = (%v, %v)", got, err)
			}

			// Timestamp (1114)
			for _, ts := range []time.Time{tsUTC, tsPreEpoch, tsAncient, tsFuture} {
				raw, err := EncodeTimestamp(ts, format)
				if err != nil {
					t.Fatalf("EncodeTimestamp(%v): %v", ts, err)
				}
				got, err := DecodeTimestamp(raw, format)
				if err != nil || !got.Equal(ts) {
					t.Fatalf("DecodeTimestamp(%q) = (%v, %v), want %v", raw, got, err, ts)
				}
			}

			// Timestamptz (1184) with non-UTC offset
			rawTZ, err := EncodeTimestamptz(tsZone, format)
			if err != nil {
				t.Fatalf("EncodeTimestamptz(%v): %v", tsZone, err)
			}
			gotTZ, err := DecodeTimestamptz(rawTZ, format)
			if err != nil || !gotTZ.Equal(tsUTC) {
				t.Fatalf("DecodeTimestamptz(%q) = (%v, %v), want %v", rawTZ, gotTZ, err, tsUTC)
			}

			// UUID (2950)
			for _, id := range [][16]byte{{}, u} {
				raw, err := EncodeUUID(id, format)
				if err != nil {
					t.Fatalf("EncodeUUID(%x): %v", id, err)
				}
				got, err := DecodeUUID(raw, format)
				if err != nil || got != id {
					t.Fatalf("DecodeUUID(%q) = (%x, %v), want %x", raw, got, err, id)
				}
			}
		})
	}
}

func TestTextAndBinaryExactWireRepresentations(t *testing.T) {
	// Text Bool literals accepted by PostgreSQL
	for _, s := range []string{"t", "T", "true", "TRUE", "True", "y", "yes", "on", "1", " true "} {
		got, err := DecodeBool([]byte(s), FormatText)
		if err != nil || !got {
			t.Errorf("DecodeBool(%q) = (%v, %v), want (true, nil)", s, got, err)
		}
	}
	for _, s := range []string{"f", "F", "false", "FALSE", "n", "no", "off", "0", "\tfalse\n"} {
		got, err := DecodeBool([]byte(s), FormatText)
		if err != nil || got {
			t.Errorf("DecodeBool(%q) = (%v, %v), want (false, nil)", s, got, err)
		}
	}

	// Bytea text \x hex (upper/lower) and PG escape format
	b, err := DecodeBytea([]byte(`\xDeAdBeEf`), FormatText)
	if err != nil || !bytes.Equal(b, []byte{0xde, 0xad, 0xbe, 0xef}) {
		t.Fatalf("DecodeBytea hex = (%x, %v)", b, err)
	}
	bEsc, err := DecodeBytea([]byte(`a\\b\000\377z`), FormatText)
	if err != nil || !bytes.Equal(bEsc, []byte{'a', '\\', 'b', 0x00, 0xff, 'z'}) {
		t.Fatalf("DecodeBytea escape = (%x, %v)", bEsc, err)
	}
	bEmptyHex, err := DecodeBytea([]byte(`\x`), FormatText)
	if err != nil || bEmptyHex == nil || len(bEmptyHex) != 0 {
		t.Fatalf("DecodeBytea(\\x) = (%#v, %v), want non-nil empty []byte{}", bEmptyHex, err)
	}

	// Binary integer big-endian verification
	bin4, _ := EncodeInt4(-2, FormatBinary)
	if !bytes.Equal(bin4, []byte{0xff, 0xff, 0xff, 0xfe}) {
		t.Fatalf("EncodeInt4(-2) = %x, want fffffffe", bin4)
	}
	bin8, _ := EncodeInt8(0x0102030405060708, FormatBinary)
	if !bytes.Equal(bin8, []byte{1, 2, 3, 4, 5, 6, 7, 8}) {
		t.Fatalf("EncodeInt8 = %x", bin8)
	}

	// Timestamp before/at PG epoch (2000-01-01 00:00:00 UTC)
	epoch := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	binEpoch, err := EncodeTimestamp(epoch, FormatBinary)
	if err != nil || !bytes.Equal(binEpoch, make([]byte, 8)) {
		t.Fatalf("EncodeTimestamp(2000-01-01) = (%x, %v), want 8 zero bytes", binEpoch, err)
	}
	preEpoch := epoch.Add(-time.Microsecond)
	binPre, err := EncodeTimestamp(preEpoch, FormatBinary)
	if err != nil || int64(binary.BigEndian.Uint64(binPre)) != -1 {
		t.Fatalf("EncodeTimestamp(1999-12-31 23:59:59.999999) = (%x, %v), want -1", binPre, err)
	}

	// Timestamptz short PG offset formats (-07, -0700)
	for _, s := range []string{
		"2026-07-19 14:35:52.123456+00",
		"2026-07-19 10:35:52.123456-0400",
		"2026-07-19T14:35:52.123456Z",
	} {
		got, err := DecodeTimestamptz([]byte(s), FormatText)
		want := time.Date(2026, 7, 19, 14, 35, 52, 123456000, time.UTC)
		if err != nil || !got.Equal(want) {
			t.Errorf("DecodeTimestamptz(%q) = (%v, %v), want %v", s, got, err, want)
		}
	}

	// UUID uppercase and braced forms
	wantUUID := [16]byte{0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	for _, s := range []string{
		"12345678-9abc-def0-1122-334455667788",
		"12345678-9ABC-DEF0-1122-334455667788",
		"{12345678-9abc-def0-1122-334455667788}",
		"123456789abcdef01122334455667788",
	} {
		got, err := DecodeUUID([]byte(s), FormatText)
		if err != nil || got != wantUUID {
			t.Errorf("DecodeUUID(%q) = (%x, %v), want %x", s, got, err, wantUUID)
		}
	}
}

func TestSQLNullDistinctFromEmpty(t *testing.T) {
	for _, oid := range All() {
		for _, format := range []Format{FormatText, FormatBinary} {
			// Untyped nil -> SQL NULL
			w, err := Encode(oid, format, nil)
			if err != nil {
				t.Fatalf("Encode(%s, %s, nil): %v", oid, format, err)
			}
			if !w.IsNull || w.Raw != nil {
				t.Fatalf("Encode(%s, %s, nil) = %+v, want IsNull=true Raw=nil", oid, format, w)
			}

			// Explicit Null(oid) -> SQL NULL
			wNullVal, err := Encode(oid, format, Null(oid))
			if err != nil || !wNullVal.IsNull || wNullVal.Raw != nil {
				t.Fatalf("Encode(%s, %s, Null) = (%+v, %v)", oid, format, wNullVal, err)
			}

			// Typed nil []byte -> SQL NULL
			wNilBytes, err := Encode(oid, format, ([]byte)(nil))
			if err != nil || !wNilBytes.IsNull || wNilBytes.Raw != nil {
				t.Fatalf("Encode(%s, %s, []byte(nil)) = (%+v, %v)", oid, format, wNilBytes, err)
			}

			// EncodeRaw returns nil for SQL NULL
			raw, err := EncodeRaw(oid, format, nil)
			if err != nil || raw != nil {
				t.Fatalf("EncodeRaw(%s, %s, nil) = (%#v, %v), want (nil, nil)", oid, format, raw, err)
			}

			// Wire framing: NULL encodes as int32(-1)
			framed, err := AppendWireField(nil, w)
			if err != nil {
				t.Fatalf("AppendWireField(NULL): %v", err)
			}
			if !bytes.Equal(framed, []byte{0xff, 0xff, 0xff, 0xff}) {
				t.Fatalf("framed NULL = %x, want ffffffff", framed)
			}
			readW, rest, err := ReadWireField(framed, format)
			if err != nil || len(rest) != 0 || !readW.IsNull || readW.Raw != nil {
				t.Fatalf("ReadWireField(NULL) = (%+v, %x, %v)", readW, rest, err)
			}

			// Decode NULL -> Value{IsNull: true, Data: nil}
			dv, err := Decode(oid, readW)
			if err != nil || !dv.IsNull || dv.Data != nil {
				t.Fatalf("Decode(%s, NULL) = (%+v, %v)", oid, dv, err)
			}
			dvBytes, err := DecodeBytes(oid, format, nil)
			if err != nil || !dvBytes.IsNull || dvBytes.Data != nil {
				t.Fatalf("DecodeBytes(%s, nil) = (%+v, %v)", oid, dvBytes, err)
			}
		}
	}

	// Typed nil pointers encode as SQL NULL, while non-nil pointers to zero values encode as non-null.
	var nilStr *string
	emptyStr := ""
	wNilPtr, err := Encode(Text, FormatText, nilStr)
	if err != nil || !wNilPtr.IsNull {
		t.Fatalf("Encode((*string)(nil)) = (%+v, %v), want IsNull=true", wNilPtr, err)
	}
	wEmptyPtr, err := Encode(Text, FormatText, &emptyStr)
	if err != nil || wEmptyPtr.IsNull || wEmptyPtr.Raw == nil || len(wEmptyPtr.Raw) != 0 {
		t.Fatalf("Encode(&\"\") = (%+v, %v), want non-null empty []byte{}", wEmptyPtr, err)
	}

	// Empty Text / Varchar vs SQL NULL
	for _, oid := range []OID{Text, Varchar} {
		for _, format := range []Format{FormatText, FormatBinary} {
			wEmpty, err := Encode(oid, format, "")
			if err != nil {
				t.Fatalf("Encode(%s, %s, \"\"): %v", oid, format, err)
			}
			if wEmpty.IsNull || wEmpty.Raw == nil || len(wEmpty.Raw) != 0 {
				t.Fatalf("empty %s/%s = %+v, want IsNull=false Raw=[]byte{}", oid, format, wEmpty)
			}
			framed, err := AppendWireField(nil, wEmpty)
			if err != nil || !bytes.Equal(framed, []byte{0, 0, 0, 0}) {
				t.Fatalf("framed empty %s = (%x, %v), want 00000000", oid, framed, err)
			}
			readW, _, err := ReadWireField(framed, format)
			if err != nil || readW.IsNull || readW.Raw == nil || len(readW.Raw) != 0 {
				t.Fatalf("ReadWireField(empty %s) = (%+v, %v)", oid, readW, err)
			}
			dv, err := Decode(oid, readW)
			if err != nil || dv.IsNull {
				t.Fatalf("Decode(empty %s) = (%+v, %v)", oid, dv, err)
			}
			if s, ok := dv.AsText(); !ok || s != "" {
				t.Fatalf("AsText() = (%q, %v), want (\"\", true)", s, ok)
			}
		}
	}

	// Empty Bytea vs nil Bytea
	if _, err := EncodeBytea(nil, FormatText); err != nil {
		t.Fatalf("EncodeBytea(nil) err = %v", err)
	}
	if b, err := EncodeBytea(nil, FormatBinary); err != nil || b != nil {
		t.Fatalf("EncodeBytea(nil, binary) = (%#v, %v), want (nil, nil)", b, err)
	}
	if v := ByteaValue(nil); !v.IsNull {
		t.Fatalf("ByteaValue(nil) IsNull = false, want true")
	}
	if v := ByteaValue([]byte{}); v.IsNull {
		t.Fatalf("ByteaValue([]byte{}) IsNull = true, want false")
	}

	for _, format := range []Format{FormatText, FormatBinary} {
		wEmptyB, err := Encode(Bytea, format, []byte{})
		if err != nil || wEmptyB.IsNull || wEmptyB.Raw == nil {
			t.Fatalf("Encode(Bytea, %s, []byte{}) = (%+v, %v)", format, wEmptyB, err)
		}
		dvB, err := Decode(Bytea, wEmptyB)
		if err != nil || dvB.IsNull {
			t.Fatalf("Decode(empty Bytea) = (%+v, %v)", dvB, err)
		}
		gotB, ok := dvB.AsBytea()
		if !ok || gotB == nil || len(gotB) != 0 {
			t.Fatalf("AsBytea() = (%#v, %v), want non-nil empty []byte{}", gotB, ok)
		}
	}

	// Non-null typed decoders must reject nil with ErrNullValue.
	nullChecks := []struct {
		name string
		fn   func() error
	}{
		{"DecodeBool", func() error { _, err := DecodeBool(nil, FormatText); return err }},
		{"DecodeBytea", func() error { _, err := DecodeBytea(nil, FormatText); return err }},
		{"DecodeByteaHex", func() error { _, err := DecodeByteaHex(nil); return err }},
		{"DecodeInt8", func() error { _, err := DecodeInt8(nil, FormatText); return err }},
		{"DecodeInt2", func() error { _, err := DecodeInt2(nil, FormatText); return err }},
		{"DecodeInt4", func() error { _, err := DecodeInt4(nil, FormatText); return err }},
		{"DecodeText", func() error { _, err := DecodeText(nil, FormatText); return err }},
		{"DecodeOid", func() error { _, err := DecodeOid(nil, FormatText); return err }},
		{"DecodeFloat4", func() error { _, err := DecodeFloat4(nil, FormatText); return err }},
		{"DecodeFloat8", func() error { _, err := DecodeFloat8(nil, FormatText); return err }},
		{"DecodeVarchar", func() error { _, err := DecodeVarchar(nil, FormatText); return err }},
		{"DecodeTimestamp", func() error { _, err := DecodeTimestamp(nil, FormatText); return err }},
		{"DecodeTimestamptz", func() error { _, err := DecodeTimestamptz(nil, FormatText); return err }},
		{"DecodeUUID", func() error { _, err := DecodeUUID(nil, FormatText); return err }},
	}
	for _, nc := range nullChecks {
		if err := nc.fn(); !errors.Is(err, ErrNullValue) {
			t.Errorf("%s(nil) err = %v, want ErrNullValue", nc.name, err)
		}
	}
}

func TestInvalidInputsAndOverflowValidation(t *testing.T) {
	// Invalid bools
	for _, s := range []string{"", "  ", "2", "-1", "truex", "maybe", "tf"} {
		if _, err := DecodeBool([]byte(s), FormatText); !errors.Is(err, ErrInvalidValue) {
			t.Errorf("DecodeBool(text, %q) err = %v, want ErrInvalidValue", s, err)
		}
	}
	for _, b := range [][]byte{{}, {0, 1}} {
		if _, err := DecodeBool(b, FormatBinary); !errors.Is(err, ErrInvalidLength) {
			t.Errorf("DecodeBool(binary, %x) err = %v, want ErrInvalidLength", b, err)
		}
	}
	for _, b := range [][]byte{{2}, {0xff}} {
		if _, err := DecodeBool(b, FormatBinary); !errors.Is(err, ErrInvalidValue) {
			t.Errorf("DecodeBool(binary, %x) err = %v, want ErrInvalidValue", b, err)
		}
	}

	// Invalid bytea
	for _, s := range []string{`\x0`, `\x123`, `\xzz`, `\x1g`, `\`, `abc\`, `\a`, `\12`, `\800`} {
		if _, err := DecodeBytea([]byte(s), FormatText); err == nil {
			t.Errorf("DecodeBytea(%q) succeeded, want error", s)
		}
	}
	if _, err := DecodeBytea([]byte(`\400`), FormatText); !errors.Is(err, ErrOverflow) {
		t.Errorf("DecodeBytea(\\400) err = %v, want ErrOverflow", err)
	}
	if _, err := DecodeByteaHex([]byte("deadbeef")); !errors.Is(err, ErrInvalidValue) {
		t.Errorf("DecodeByteaHex(missing prefix) err = %v, want ErrInvalidValue", err)
	}

	// Invalid & overflowing ints
	intCases := []struct {
		name    string
		fn      func([]byte, Format) error
		goodLen int
		ovf     []string
		badText []string
	}{
		{
			name:    "int2",
			fn:      func(b []byte, f Format) error { _, err := DecodeInt2(b, f); return err },
			goodLen: 2,
			ovf:     []string{"32768", "-32769"},
			badText: []string{"", "  ", "abc", "1.5", "1_000", "0x10", "+-1"},
		},
		{
			name:    "int4",
			fn:      func(b []byte, f Format) error { _, err := DecodeInt4(b, f); return err },
			goodLen: 4,
			ovf:     []string{"2147483648", "-2147483649"},
			badText: []string{"", "  ", "abc", "1.5", "1_000", "0x10", "--1"},
		},
		{
			name:    "int8",
			fn:      func(b []byte, f Format) error { _, err := DecodeInt8(b, f); return err },
			goodLen: 8,
			ovf:     []string{"9223372036854775808", "-9223372036854775809"},
			badText: []string{"", "  ", "abc", "1.5", "1_000", "0x10"},
		},
		{
			name:    "oid",
			fn:      func(b []byte, f Format) error { _, err := DecodeOid(b, f); return err },
			goodLen: 4,
			ovf:     []string{"4294967296"},
			badText: []string{"", "  ", "-1", "abc", "1.5"},
		},
	}
	for _, ic := range intCases {
		for _, s := range ic.ovf {
			if err := ic.fn([]byte(s), FormatText); !errors.Is(err, ErrOverflow) {
				t.Errorf("%s text(%q) err = %v, want ErrOverflow", ic.name, s, err)
			}
		}
		for _, s := range ic.badText {
			if err := ic.fn([]byte(s), FormatText); !errors.Is(err, ErrInvalidValue) {
				t.Errorf("%s text(%q) err = %v, want ErrInvalidValue", ic.name, s, err)
			}
		}
		for _, badLen := range []int{0, ic.goodLen - 1, ic.goodLen + 1} {
			if err := ic.fn(make([]byte, badLen), FormatBinary); !errors.Is(err, ErrInvalidLength) {
				t.Errorf("%s binary(len=%d) err = %v, want ErrInvalidLength", ic.name, badLen, err)
			}
		}
	}

	// Dynamic Encode overflow & type-mismatch validation
	overflowEncodes := []struct {
		oid OID
		val any
	}{
		{Int2, int64(math.MaxInt16) + 1},
		{Int2, int64(math.MinInt16) - 1},
		{Int4, int64(math.MaxInt32) + 1},
		{Int4, int64(math.MinInt32) - 1},
		{Int8, uint64(math.MaxInt64) + 1},
		{Oid, -1},
		{Oid, uint64(math.MaxUint32) + 1},
		{Float4, float64(math.MaxFloat32) * 2},
		{Timestamp, time.Unix(math.MaxInt64/2, 0).UTC()},
	}
	for _, tc := range overflowEncodes {
		if _, err := Encode(tc.oid, FormatBinary, tc.val); !errors.Is(err, ErrOverflow) {
			t.Errorf("Encode(%s, %T(%v)) err = %v, want ErrOverflow", tc.oid, tc.val, tc.val, err)
		}
	}

	if _, err := Encode(Int4, FormatBinary, "42"); !errors.Is(err, ErrTypeMismatch) {
		t.Errorf("Encode(Int4, string) err = %v, want ErrTypeMismatch", err)
	}
	if _, err := Encode(Int4, FormatBinary, TextValue("42")); !errors.Is(err, ErrTypeMismatch) {
		t.Errorf("Encode(Int4, TextValue) err = %v, want ErrTypeMismatch", err)
	}
	if _, err := Encode(OID(999999), FormatText, "x"); !errors.Is(err, ErrUnknownOID) {
		t.Errorf("Encode(unknown) err = %v, want ErrUnknownOID", err)
	}
	if _, err := Decode(OID(999999), NullWire(FormatText)); !errors.Is(err, ErrUnknownOID) {
		t.Errorf("Decode(unknown) err = %v, want ErrUnknownOID", err)
	}
	if _, err := EncodeBool(true, Format(7)); !errors.Is(err, ErrInvalidFormat) {
		t.Errorf("EncodeBool(invalid format) err = %v, want ErrInvalidFormat", err)
	}

	// Invalid Float4 / Float8 / Timestamp / UUID
	if _, err := DecodeFloat4([]byte("1e50"), FormatText); !errors.Is(err, ErrOverflow) {
		t.Errorf("DecodeFloat4(1e50) err = %v, want ErrOverflow", err)
	}
	if _, err := DecodeFloat8([]byte("1e500"), FormatText); !errors.Is(err, ErrOverflow) {
		t.Errorf("DecodeFloat8(1e500) err = %v, want ErrOverflow", err)
	}
	if _, err := DecodeFloat4([]byte{1, 2, 3}, FormatBinary); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("DecodeFloat4(3 bytes) err = %v, want ErrInvalidLength", err)
	}
	if _, err := DecodeFloat8([]byte{1, 2, 3, 4}, FormatBinary); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("DecodeFloat8(4 bytes) err = %v, want ErrInvalidLength", err)
	}
	if _, err := DecodeTimestamp([]byte("not-a-ts"), FormatText); !errors.Is(err, ErrInvalidValue) {
		t.Errorf("DecodeTimestamp(bad) err = %v, want ErrInvalidValue", err)
	}
	infBin, _ := EncodeInt8(math.MaxInt64, FormatBinary)
	if _, err := DecodeTimestamp(infBin, FormatBinary); !errors.Is(err, ErrOverflow) {
		t.Errorf("DecodeTimestamp(MaxInt64) err = %v, want ErrOverflow", err)
	}
	if _, err := DecodeTimestamptz([]byte{1, 2, 3}, FormatBinary); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("DecodeTimestamptz(3 bytes) err = %v, want ErrInvalidLength", err)
	}
	for _, badUUID := range []string{"", "1234", "12345678+9abc-def0-1122-334455667788", "zzzzzzzz-9abc-def0-1122-334455667788", "{12345678-9abc-def0-1122-334455667788"} {
		if _, err := DecodeUUID([]byte(badUUID), FormatText); err == nil {
			t.Errorf("DecodeUUID(%q) succeeded, want error", badUUID)
		}
	}
	if _, err := DecodeUUID([]byte{1, 2, 3}, FormatBinary); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("DecodeUUID(3 bytes) err = %v, want ErrInvalidLength", err)
	}

	// Wire field framing errors
	if _, _, err := ReadWireField([]byte{0, 0}, FormatText); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("ReadWireField(short) err = %v, want ErrInvalidLength", err)
	}
	if _, _, err := ReadWireField([]byte{0xff, 0xff, 0xff, 0xfe}, FormatText); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("ReadWireField(-2) err = %v, want ErrInvalidLength", err)
	}
	if _, _, err := ReadWireField([]byte{0, 0, 0, 5, 1, 2}, FormatText); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("ReadWireField(truncated) err = %v, want ErrInvalidLength", err)
	}
}

func TestByteaCopyIsolation(t *testing.T) {
	src := []byte{1, 2, 3, 4}
	w, err := Encode(Bytea, FormatBinary, src)
	if err != nil {
		t.Fatal(err)
	}
	src[0] = 99
	if w.Raw[0] != 1 {
		t.Fatalf("Encode aliased input byte slice")
	}
	dv, err := Decode(Bytea, w)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := dv.AsBytea()
	if !ok {
		t.Fatal("AsBytea() = false")
	}
	got[0] = 77
	got2, _ := dv.AsBytea()
	if got2[0] != 1 {
		t.Fatalf("AsBytea() aliased internal Value slice")
	}
}

func TestValueConstructorsAndAccessors(t *testing.T) {
	ts := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	u := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

	if v, ok := BoolValue(true).AsBool(); !ok || !v {
		t.Errorf("BoolValue.AsBool() = (%v, %v)", v, ok)
	}
	if v, ok := ByteaValue([]byte{9, 8}).AsBytea(); !ok || !bytes.Equal(v, []byte{9, 8}) {
		t.Errorf("ByteaValue.AsBytea() = (%v, %v)", v, ok)
	}
	if v, ok := Int8Value(99).AsInt8(); !ok || v != 99 {
		t.Errorf("Int8Value.AsInt8() = (%v, %v)", v, ok)
	}
	if v, ok := Int2Value(-7).AsInt2(); !ok || v != -7 {
		t.Errorf("Int2Value.AsInt2() = (%v, %v)", v, ok)
	}
	if v, ok := Int4Value(7).AsInt4(); !ok || v != 7 {
		t.Errorf("Int4Value.AsInt4() = (%v, %v)", v, ok)
	}
	if v, ok := TextValue("abc").AsText(); !ok || v != "abc" {
		t.Errorf("TextValue.AsText() = (%v, %v)", v, ok)
	}
	if v, ok := VarcharValue("xyz").AsText(); !ok || v != "xyz" {
		t.Errorf("VarcharValue.AsText() = (%v, %v)", v, ok)
	}
	if v, ok := OidValue(UUID).AsOid(); !ok || v != UUID {
		t.Errorf("OidValue.AsOid() = (%v, %v)", v, ok)
	}
	if v, ok := (Value{OID: Oid, Data: uint32(25)}).AsOid(); !ok || v != Text {
		t.Errorf("uint32 Oid.AsOid() = (%v, %v)", v, ok)
	}
	if v, ok := Float4Value(1.5).AsFloat4(); !ok || v != 1.5 {
		t.Errorf("Float4Value.AsFloat4() = (%v, %v)", v, ok)
	}
	if v, ok := Float8Value(2.5).AsFloat8(); !ok || v != 2.5 {
		t.Errorf("Float8Value.AsFloat8() = (%v, %v)", v, ok)
	}
	if v, ok := TimestampValue(ts).AsTimestamp(); !ok || !v.Equal(ts) {
		t.Errorf("TimestampValue.AsTimestamp() = (%v, %v)", v, ok)
	}
	if v, ok := TimestamptzValue(ts).AsTimestamp(); !ok || !v.Equal(ts) {
		t.Errorf("TimestamptzValue.AsTimestamp() = (%v, %v)", v, ok)
	}
	if v, ok := UUIDValue(u).AsUUID(); !ok || v != u {
		t.Errorf("UUIDValue.AsUUID() = (%v, %v)", v, ok)
	}

	v := Int4Value(7)
	if _, ok := v.AsBool(); ok {
		t.Errorf("Int4Value.AsBool() = true")
	}
	if _, ok := v.AsInt8(); ok {
		t.Errorf("Int4Value.AsInt8() = true")
	}
	if _, ok := v.AsInt2(); ok {
		t.Errorf("Int4Value.AsInt2() = true")
	}
	if _, ok := v.AsText(); ok {
		t.Errorf("Int4Value.AsText() = true")
	}
	if _, ok := v.AsOid(); ok {
		t.Errorf("Int4Value.AsOid() = true")
	}
	if _, ok := v.AsFloat4(); ok {
		t.Errorf("Int4Value.AsFloat4() = true")
	}
	if _, ok := v.AsFloat8(); ok {
		t.Errorf("Int4Value.AsFloat8() = true")
	}
	if _, ok := v.AsTimestamp(); ok {
		t.Errorf("Int4Value.AsTimestamp() = true")
	}
	if _, ok := v.AsUUID(); ok {
		t.Errorf("Int4Value.AsUUID() = true")
	}
	if _, ok := Null(Int4).AsInt4(); ok {
		t.Errorf("Null.AsInt4() = true")
	}
	if !reflect.DeepEqual(Value{OID: Int4, Data: int32(7)}, v) {
		t.Errorf("unexpected Int4Value: %+v", v)
	}
}

func TestDynamicEncodeVariantsAndErrors(t *testing.T) {
	// Integer conversions across Go numeric types
	if w, err := Encode(Int4, FormatText, int8(-5)); err != nil || string(w.Raw) != "-5" {
		t.Errorf("Encode(Int4, int8) = (%+v, %v)", w, err)
	}
	if w, err := Encode(Int4, FormatText, uint16(42)); err != nil || string(w.Raw) != "42" {
		t.Errorf("Encode(Int4, uint16) = (%+v, %v)", w, err)
	}
	if w, err := Encode(Oid, FormatText, uint32(1043)); err != nil || string(w.Raw) != "1043" {
		t.Errorf("Encode(Oid, uint32) = (%+v, %v)", w, err)
	}
	if w, err := Encode(Float8, FormatText, float32(2.5)); err != nil || string(w.Raw) != "2.5" {
		t.Errorf("Encode(Float8, float32) = (%+v, %v)", w, err)
	}
	u := [16]byte{0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	if w, err := Encode(UUID, FormatBinary, "12345678-9abc-def0-1122-334455667788"); err != nil || !bytes.Equal(w.Raw, u[:]) {
		t.Errorf("Encode(UUID, string) = (%+v, %v)", w, err)
	}
	if w, err := Encode(UUID, FormatBinary, u[:]); err != nil || !bytes.Equal(w.Raw, u[:]) {
		t.Errorf("Encode(UUID, []byte) = (%+v, %v)", w, err)
	}

	// Wire field invalid format errors
	if _, err := AppendWireField(nil, WireValue{Format: Format(9)}); !errors.Is(err, ErrInvalidFormat) {
		t.Errorf("AppendWireField(bad format) = %v", err)
	}
	if _, _, err := ReadWireField([]byte{0, 0, 0, 0}, Format(9)); !errors.Is(err, ErrInvalidFormat) {
		t.Errorf("ReadWireField(bad format) = %v", err)
	}
	if _, err := Decode(Text, WireValue{Format: Format(9)}); !errors.Is(err, ErrInvalidFormat) {
		t.Errorf("Decode(bad format) = %v", err)
	}
}

func TestConcurrentSafety(t *testing.T) {
	ts := time.Date(2026, 12, 23, 2, 30, 0, 456789000, time.UTC)
	u := [16]byte{0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}

	samples := []struct {
		oid  OID
		val  any
		want any
	}{
		{Bool, true, true},
		{Bytea, []byte{0x00, 0xff, 0x10}, []byte{0x00, 0xff, 0x10}},
		{Bytea, []byte{}, []byte{}},
		{Bytea, ([]byte)(nil), nil},
		{Int8, int64(math.MaxInt64), int64(math.MaxInt64)},
		{Int2, int16(math.MinInt16), int16(math.MinInt16)},
		{Int4, int32(math.MinInt32), int32(math.MinInt32)},
		{Text, "concurrent-pgwire", "concurrent-pgwire"},
		{Text, "", ""},
		{Text, nil, nil},
		{Oid, OID(2950), OID(2950)},
		{Float4, float32(12.5), float32(12.5)},
		{Float8, float64(98.75), float64(98.75)},
		{Varchar, "varchar-payload", "varchar-payload"},
		{Timestamp, ts, ts},
		{Timestamptz, ts, ts},
		{UUID, u, u},
	}

	const workers = 16
	const iters = 200

	var wg sync.WaitGroup
	wg.Add(workers)
	for g := 0; g < workers; g++ {
		go func(id int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				s := samples[(id+i)%len(samples)]
				format := Format((id + i) % 2)

				_ = All()
				_, _ = LookupName(s.oid.Name())
				_, _ = LookupCodec(s.oid)

				w, err := Encode(s.oid, format, s.val)
				if err != nil {
					t.Errorf("Encode(%s, %s): %v", s.oid, format, err)
					return
				}
				framed, err := AppendWireField(nil, w)
				if err != nil {
					t.Errorf("AppendWireField: %v", err)
					return
				}
				w2, rest, err := ReadWireField(framed, format)
				if err != nil || len(rest) != 0 {
					t.Errorf("ReadWireField: %v (rest=%d)", err, len(rest))
					return
				}
				dv, err := Decode(s.oid, w2)
				if err != nil {
					t.Errorf("Decode(%s, %s): %v", s.oid, format, err)
					return
				}
				if w.IsNull != dv.IsNull {
					t.Errorf("NULL state mismatch for %s: wire=%v val=%v", s.oid, w.IsNull, dv.IsNull)
					return
				}
				if !dv.IsNull {
					if wantT, ok := s.want.(time.Time); ok {
						gotT, _ := dv.AsTimestamp()
						if !gotT.Equal(wantT) {
							t.Errorf("time mismatch for %s: got %v, want %v", s.oid, gotT, wantT)
							return
						}
					} else if !reflect.DeepEqual(dv.Data, s.want) {
						t.Errorf("value mismatch for %s: got %#v, want %#v", s.oid, dv.Data, s.want)
						return
					}
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestByteaLargeTextAndTimestampYearEdges(t *testing.T) {
	// 8 MiB bytea text encoding must succeed without silent truncation, and >8 MiB must return ErrOverflow.
	in8M := make([]byte, 8388608)
	in8M[0] = 0xab
	in8M[len(in8M)-1] = 0xcd
	enc8M, err := EncodeBytea(in8M, FormatText)
	if err != nil {
		t.Fatalf("EncodeBytea(8MiB, FormatText) err = %v", err)
	}
	if len(enc8M) != 2+2*len(in8M) {
		t.Fatalf("EncodeBytea(8MiB, FormatText) len = %d, want %d", len(enc8M), 2+2*len(in8M))
	}
	if !bytes.HasPrefix(enc8M, []byte(`\xab`)) || !bytes.HasSuffix(enc8M, []byte(`cd`)) {
		t.Fatalf("EncodeBytea(8MiB, FormatText) prefix/suffix mismatch")
	}
	dec8M, err := DecodeBytea(enc8M, FormatText)
	if err != nil || !bytes.Equal(dec8M, in8M) {
		t.Fatalf("DecodeBytea(8MiB, FormatText) err=%v equal=%v", err, bytes.Equal(dec8M, in8M))
	}

	if _, err := EncodeBytea(make([]byte, 8388609), FormatText); !errors.Is(err, ErrOverflow) {
		t.Fatalf("EncodeBytea(8MiB+1, FormatText) err = %v, want ErrOverflow", err)
	}

	// Negative and 5+-digit years must format without unrecovered panic or digit truncation.
	negTS := time.Date(-1, 1, 1, 0, 0, 0, 0, time.UTC)
	if got, err := EncodeTimestamp(negTS, FormatText); err != nil || string(got) != "-0001-01-01 00:00:00" {
		t.Fatalf("EncodeTimestamp(-1, FormatText) = (%q, %v), want (-0001-01-01 00:00:00, nil)", got, err)
	}
	if got, err := EncodeTimestamptz(negTS, FormatText); err != nil || string(got) != "-0001-01-01 00:00:00+00:00" {
		t.Fatalf("EncodeTimestamptz(-1, FormatText) = (%q, %v), want (-0001-01-01 00:00:00+00:00, nil)", got, err)
	}
	fiveDigitTS := time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	if got, err := EncodeTimestamp(fiveDigitTS, FormatText); err != nil || string(got) != "10000-01-01 00:00:00" {
		t.Fatalf("EncodeTimestamp(10000, FormatText) = (%q, %v), want (10000-01-01 00:00:00, nil)", got, err)
	}
	if got, err := EncodeTimestamptz(fiveDigitTS, FormatText); err != nil || string(got) != "10000-01-01 00:00:00+00:00" {
		t.Fatalf("EncodeTimestamptz(10000, FormatText) = (%q, %v), want (10000-01-01 00:00:00+00:00, nil)", got, err)
	}
}
