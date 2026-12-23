package oids

import (
	"fmt"
	"strings"
)

// OID represents a PostgreSQL object identifier (type OID).
type OID uint32

// Standard PostgreSQL type OID constants.
const (
	Bool        OID = 16
	Bytea       OID = 17
	Int8        OID = 20
	Int2        OID = 21
	Int4        OID = 23
	Text        OID = 25
	Oid         OID = 26
	Float4      OID = 700
	Float8      OID = 701
	Varchar     OID = 1043
	Timestamp   OID = 1114
	Timestamptz OID = 1184
	UUID        OID = 2950
)

// Format identifies a PostgreSQL wire protocol v3 parameter or column encoding format.
type Format int16

const (
	// FormatText encodes and decodes values in PostgreSQL text format (0).
	FormatText Format = 0
	// FormatBinary encodes and decodes values in PostgreSQL binary format (1).
	FormatBinary Format = 1
)

// Int16 returns the wire protocol int16 representation of f.
func (f Format) Int16() int16 {
	return int16(f)
}

// Valid reports whether f is a recognized PostgreSQL wire format (FormatText or FormatBinary).
func (f Format) Valid() bool {
	return f == FormatText || f == FormatBinary
}

// String returns a human-readable representation of f.
func (f Format) String() string {
	switch f {
	case FormatText:
		return "text"
	case FormatBinary:
		return "binary"
	default:
		return fmt.Sprintf("format(%d)", f)
	}
}

var oidNames = map[OID]string{
	Bool:        "bool",
	Bytea:       "bytea",
	Int8:        "int8",
	Int2:        "int2",
	Int4:        "int4",
	Text:        "text",
	Oid:         "oid",
	Float4:      "float4",
	Float8:      "float8",
	Varchar:     "varchar",
	Timestamp:   "timestamp",
	Timestamptz: "timestamptz",
	UUID:        "uuid",
}

var nameToOID = map[string]OID{
	"bool":                        Bool,
	"boolean":                     Bool,
	"bytea":                       Bytea,
	"int8":                        Int8,
	"bigint":                      Int8,
	"int2":                        Int2,
	"smallint":                    Int2,
	"int4":                        Int4,
	"int":                         Int4,
	"integer":                     Int4,
	"text":                        Text,
	"oid":                         Oid,
	"float4":                      Float4,
	"real":                        Float4,
	"float8":                      Float8,
	"double precision":            Float8,
	"varchar":                     Varchar,
	"character varying":           Varchar,
	"timestamp":                   Timestamp,
	"timestamp without time zone": Timestamp,
	"timestamptz":                 Timestamptz,
	"timestamp with time zone":    Timestamptz,
	"uuid":                        UUID,
}

var knownOIDs = []OID{
	Bool,
	Bytea,
	Int8,
	Int2,
	Int4,
	Text,
	Oid,
	Float4,
	Float8,
	Varchar,
	Timestamp,
	Timestamptz,
	UUID,
}

// Uint32 returns the underlying uint32 value of o.
func (o OID) Uint32() uint32 {
	return uint32(o)
}

// Name returns the canonical PostgreSQL type name for o, or "oid(<n>)" if unknown.
func (o OID) Name() string {
	if name, ok := oidNames[o]; ok {
		return name
	}
	return fmt.Sprintf("oid(%d)", o)
}

// String implements fmt.Stringer.
func (o OID) String() string {
	return o.Name()
}

// IsKnown reports whether o is one of the built-in PostgreSQL OIDs supported by this package.
func (o OID) IsKnown() bool {
	_, ok := oidNames[o]
	return ok
}

// Name returns the canonical PostgreSQL type name for oid.
func Name(oid OID) string {
	return oid.Name()
}

// LookupName resolves a PostgreSQL type name or SQL alias (case-insensitive) to its OID.
func LookupName(name string) (OID, bool) {
	oid, ok := nameToOID[strings.ToLower(strings.TrimSpace(name))]
	return oid, ok
}

// All returns a fresh slice containing all built-in OIDs in ascending numerical order.
func All() []OID {
	out := make([]OID, len(knownOIDs))
	copy(out, knownOIDs)
	return out
}
