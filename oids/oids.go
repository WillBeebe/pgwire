package oids

import "github.com/WillBeebe/pgwire/oids/internal/farioids"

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
	return farioids.IsValidFormat(int16(f))
}

// String returns a human-readable representation of f.
func (f Format) String() string {
	return farioids.FormatName(int16(f))
}

// Uint32 returns the underlying uint32 value of o.
func (o OID) Uint32() uint32 {
	return uint32(o)
}

// Name returns the canonical PostgreSQL type name for o, or "oid(<n>)" if unknown.
func (o OID) Name() string {
	return farioids.OidName(uint32(o))
}

// String implements fmt.Stringer.
func (o OID) String() string {
	return o.Name()
}

// IsKnown reports whether o is one of the built-in PostgreSQL OIDs supported by this package.
func (o OID) IsKnown() bool {
	return farioids.IsKnownOid(uint32(o))
}

// Name returns the canonical PostgreSQL type name for oid.
func Name(oid OID) string {
	return oid.Name()
}

// LookupName resolves a PostgreSQL type name or SQL alias (case-insensitive) to its OID.
func LookupName(name string) (OID, bool) {
	if len(name) > 1024 {
		return 0, false
	}
	opt, err := farioids.TryLookupOidName(name)
	if err != nil || !opt.Some {
		return 0, false
	}
	return OID(opt.Val), true
}

// All returns a fresh slice containing all built-in OIDs in ascending numerical order.
func All() []OID {
	raw := farioids.AllKnownOids()
	out := make([]OID, len(raw))
	for i, id := range raw {
		out[i] = OID(id)
	}
	return out
}
