package auth

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	// ErrInvalidUTF8 indicates input was not valid UTF-8.
	ErrInvalidUTF8 = errors.New("auth: invalid UTF-8 string")
	// ErrProhibitedCharacter indicates input contains a character prohibited by SASLPrep (RFC 4013).
	ErrProhibitedCharacter = errors.New("auth: prohibited SASLPrep character")
)

var saslNameReplacer = strings.NewReplacer(
	"=", "=3D",
	",", "=2C",
)

// SASLPrep prepares a username or password string according to RFC 4013
// mapping and prohibited-character rules using only the Go standard library.
//
// Specifically, it validates UTF-8, maps RFC 3454 Table B.1 characters to
// nothing, maps Table C.1.2 non-ASCII space characters to ASCII space (U+0020),
// and rejects characters from RFC 4013 prohibited tables C.2.1 through C.9.
// Note: Go's standard library does not expose Unicode NFKC normalization tables,
// so precomposed/ASCII strings are processed without external NFKC tables.
func SASLPrep(s string) (string, error) {
	if !utf8.ValidString(s) {
		return "", ErrInvalidUTF8
	}

	// Fast path for printable ASCII without control characters.
	asciiClean := true
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x20 || b >= 0x7f {
			asciiClean = false
			break
		}
	}
	if asciiClean {
		return s, nil
	}

	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if isSASLPrepMappedToNothing(r) {
			continue
		}
		if isSASLPrepNonASCIISpace(r) {
			b.WriteByte(' ')
			continue
		}
		if isSASLPrepProhibited(r) {
			return "", fmt.Errorf("%w: U+%04X", ErrProhibitedCharacter, r)
		}
		b.WriteRune(r)
	}
	return b.String(), nil
}

// EscapeSASLName prepares a SCRAM username with SASLPrep and escapes '=' and ','
// as "=3D" and "=2C" per RFC 5802 Section 5.1.
func EscapeSASLName(name string) (string, error) {
	prepped, err := SASLPrep(name)
	if err != nil {
		return "", err
	}
	return saslNameReplacer.Replace(prepped), nil
}

// RFC 3454 Table B.1: commonly mapped to nothing.
func isSASLPrepMappedToNothing(r rune) bool {
	switch {
	case r == 0x00AD,
		r == 0x034F,
		r == 0x1806,
		r >= 0x180B && r <= 0x180D,
		r >= 0x200B && r <= 0x200D,
		r == 0x2060,
		r >= 0xFE00 && r <= 0xFE0F,
		r == 0xFEFF:
		return true
	default:
		return false
	}
}

// RFC 3454 Table C.1.2: non-ASCII space characters (U+200B handled by B.1).
func isSASLPrepNonASCIISpace(r rune) bool {
	switch {
	case r == 0x00A0,
		r == 0x1680,
		r >= 0x2000 && r <= 0x200A,
		r == 0x202F,
		r == 0x205F,
		r == 0x3000:
		return true
	default:
		return false
	}
}

// RFC 4013 Section 2.3 prohibited output tables (C.2.1-C.9).
func isSASLPrepProhibited(r rune) bool {
	// C.2.1 ASCII control characters and C.2.2 non-ASCII control characters.
	if r <= 0x001F || r == 0x007F || (r >= 0x0080 && r <= 0x009F) {
		return true
	}
	switch {
	case r == 0x06DD,
		r == 0x070F,
		r == 0x180E,
		r == 0x2028,
		r == 0x2029,
		r >= 0x2060 && r <= 0x2063,
		r >= 0x206A && r <= 0x206F,
		r >= 0xFFF9 && r <= 0xFFFC,
		r >= 0x1D173 && r <= 0x1D17A:
		return true
	}
	// C.3 Private use.
	if unicode.Is(unicode.Co, r) {
		return true
	}
	// C.4 Non-character code points.
	if (r >= 0xFDD0 && r <= 0xFDEF) || (r&0xFFFF) >= 0xFFFE {
		return true
	}
	// C.5 Surrogate code points.
	if r >= 0xD800 && r <= 0xDFFF {
		return true
	}
	// C.6 Inappropriate for plain text (includes U+FFFD replacement char).
	if r >= 0xFFF9 && r <= 0xFFFD {
		return true
	}
	// C.7 Inappropriate for canonical representation.
	if r >= 0x2FF0 && r <= 0x2FFB {
		return true
	}
	// C.8 Change display properties or deprecated.
	switch {
	case r == 0x0340,
		r == 0x0341,
		r == 0x200E,
		r == 0x200F,
		r >= 0x202A && r <= 0x202E:
		return true
	}
	// C.9 Tagging characters.
	if r == 0xE0001 || (r >= 0xE0020 && r <= 0xE007F) {
		return true
	}
	return false
}
