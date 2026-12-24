package auth

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/WillBeebe/pgwire/auth/internal/fariauth"
)

var (
	// ErrInvalidUTF8 indicates input was not valid UTF-8.
	ErrInvalidUTF8 = errors.New("auth: invalid UTF-8 string")
	// ErrProhibitedCharacter indicates input contains a character prohibited by SASLPrep (RFC 4013).
	ErrProhibitedCharacter = errors.New("auth: prohibited SASLPrep character")
)

const saslPrepChunkBytes = 65536

// SASLPrep prepares a username or password string according to RFC 4013
// mapping and prohibited-character rules using only the Go standard library.
//
// Specifically, it validates UTF-8, maps RFC 3454 Table B.1 characters to
// nothing, maps Table C.1.2 non-ASCII space characters to ASCII space (U+0020),
// and rejects characters from RFC 4013 prohibited tables C.2.1 through C.9.
// Note: Go's standard library does not expose Unicode NFKC normalization tables,
// so precomposed/ASCII strings are processed without external NFKC tables.
func SASLPrep(s string) (string, error) {
	return runFariSASLPrep(s, false)
}

// EscapeSASLName prepares a SCRAM username with SASLPrep and escapes '=' and ','
// as "=3D" and "=2C" per RFC 5802 Section 5.1.
func EscapeSASLName(name string) (string, error) {
	return runFariSASLPrep(name, true)
}

func runFariSASLPrep(s string, escape bool) (string, error) {
	if !utf8.ValidString(s) {
		return "", ErrInvalidUTF8
	}
	if len(s) <= saslPrepChunkBytes {
		return runFariSASLPrepChunk([]byte(s), escape)
	}
	var out strings.Builder
	out.Grow(len(s))
	for off := 0; off < len(s); {
		end := off + saslPrepChunkBytes
		if end >= len(s) {
			end = len(s)
		} else {
			for end > off && !utf8.RuneStart(s[end]) {
				end--
			}
		}
		piece, err := runFariSASLPrepChunk([]byte(s[off:end]), escape)
		if err != nil {
			return "", err
		}
		out.WriteString(piece)
		off = end
	}
	return out.String(), nil
}

func runFariSASLPrepChunk(chunk []byte, escape bool) (string, error) {
	var (
		res fariauth.SASLPrepResult
		err error
	)
	if escape {
		res, err = fariauth.TryEscapeSaslNameBytes(chunk)
	} else {
		res, err = fariauth.TrySaslprepBytes(chunk)
	}
	if err != nil {
		return "", fmt.Errorf("auth: SASLPrep failure: %w", err)
	}
	if err := mapFariSASLErr(res); err != nil {
		return "", err
	}
	return res.Value, nil
}

func mapFariSASLErr(res fariauth.SASLPrepResult) error {
	switch res.Err.Tag {
	case "AuthOk":
		return nil
	case "AuthInvalidUTF8":
		return ErrInvalidUTF8
	case "AuthProhibitedCharacter":
		return fmt.Errorf("%w: U+%04X", ErrProhibitedCharacter, res.ProhibitedCp)
	default:
		return mapFariAuthErr(res.Err, "", "saslprep")
	}
}
