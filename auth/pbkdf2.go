package auth

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/WillBeebe/pgwire/auth/internal/fariauth"
)

// ErrInvalidPBKDF2Params indicates invalid parameters were passed to PBKDF2SHA256.
var ErrInvalidPBKDF2Params = errors.New("auth: invalid PBKDF2 parameters")

// PBKDF2SHA256 derives a cryptographic key of length keyLen using
// RFC 2898 / RFC 8018 PBKDF2-HMAC-SHA256 via the standard library crypto/pbkdf2.
func PBKDF2SHA256(password, salt []byte, iter, keyLen int) ([]byte, error) {
	if err := mapFariAuthErr(fariauth.ValidatePbkdf2Params(int64(iter), int64(keyLen)), "", fmt.Sprintf("iter=%d keyLen=%d", iter, keyLen)); err != nil {
		return nil, err
	}
	dk, err := pbkdf2.Key(sha256.New, string(password), salt, iter, keyLen)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidPBKDF2Params, err)
	}
	return dk, nil
}
