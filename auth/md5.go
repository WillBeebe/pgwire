package auth

import (
	"crypto/md5"

	"github.com/WillBeebe/pgwire/auth/internal/fariauth"
)

// MD5Password computes the PostgreSQL v3 AuthenticationMD5Password response:
//
//	"md5" + hex(md5(hex(md5(password + username)) + salt))
//
// The returned 35-character ASCII string excludes the wire NUL terminator.
func MD5Password(username, password string, salt [4]byte) string {
	innerHash := md5.New()
	innerHash.Write([]byte(password))
	innerHash.Write([]byte(username))
	innerDigest := innerHash.Sum(nil)

	outerInput := fariauth.BuildMd5OuterInput(innerDigest, salt[:])
	outerDigest := md5.Sum(outerInput)
	return fariauth.FormatMd5Password(outerDigest[:])
}
