package auth

import (
	"crypto/md5"
	"encoding/hex"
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
	innerHex := hex.EncodeToString(innerHash.Sum(nil))

	outerHash := md5.New()
	outerHash.Write([]byte(innerHex))
	outerHash.Write(salt[:])
	return "md5" + hex.EncodeToString(outerHash.Sum(nil))
}
