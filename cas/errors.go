package cas

import "errors"

var (
	// ErrNotFound is returned by Get when the requested key does not exist.
	ErrNotFound = errors.New("cas: key not found")

	// ErrCASMismatch is returned by CompareAndSwap when the key's current
	// version does not match ExpectedVersion (including ExpectedVersion == 0
	// when the key already exists, or ExpectedVersion > 0 when absent).
	ErrCASMismatch = errors.New("cas: compare-and-swap version mismatch")

	// ErrFenced is returned when a CompareAndSwap carries a stale FenceEpoch
	// below the key's current epoch, or omits both FenceEpoch and LeaseToken
	// when writing to a key whose epoch has already been fenced.
	ErrFenced = errors.New("cas: writer fenced by newer epoch")

	// ErrInvalidKey is returned when a key is empty, contains a NUL byte,
	// or is not valid UTF-8.
	ErrInvalidKey = errors.New("cas: invalid key")

	// ErrInvalidLease is returned when a FenceRequest has invalid parameters
	// (empty owner or non-positive TTL) or when a CompareAndSwap fails lease
	// token, lease epoch, or expiration validation.
	ErrInvalidLease = errors.New("cas: invalid or expired lease")

	// ErrClosed is returned when a Store operation is called after the store
	// has been closed.
	ErrClosed = errors.New("cas: store closed")
)
