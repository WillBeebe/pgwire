package rpc

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"time"

	"github.com/WillBeebe/pgwire/cas"
)

const (
	rpcMagic   uint32 = 0x43415352 // "CASR"
	rpcVersion uint8  = 1

	frameHeaderSize      = 28
	defaultMaxFrameSize  = 64 << 20 // 64 MiB
	nilBytesSentinelLen  = uint32(0xffffffff)
	maxWireKeyCountLimit = 1 << 20
)

const (
	opPing           uint8 = 1
	opGet            uint8 = 2
	opBatchGet       uint8 = 3
	opCompareAndSwap uint8 = 4
	opFenceLease     uint8 = 5
	opCancel         uint8 = 6
)

const (
	flagResponse uint8 = 1 << 0
)

const (
	statusOK               uint8 = 0
	statusNotFound         uint8 = 1
	statusCASMismatch      uint8 = 2
	statusFenced           uint8 = 3
	statusInvalidKey       uint8 = 4
	statusInvalidLease     uint8 = 5
	statusClosed           uint8 = 6
	statusCanceled         uint8 = 7
	statusDeadlineExceeded uint8 = 8
	statusInternal         uint8 = 9
	statusMalformedFrame   uint8 = 10
)

var (
	// ErrServerClosed is returned by Server.Serve after Server.Shutdown or Server.Close.
	ErrServerClosed = errors.New("rpc: server closed")

	// ErrMalformedFrame indicates a corrupt or invalid RPC frame on the wire.
	ErrMalformedFrame = errors.New("rpc: malformed frame")
)

type frameHeader struct {
	Op         uint8
	Flags      uint8
	Status     uint8
	RequestID  uint64
	DeadlineNs int64
	PayloadLen uint32
}

func (h frameHeader) isResponse() bool {
	return h.Flags&flagResponse != 0
}

func readFrame(r io.Reader, maxPayload int) (frameHeader, []byte, error) {
	var buf [frameHeaderSize]byte
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return frameHeader{}, nil, err
	}

	magic := binary.BigEndian.Uint32(buf[0:4])
	if magic != rpcMagic {
		return frameHeader{}, nil, fmt.Errorf("%w: bad magic 0x%08x", ErrMalformedFrame, magic)
	}
	ver := buf[4]
	if ver != rpcVersion {
		return frameHeader{}, nil, fmt.Errorf("%w: unsupported version %d", ErrMalformedFrame, ver)
	}

	hdr := frameHeader{
		Op:         buf[5],
		Flags:      buf[6],
		Status:     buf[7],
		RequestID:  binary.BigEndian.Uint64(buf[8:16]),
		DeadlineNs: int64(binary.BigEndian.Uint64(buf[16:24])),
		PayloadLen: binary.BigEndian.Uint32(buf[24:28]),
	}
	if maxPayload > 0 && int(hdr.PayloadLen) > maxPayload {
		return frameHeader{}, nil, fmt.Errorf("%w: payload length %d exceeds max %d", ErrMalformedFrame, hdr.PayloadLen, maxPayload)
	}

	if hdr.PayloadLen == 0 {
		return hdr, nil, nil
	}
	payload := make([]byte, hdr.PayloadLen)
	if _, err := io.ReadFull(r, payload); err != nil {
		return frameHeader{}, nil, err
	}
	return hdr, payload, nil
}

func writeFrame(w io.Writer, hdr frameHeader, payload []byte, maxPayload int) error {
	if maxPayload > 0 && len(payload) > maxPayload {
		return fmt.Errorf("%w: payload length %d exceeds max %d", ErrMalformedFrame, len(payload), maxPayload)
	}
	if uint64(len(payload)) > math.MaxUint32 {
		return fmt.Errorf("%w: payload length %d overflows uint32", ErrMalformedFrame, len(payload))
	}

	buf := make([]byte, frameHeaderSize+len(payload))
	binary.BigEndian.PutUint32(buf[0:4], rpcMagic)
	buf[4] = rpcVersion
	buf[5] = hdr.Op
	buf[6] = hdr.Flags
	buf[7] = hdr.Status
	binary.BigEndian.PutUint64(buf[8:16], hdr.RequestID)
	binary.BigEndian.PutUint64(buf[16:24], uint64(hdr.DeadlineNs))
	binary.BigEndian.PutUint32(buf[24:28], uint32(len(payload)))
	copy(buf[frameHeaderSize:], payload)
	return writeAll(w, buf)
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		data = data[n:]
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func encodeErrorStatus(err error) (uint8, []byte) {
	if err == nil {
		return statusOK, nil
	}
	var code uint8
	switch {
	case errors.Is(err, cas.ErrNotFound):
		code = statusNotFound
	case errors.Is(err, cas.ErrCASMismatch):
		code = statusCASMismatch
	case errors.Is(err, cas.ErrFenced):
		code = statusFenced
	case errors.Is(err, cas.ErrInvalidKey):
		code = statusInvalidKey
	case errors.Is(err, cas.ErrInvalidLease):
		code = statusInvalidLease
	case errors.Is(err, cas.ErrClosed):
		code = statusClosed
	case errors.Is(err, context.Canceled):
		code = statusCanceled
	case errors.Is(err, context.DeadlineExceeded):
		code = statusDeadlineExceeded
	case errors.Is(err, ErrMalformedFrame):
		code = statusMalformedFrame
	default:
		code = statusInternal
	}
	return code, appendString(nil, err.Error())
}

func decodeStatusError(status uint8, payload []byte) error {
	if status == statusOK {
		return nil
	}
	msg := ""
	if len(payload) > 0 {
		r := wireReader{rem: payload}
		if s, err := r.readString(); err == nil {
			msg = s
		}
	}
	switch status {
	case statusNotFound:
		return wrapSentinel(cas.ErrNotFound, msg)
	case statusCASMismatch:
		return wrapSentinel(cas.ErrCASMismatch, msg)
	case statusFenced:
		return wrapSentinel(cas.ErrFenced, msg)
	case statusInvalidKey:
		return wrapSentinel(cas.ErrInvalidKey, msg)
	case statusInvalidLease:
		return wrapSentinel(cas.ErrInvalidLease, msg)
	case statusClosed:
		return wrapSentinel(cas.ErrClosed, msg)
	case statusCanceled:
		return wrapSentinel(context.Canceled, msg)
	case statusDeadlineExceeded:
		return wrapSentinel(context.DeadlineExceeded, msg)
	case statusMalformedFrame:
		return wrapSentinel(ErrMalformedFrame, msg)
	default:
		if msg == "" {
			return fmt.Errorf("rpc: server internal error (status %d)", status)
		}
		return errors.New(msg)
	}
}

func wrapSentinel(sentinel error, msg string) error {
	if msg == "" || msg == sentinel.Error() {
		return sentinel
	}
	trimmed := strings.TrimPrefix(msg, sentinel.Error()+": ")
	return fmt.Errorf("%w: %s", sentinel, trimmed)
}

func encodeGetRequest(key string) []byte {
	return appendString(make([]byte, 0, 4+len(key)), key)
}

func decodeGetRequest(payload []byte) (string, error) {
	r := wireReader{rem: payload}
	key, err := r.readString()
	if err != nil {
		return "", err
	}
	if len(r.rem) != 0 {
		return "", fmt.Errorf("%w: trailing bytes in get request", ErrMalformedFrame)
	}
	return key, nil
}

func encodeBatchGetRequest(keys []string) []byte {
	size := 4
	for _, k := range keys {
		size += 4 + len(k)
	}
	buf := make([]byte, 0, size)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(keys)))
	for _, k := range keys {
		buf = appendString(buf, k)
	}
	return buf
}

func decodeBatchGetRequest(payload []byte) ([]string, error) {
	r := wireReader{rem: payload}
	count, err := r.readUint32()
	if err != nil {
		return nil, err
	}
	if count > maxWireKeyCountLimit || int(count) > len(r.rem)/4 {
		return nil, fmt.Errorf("%w: invalid batch key count %d", ErrMalformedFrame, count)
	}
	keys := make([]string, count)
	for i := range keys {
		k, err := r.readString()
		if err != nil {
			return nil, err
		}
		keys[i] = k
	}
	if len(r.rem) != 0 {
		return nil, fmt.Errorf("%w: trailing bytes in batch get request", ErrMalformedFrame)
	}
	return keys, nil
}

func encodeBatchGetResponse(entries map[string]cas.Entry) []byte {
	buf := make([]byte, 0, 4+len(entries)*64)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(entries)))
	for _, ent := range entries {
		buf = appendEntry(buf, ent)
	}
	return buf
}

func decodeBatchGetResponse(payload []byte) (map[string]cas.Entry, error) {
	r := wireReader{rem: payload}
	count, err := r.readUint32()
	if err != nil {
		return nil, err
	}
	if count > maxWireKeyCountLimit || int(count) > len(r.rem)/20 {
		return nil, fmt.Errorf("%w: invalid batch entry count %d", ErrMalformedFrame, count)
	}
	out := make(map[string]cas.Entry, count)
	for range count {
		ent, err := r.readEntry()
		if err != nil {
			return nil, err
		}
		out[ent.Key] = ent
	}
	if len(r.rem) != 0 {
		return nil, fmt.Errorf("%w: trailing bytes in batch get response", ErrMalformedFrame)
	}
	return out, nil
}

func encodeCASRequest(req cas.CASRequest) []byte {
	buf := make([]byte, 0, 28+len(req.Key)+len(req.Value)+len(req.LeaseToken))
	buf = appendString(buf, req.Key)
	buf = binary.BigEndian.AppendUint64(buf, req.ExpectedVersion)
	buf = appendBytes(buf, req.Value)
	buf = appendString(buf, req.LeaseToken)
	buf = binary.BigEndian.AppendUint64(buf, req.FenceEpoch)
	return buf
}

func decodeCASRequest(payload []byte) (cas.CASRequest, error) {
	r := wireReader{rem: payload}
	key, err := r.readString()
	if err != nil {
		return cas.CASRequest{}, err
	}
	expVer, err := r.readUint64()
	if err != nil {
		return cas.CASRequest{}, err
	}
	val, err := r.readBytes()
	if err != nil {
		return cas.CASRequest{}, err
	}
	tok, err := r.readString()
	if err != nil {
		return cas.CASRequest{}, err
	}
	epoch, err := r.readUint64()
	if err != nil {
		return cas.CASRequest{}, err
	}
	if len(r.rem) != 0 {
		return cas.CASRequest{}, fmt.Errorf("%w: trailing bytes in CAS request", ErrMalformedFrame)
	}
	return cas.CASRequest{
		Key:             key,
		ExpectedVersion: expVer,
		Value:           val,
		LeaseToken:      tok,
		FenceEpoch:      epoch,
	}, nil
}

func encodeFenceRequest(req cas.FenceRequest) []byte {
	buf := make([]byte, 0, 24+len(req.Key)+len(req.Owner))
	buf = appendString(buf, req.Key)
	buf = appendString(buf, req.Owner)
	buf = binary.BigEndian.AppendUint64(buf, req.MinEpoch)
	buf = binary.BigEndian.AppendUint64(buf, uint64(req.TTL))
	return buf
}

func decodeFenceRequest(payload []byte) (cas.FenceRequest, error) {
	r := wireReader{rem: payload}
	key, err := r.readString()
	if err != nil {
		return cas.FenceRequest{}, err
	}
	owner, err := r.readString()
	if err != nil {
		return cas.FenceRequest{}, err
	}
	minEpoch, err := r.readUint64()
	if err != nil {
		return cas.FenceRequest{}, err
	}
	ttlRaw, err := r.readUint64()
	if err != nil {
		return cas.FenceRequest{}, err
	}
	if len(r.rem) != 0 {
		return cas.FenceRequest{}, fmt.Errorf("%w: trailing bytes in fence request", ErrMalformedFrame)
	}
	return cas.FenceRequest{
		Key:      key,
		Owner:    owner,
		MinEpoch: minEpoch,
		TTL:      time.Duration(int64(ttlRaw)),
	}, nil
}

func encodeEntry(e cas.Entry) []byte {
	return appendEntry(make([]byte, 0, 40+len(e.Key)+len(e.Value)), e)
}

func decodeEntry(payload []byte) (cas.Entry, error) {
	r := wireReader{rem: payload}
	e, err := r.readEntry()
	if err != nil {
		return cas.Entry{}, err
	}
	if len(r.rem) != 0 {
		return cas.Entry{}, fmt.Errorf("%w: trailing bytes in entry", ErrMalformedFrame)
	}
	return e, nil
}

func encodeLease(l cas.Lease) []byte {
	buf := make([]byte, 0, 32+len(l.Key)+len(l.Owner)+len(l.Token))
	buf = appendString(buf, l.Key)
	buf = appendString(buf, l.Owner)
	buf = binary.BigEndian.AppendUint64(buf, l.Epoch)
	buf = appendString(buf, l.Token)
	buf = appendTime(buf, l.ExpiresAt)
	return buf
}

func decodeLease(payload []byte) (cas.Lease, error) {
	r := wireReader{rem: payload}
	key, err := r.readString()
	if err != nil {
		return cas.Lease{}, err
	}
	owner, err := r.readString()
	if err != nil {
		return cas.Lease{}, err
	}
	epoch, err := r.readUint64()
	if err != nil {
		return cas.Lease{}, err
	}
	token, err := r.readString()
	if err != nil {
		return cas.Lease{}, err
	}
	expiresAt, err := r.readTime()
	if err != nil {
		return cas.Lease{}, err
	}
	if len(r.rem) != 0 {
		return cas.Lease{}, fmt.Errorf("%w: trailing bytes in lease", ErrMalformedFrame)
	}
	return cas.Lease{
		Key:       key,
		Owner:     owner,
		Epoch:     epoch,
		Token:     token,
		ExpiresAt: expiresAt,
	}, nil
}

func appendEntry(buf []byte, e cas.Entry) []byte {
	buf = appendString(buf, e.Key)
	buf = appendBytes(buf, e.Value)
	buf = binary.BigEndian.AppendUint64(buf, e.Version)
	buf = binary.BigEndian.AppendUint64(buf, e.Epoch)
	buf = appendTime(buf, e.UpdatedAt)
	return buf
}

func appendString(buf []byte, s string) []byte {
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(s)))
	return append(buf, s...)
}

func appendBytes(buf []byte, b []byte) []byte {
	if b == nil {
		return binary.BigEndian.AppendUint32(buf, nilBytesSentinelLen)
	}
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(b)))
	return append(buf, b...)
}

func appendTime(buf []byte, t time.Time) []byte {
	if t.IsZero() {
		return append(buf, 0)
	}
	u := t.UTC()
	buf = append(buf, 1)
	buf = binary.BigEndian.AppendUint64(buf, uint64(u.Unix()))
	buf = binary.BigEndian.AppendUint32(buf, uint32(u.Nanosecond()))
	return buf
}

type wireReader struct {
	rem []byte
}

func (r *wireReader) readUint32() (uint32, error) {
	if len(r.rem) < 4 {
		return 0, fmt.Errorf("%w: unexpected EOF reading uint32", ErrMalformedFrame)
	}
	v := binary.BigEndian.Uint32(r.rem[:4])
	r.rem = r.rem[4:]
	return v, nil
}

func (r *wireReader) readUint64() (uint64, error) {
	if len(r.rem) < 8 {
		return 0, fmt.Errorf("%w: unexpected EOF reading uint64", ErrMalformedFrame)
	}
	v := binary.BigEndian.Uint64(r.rem[:8])
	r.rem = r.rem[8:]
	return v, nil
}

func (r *wireReader) readString() (string, error) {
	n, err := r.readUint32()
	if err != nil {
		return "", err
	}
	if uint64(n) > uint64(len(r.rem)) {
		return "", fmt.Errorf("%w: string length %d exceeds remaining %d", ErrMalformedFrame, n, len(r.rem))
	}
	s := string(r.rem[:n])
	r.rem = r.rem[n:]
	return s, nil
}

func (r *wireReader) readBytes() ([]byte, error) {
	n, err := r.readUint32()
	if err != nil {
		return nil, err
	}
	if n == nilBytesSentinelLen {
		return nil, nil
	}
	if uint64(n) > uint64(len(r.rem)) {
		return nil, fmt.Errorf("%w: bytes length %d exceeds remaining %d", ErrMalformedFrame, n, len(r.rem))
	}
	if n == 0 {
		return []byte{}, nil
	}
	cp := make([]byte, n)
	copy(cp, r.rem[:n])
	r.rem = r.rem[n:]
	return cp, nil
}

func (r *wireReader) readTime() (time.Time, error) {
	if len(r.rem) < 1 {
		return time.Time{}, fmt.Errorf("%w: unexpected EOF reading time marker", ErrMalformedFrame)
	}
	nonZero := r.rem[0]
	r.rem = r.rem[1:]
	if nonZero == 0 {
		return time.Time{}, nil
	}
	if len(r.rem) < 12 {
		return time.Time{}, fmt.Errorf("%w: unexpected EOF reading time", ErrMalformedFrame)
	}
	sec := int64(binary.BigEndian.Uint64(r.rem[:8]))
	nsec := int64(binary.BigEndian.Uint32(r.rem[8:12]))
	r.rem = r.rem[12:]
	return time.Unix(sec, nsec).UTC(), nil
}

func (r *wireReader) readEntry() (cas.Entry, error) {
	key, err := r.readString()
	if err != nil {
		return cas.Entry{}, err
	}
	val, err := r.readBytes()
	if err != nil {
		return cas.Entry{}, err
	}
	ver, err := r.readUint64()
	if err != nil {
		return cas.Entry{}, err
	}
	epoch, err := r.readUint64()
	if err != nil {
		return cas.Entry{}, err
	}
	updatedAt, err := r.readTime()
	if err != nil {
		return cas.Entry{}, err
	}
	return cas.Entry{
		Key:       key,
		Value:     val,
		Version:   ver,
		Epoch:     epoch,
		UpdatedAt: updatedAt,
	}, nil
}
