package rpc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"time"

	"github.com/WillBeebe/pgwire/cas"
	"github.com/WillBeebe/pgwire/cas/internal/faricas"
)

const (
	frameHeaderSize     = 28
	defaultMaxFrameSize = 64 << 20 // 64 MiB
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
	statusOK uint8 = 0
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
	dec, err := faricas.TryDecodeRpcHeader(buf[:], int64(maxPayload))
	if err != nil {
		return frameHeader{}, nil, fmt.Errorf("%w: %v", ErrMalformedFrame, err)
	}
	if !dec.Ok {
		return frameHeader{}, nil, fmt.Errorf("%w: %s (%d)", ErrMalformedFrame, dec.ErrKind, dec.BadVal)
	}

	hdr := frameHeader{
		Op:         dec.Op,
		Flags:      dec.Flags,
		Status:     dec.Status,
		RequestID:  dec.RequestId,
		DeadlineNs: dec.DeadlineNs,
		PayloadLen: uint32(dec.PayloadLen),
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
	enc, err := faricas.TryEncodeRpcHeader(hdr.Op, hdr.Flags, hdr.Status, hdr.RequestID, hdr.DeadlineNs, uint64(len(payload)), int64(maxPayload))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrMalformedFrame, err)
	}
	if !enc.Ok {
		return fmt.Errorf("%w: %s (len=%d)", ErrMalformedFrame, enc.ErrKind, len(payload))
	}

	buf := make([]byte, frameHeaderSize+len(payload))
	copy(buf[:frameHeaderSize], enc.Header28)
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
	var casCode int64
	switch {
	case errors.Is(err, cas.ErrNotFound):
		casCode = 1
	case errors.Is(err, cas.ErrCASMismatch):
		casCode = 2
	case errors.Is(err, cas.ErrFenced):
		casCode = 3
	case errors.Is(err, cas.ErrInvalidKey):
		casCode = 4
	case errors.Is(err, cas.ErrInvalidLease):
		casCode = 5
	case errors.Is(err, cas.ErrClosed):
		casCode = 6
	}
	code := faricas.RpcStatusFromCasErr(
		casCode,
		errors.Is(err, context.Canceled),
		errors.Is(err, context.DeadlineExceeded),
		errors.Is(err, ErrMalformedFrame),
	)
	msgOut, encErr := faricas.TryEncodeRpcStatusMsg([]byte(err.Error()))
	if encErr != nil || !msgOut.Ok {
		return code, nil
	}
	return code, msgOut.Data
}

func decodeStatusError(status uint8, payload []byte) error {
	if status == statusOK {
		return nil
	}
	var msg string
	if rawMsg, err := faricas.TryDecodeRpcStatusMsg(payload); err == nil {
		msg = string(rawMsg)
	}
	switch faricas.RpcStatusToCasErr(status) {
	case 1:
		return wrapSentinel(cas.ErrNotFound, msg)
	case 2:
		return wrapSentinel(cas.ErrCASMismatch, msg)
	case 3:
		return wrapSentinel(cas.ErrFenced, msg)
	case 4:
		return wrapSentinel(cas.ErrInvalidKey, msg)
	case 5:
		return wrapSentinel(cas.ErrInvalidLease, msg)
	case 6:
		return wrapSentinel(cas.ErrClosed, msg)
	case 7:
		return wrapSentinel(context.Canceled, msg)
	case 8:
		return wrapSentinel(context.DeadlineExceeded, msg)
	case 10:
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

func rpcEncodeOut(out faricas.RpcBytesOut, err error, maxPayload int) ([]byte, error) {
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedFrame, err)
	}
	if !out.Ok {
		if maxPayload > 0 {
			return nil, fmt.Errorf("%w: %s (max=%d)", ErrMalformedFrame, out.ErrMsg, maxPayload)
		}
		return nil, fmt.Errorf("%w: %s", ErrMalformedFrame, out.ErrMsg)
	}
	return out.Data, nil
}

func encodeGetRequest(key string, maxPayload int) ([]byte, error) {
	out, err := faricas.TryEncodeRpcGetReq([]byte(key), int64(maxPayload))
	return rpcEncodeOut(out, err, maxPayload)
}

func decodeGetRequest(payload []byte) (string, error) {
	out, err := faricas.TryDecodeRpcGetReq(payload)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrMalformedFrame, err)
	}
	if !out.Ok {
		return "", fmt.Errorf("%w: %s", ErrMalformedFrame, out.ErrMsg)
	}
	return string(out.Data), nil
}

func encodeBatchGetRequest(keys []string, maxPayload int) ([]byte, error) {
	if uint64(len(keys)) > math.MaxUint32 {
		return nil, fmt.Errorf("%w: batch key count %d overflows uint32", ErrMalformedFrame, len(keys))
	}
	size := uint64(4)
	for _, k := range keys {
		if uint64(len(k)) > math.MaxUint32 {
			return nil, fmt.Errorf("%w: key length %d overflows uint32", ErrMalformedFrame, len(k))
		}
		size += 4 + uint64(len(k))
		if maxPayload > 0 && size > uint64(maxPayload) {
			return nil, fmt.Errorf("%w: payload_exceeds_max (max=%d)", ErrMalformedFrame, maxPayload)
		}
		if size > math.MaxUint32 {
			return nil, fmt.Errorf("%w: payload_overflows_u32 (len=%d)", ErrMalformedFrame, size)
		}
	}
	buf := make([]byte, 0, int(size))
	buf = append(buf, faricas.EncodeU32Be(uint32(len(keys)))...)
	for _, k := range keys {
		buf = append(buf, faricas.EncodeU32Be(uint32(len(k)))...)
		buf = append(buf, k...)
	}
	return buf, nil
}

func decodeBatchGetRequest(payload []byte) ([]string, error) {
	hdr, err := faricas.TryDecodeRpcBatchHeader(payload, 4)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedFrame, err)
	}
	if !hdr.Ok {
		return nil, fmt.Errorf("%w: %s (%d)", ErrMalformedFrame, hdr.ErrMsg, hdr.Count)
	}
	keys := make([]string, hdr.Count)
	pos := hdr.NextPos
	for i := range keys {
		item, err := faricas.TryDecodeRpcStringAt(payload, pos)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrMalformedFrame, err)
		}
		if !item.Ok {
			return nil, fmt.Errorf("%w: %s", ErrMalformedFrame, item.ErrMsg)
		}
		keys[i] = string(item.Data)
		pos = item.NextPos
	}
	if int(pos) != len(payload) {
		return nil, fmt.Errorf("%w: trailing bytes in batch get request", ErrMalformedFrame)
	}
	return keys, nil
}

func encodeBatchGetResponse(entries map[string]cas.Entry, maxPayload int) ([]byte, error) {
	if uint64(len(entries)) > math.MaxUint32 {
		return nil, fmt.Errorf("%w: batch entry count %d overflows uint32", ErrMalformedFrame, len(entries))
	}
	buf := make([]byte, 0, 4+len(entries)*64)
	buf = append(buf, faricas.EncodeU32Be(uint32(len(entries)))...)
	for _, ent := range entries {
		eb, err := encodeEntry(ent, maxPayload)
		if err != nil {
			return nil, err
		}
		if maxPayload > 0 && uint64(len(buf))+uint64(len(eb)) > uint64(maxPayload) {
			return nil, fmt.Errorf("%w: payload_exceeds_max (max=%d)", ErrMalformedFrame, maxPayload)
		}
		if uint64(len(buf))+uint64(len(eb)) > math.MaxUint32 {
			return nil, fmt.Errorf("%w: payload_overflows_u32", ErrMalformedFrame)
		}
		buf = append(buf, eb...)
	}
	return buf, nil
}

func decodeBatchGetResponse(payload []byte) (map[string]cas.Entry, error) {
	hdr, err := faricas.TryDecodeRpcBatchHeader(payload, 20)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedFrame, err)
	}
	if !hdr.Ok {
		return nil, fmt.Errorf("%w: %s (%d)", ErrMalformedFrame, hdr.ErrMsg, hdr.Count)
	}
	out := make(map[string]cas.Entry, hdr.Count)
	pos := hdr.NextPos
	for range hdr.Count {
		res, err := faricas.TryDecodeRpcEntryAt(payload, pos, false)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrMalformedFrame, err)
		}
		if !res.Ok {
			return nil, fmt.Errorf("%w: %s", ErrMalformedFrame, res.ErrMsg)
		}
		out[string(res.Key)] = entryFromFaricas(res)
		pos = res.NextPos
	}
	if int(pos) != len(payload) {
		return nil, fmt.Errorf("%w: trailing bytes in batch get response", ErrMalformedFrame)
	}
	return out, nil
}

func encodeCASRequest(req cas.CASRequest, maxPayload int) ([]byte, error) {
	out, err := faricas.TryEncodeRpcCasReq([]byte(req.Key), req.ExpectedVersion, req.Value == nil, req.Value, []byte(req.LeaseToken), req.FenceEpoch, int64(maxPayload))
	return rpcEncodeOut(out, err, maxPayload)
}

func decodeCASRequest(payload []byte) (cas.CASRequest, error) {
	out, err := faricas.TryDecodeRpcCasReq(payload)
	if err != nil {
		return cas.CASRequest{}, fmt.Errorf("%w: %v", ErrMalformedFrame, err)
	}
	if !out.Ok {
		return cas.CASRequest{}, fmt.Errorf("%w: %s", ErrMalformedFrame, out.ErrMsg)
	}
	return cas.CASRequest{
		Key:             string(out.Key),
		ExpectedVersion: out.ExpectedVersion,
		Value:           bytesFromFaricas(out.ValIsNil, out.Val),
		LeaseToken:      string(out.LeaseToken),
		FenceEpoch:      out.FenceEpoch,
	}, nil
}

func encodeFenceRequest(req cas.FenceRequest, maxPayload int) ([]byte, error) {
	out, err := faricas.TryEncodeRpcFenceReq([]byte(req.Key), []byte(req.Owner), req.MinEpoch, int64(req.TTL), int64(maxPayload))
	return rpcEncodeOut(out, err, maxPayload)
}

func decodeFenceRequest(payload []byte) (cas.FenceRequest, error) {
	out, err := faricas.TryDecodeRpcFenceReq(payload)
	if err != nil {
		return cas.FenceRequest{}, fmt.Errorf("%w: %v", ErrMalformedFrame, err)
	}
	if !out.Ok {
		return cas.FenceRequest{}, fmt.Errorf("%w: %s", ErrMalformedFrame, out.ErrMsg)
	}
	return cas.FenceRequest{
		Key:      string(out.Key),
		Owner:    string(out.Owner),
		MinEpoch: out.MinEpoch,
		TTL:      time.Duration(out.TtlNs),
	}, nil
}

func encodeEntry(e cas.Entry, maxPayload int) ([]byte, error) {
	hasTime := !e.UpdatedAt.IsZero()
	var sec, nsec int64
	if hasTime {
		u := e.UpdatedAt.UTC()
		sec = u.Unix()
		nsec = int64(u.Nanosecond())
	}
	out, err := faricas.TryEncodeRpcEntry([]byte(e.Key), e.Value == nil, e.Value, e.Version, e.Epoch, hasTime, sec, nsec, int64(maxPayload))
	return rpcEncodeOut(out, err, maxPayload)
}

func decodeEntry(payload []byte) (cas.Entry, error) {
	out, err := faricas.TryDecodeRpcEntryAt(payload, 0, true)
	if err != nil {
		return cas.Entry{}, fmt.Errorf("%w: %v", ErrMalformedFrame, err)
	}
	if !out.Ok {
		return cas.Entry{}, fmt.Errorf("%w: %s", ErrMalformedFrame, out.ErrMsg)
	}
	return entryFromFaricas(out), nil
}

func encodeLease(l cas.Lease, maxPayload int) ([]byte, error) {
	hasTime := !l.ExpiresAt.IsZero()
	var sec, nsec int64
	if hasTime {
		u := l.ExpiresAt.UTC()
		sec = u.Unix()
		nsec = int64(u.Nanosecond())
	}
	out, err := faricas.TryEncodeRpcLease([]byte(l.Key), []byte(l.Owner), l.Epoch, []byte(l.Token), hasTime, sec, nsec, int64(maxPayload))
	return rpcEncodeOut(out, err, maxPayload)
}

func decodeLease(payload []byte) (cas.Lease, error) {
	out, err := faricas.TryDecodeRpcLease(payload)
	if err != nil {
		return cas.Lease{}, fmt.Errorf("%w: %v", ErrMalformedFrame, err)
	}
	if !out.Ok {
		return cas.Lease{}, fmt.Errorf("%w: %s", ErrMalformedFrame, out.ErrMsg)
	}
	var expiresAt time.Time
	if out.HasTime {
		expiresAt = time.Unix(out.UnixSec, out.Nsec).UTC()
	}
	return cas.Lease{
		Key:       string(out.Key),
		Owner:     string(out.Owner),
		Epoch:     out.Epoch,
		Token:     string(out.Token),
		ExpiresAt: expiresAt,
	}, nil
}

func entryFromFaricas(out faricas.RpcEntryAtOut) cas.Entry {
	var updatedAt time.Time
	if out.HasTime {
		updatedAt = time.Unix(out.UnixSec, out.Nsec).UTC()
	}
	return cas.Entry{
		Key:       string(out.Key),
		Value:     bytesFromFaricas(out.ValIsNil, out.Val),
		Version:   out.Version,
		Epoch:     out.Epoch,
		UpdatedAt: updatedAt,
	}
}

func bytesFromFaricas(isNil bool, b []byte) []byte {
	if isNil {
		return nil
	}
	if len(b) == 0 {
		return []byte{}
	}
	return cas.CloneBytes(b)
}
