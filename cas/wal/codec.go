package wal

import (
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"

	"github.com/WillBeebe/pgwire/cas/internal/faricas"
)

const (
	// WALFileName is the primary write-ahead log file created inside the WAL directory.
	WALFileName = "wal.log"

	walMagic         uint32 = 0x5047574C // "PGWL"
	walFormatVersion uint16 = 1

	frameHeaderSize      = 60
	frameCRCSize         = 4
	defaultMaxRecordSize = 64 << 20 // 64 MiB
)

type recordOp uint8

const (
	opCASPut     recordOp = 1
	opCASDelete  recordOp = 2
	opFence      recordOp = 3
	opCheckpoint recordOp = 4
)

const (
	flagNilValue uint8 = 1 << 0
	knownFlags         = flagNilValue
)

var castagnoliTable = crc32.MakeTable(crc32.Castagnoli)

type frameRecord struct {
	Op           recordOp
	Flags        uint8
	Seq          uint64
	Epoch        uint64
	EntryVersion uint64
	ExpiresAt    int64
	Key          []byte
	Value        []byte
	Owner        []byte
	Token        []byte
}

func encodeFrame(rec frameRecord, maxPayload int) ([]byte, error) {
	enc, err := faricas.TryEncodeWalHeaderPrefix(faricas.WalHeaderEncodeIn{
		Op:           uint8(rec.Op),
		Flags:        rec.Flags,
		Seq:          rec.Seq,
		Epoch:        rec.Epoch,
		EntryVersion: rec.EntryVersion,
		ExpiresAt:    rec.ExpiresAt,
		KeyLen:       uint64(len(rec.Key)),
		ValLen:       uint64(len(rec.Value)),
		OwnerLen:     uint64(len(rec.Owner)),
		TokenLen:     uint64(len(rec.Token)),
		MaxPayload:   int64(maxPayload),
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	if !enc.Ok {
		return nil, fmt.Errorf("%w: %s", ErrInvalidRequest, enc.ErrMsg)
	}

	buf := make([]byte, enc.TotalLen)
	copy(buf[:56], enc.Header56)

	headerCRC := crc32.Checksum(buf[0:56], castagnoliTable)
	binary.BigEndian.PutUint32(buf[56:60], headerCRC)

	pos := frameHeaderSize
	pos += copy(buf[pos:], rec.Key)
	pos += copy(buf[pos:], rec.Value)
	pos += copy(buf[pos:], rec.Owner)
	pos += copy(buf[pos:], rec.Token)

	fullCRC := crc32.Checksum(buf[:pos], castagnoliTable)
	binary.BigEndian.PutUint32(buf[pos:], fullCRC)
	return buf, nil
}

// readNextFrame reads and validates a single framed record at offset.
// If a torn/partial write is detected at EOF, tornTail=true and err=nil are returned.
// Any complete-frame CRC failure or invalid mid-log header fails closed with ErrCorruptLog.
func readNextFrame(r io.ReaderAt, offset, fileSize int64, maxPayload int) (rec frameRecord, nextOffset int64, tornTail bool, err error) {
	if offset == fileSize {
		return frameRecord{}, offset, false, io.EOF
	}
	remaining := fileSize - offset
	if remaining < frameHeaderSize {
		return frameRecord{}, offset, true, nil
	}

	var hdr [frameHeaderSize]byte
	if _, err := readAtFull(r, hdr[:], offset); err != nil {
		return frameRecord{}, offset, false, fmt.Errorf("%w: read header at %d: %v", ErrCorruptLog, offset, err)
	}

	// If the remaining tail starts with zero bytes, verify whether the rest of
	// the file is an uninitialized zero-filled tail from crash/preallocation.
	if hdr[0] == 0 {
		allZero, err := isAllZero(r, offset, remaining)
		if err != nil {
			return frameRecord{}, offset, false, fmt.Errorf("%w: check zero tail at %d: %v", ErrCorruptLog, offset, err)
		}
		if allZero {
			return frameRecord{}, offset, true, nil
		}
	}

	gotHdrCRC := crc32.Checksum(hdr[0:56], castagnoliTable)
	dec, err := faricas.TryDecodeWalHeader(hdr[:], remaining, int64(maxPayload), gotHdrCRC)
	if err != nil {
		return frameRecord{}, offset, false, fmt.Errorf("%w: header decode at %d: %v", ErrCorruptLog, offset, err)
	}
	if !dec.Ok {
		return frameRecord{}, offset, false, fmt.Errorf("%w: %s at offset %d", ErrCorruptLog, dec.ErrKind, offset)
	}
	if dec.TornTail {
		return frameRecord{}, offset, true, nil
	}

	payloadAndCRC := make([]byte, int(dec.PayloadLen)+frameCRCSize)
	if _, err := readAtFull(r, payloadAndCRC, offset+frameHeaderSize); err != nil {
		return frameRecord{}, offset, false, fmt.Errorf("%w: read payload at %d: %v", ErrCorruptLog, offset, err)
	}

	payloadEnd := int(dec.PayloadLen)
	h := crc32.New(castagnoliTable)
	_, _ = h.Write(hdr[:])
	_, _ = h.Write(payloadAndCRC[:payloadEnd])
	gotCRC := h.Sum32()
	wantCRC := binary.BigEndian.Uint32(payloadAndCRC[payloadEnd:])
	if gotCRC != wantCRC {
		return frameRecord{}, offset, false, fmt.Errorf("%w: CRC32C mismatch at offset %d (want 0x%08x, got 0x%08x)", ErrCorruptLog, offset, wantCRC, gotCRC)
	}
	if !faricas.ValidateWalPayloadFlags(dec.Flags, dec.ValLen) {
		return frameRecord{}, offset, false, fmt.Errorf("%w: nil-value flag set with non-zero value length %d at offset %d", ErrCorruptLog, dec.ValLen, offset)
	}

	p := payloadAndCRC[:payloadEnd]
	kEnd := int(dec.KeyLen)
	vEnd := kEnd + int(dec.ValLen)
	oEnd := vEnd + int(dec.OwnerLen)
	tEnd := oEnd + int(dec.TokenLen)

	var val []byte
	if dec.Flags&flagNilValue != 0 {
		val = nil
	} else if dec.ValLen == 0 {
		val = []byte{}
	} else {
		val = make([]byte, dec.ValLen)
		copy(val, p[kEnd:vEnd])
	}

	rec = frameRecord{
		Op:           recordOp(dec.Op),
		Flags:        dec.Flags,
		Seq:          dec.Seq,
		Epoch:        dec.Epoch,
		EntryVersion: dec.EntryVersion,
		ExpiresAt:    dec.ExpiresAt,
		Key:          append([]byte(nil), p[:kEnd]...),
		Value:        val,
		Owner:        append([]byte(nil), p[vEnd:oEnd]...),
		Token:        append([]byte(nil), p[oEnd:tEnd]...),
	}
	return rec, offset + int64(dec.TotalLen), false, nil
}

func readAtFull(r io.ReaderAt, buf []byte, off int64) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := r.ReadAt(buf[total:], off+int64(total))
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func isAllZero(r io.ReaderAt, offset, length int64) (bool, error) {
	var scratch [4096]byte
	pos := int64(0)
	for pos < length {
		chunk := len(scratch)
		if rem := length - pos; rem < int64(chunk) {
			chunk = int(rem)
		}
		if _, err := readAtFull(r, scratch[:chunk], offset+pos); err != nil {
			return false, err
		}
		for _, b := range scratch[:chunk] {
			if b != 0 {
				return false, nil
			}
		}
		pos += int64(chunk)
	}
	return true, nil
}
