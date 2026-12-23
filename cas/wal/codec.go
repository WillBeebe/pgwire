package wal

import (
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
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
	payloadLen := len(rec.Key) + len(rec.Value) + len(rec.Owner) + len(rec.Token)
	if maxPayload > 0 && payloadLen > maxPayload {
		return nil, fmt.Errorf("%w: payload size %d exceeds max %d", ErrInvalidRequest, payloadLen, maxPayload)
	}
	if rec.Op == 0 || rec.Op > opCheckpoint {
		return nil, fmt.Errorf("%w: unknown op %d", ErrInvalidRequest, rec.Op)
	}
	if rec.Flags&^knownFlags != 0 {
		return nil, fmt.Errorf("%w: unknown flags 0x%x", ErrInvalidRequest, rec.Flags)
	}

	totalLen := frameHeaderSize + payloadLen + frameCRCSize
	buf := make([]byte, totalLen)

	binary.BigEndian.PutUint32(buf[0:4], walMagic)
	binary.BigEndian.PutUint16(buf[4:6], walFormatVersion)
	buf[6] = byte(rec.Op)
	buf[7] = rec.Flags
	binary.BigEndian.PutUint64(buf[8:16], rec.Seq)
	binary.BigEndian.PutUint64(buf[16:24], rec.Epoch)
	binary.BigEndian.PutUint64(buf[24:32], rec.EntryVersion)
	binary.BigEndian.PutUint64(buf[32:40], uint64(rec.ExpiresAt))
	binary.BigEndian.PutUint32(buf[40:44], uint32(len(rec.Key)))
	binary.BigEndian.PutUint32(buf[44:48], uint32(len(rec.Value)))
	binary.BigEndian.PutUint32(buf[48:52], uint32(len(rec.Owner)))
	binary.BigEndian.PutUint32(buf[52:56], uint32(len(rec.Token)))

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

	magic := binary.BigEndian.Uint32(hdr[0:4])
	if magic != walMagic {
		return frameRecord{}, offset, false, fmt.Errorf("%w: bad magic 0x%08x at offset %d", ErrCorruptLog, magic, offset)
	}
	version := binary.BigEndian.Uint16(hdr[4:6])
	if version != walFormatVersion {
		return frameRecord{}, offset, false, fmt.Errorf("%w: unsupported format version %d at offset %d", ErrCorruptLog, version, offset)
	}

	wantHdrCRC := binary.BigEndian.Uint32(hdr[56:60])
	gotHdrCRC := crc32.Checksum(hdr[0:56], castagnoliTable)
	if wantHdrCRC != gotHdrCRC {
		return frameRecord{}, offset, false, fmt.Errorf("%w: header CRC32C mismatch at offset %d (want 0x%08x, got 0x%08x)", ErrCorruptLog, offset, wantHdrCRC, gotHdrCRC)
	}

	op := recordOp(hdr[6])
	if op < opCASPut || op > opCheckpoint {
		return frameRecord{}, offset, false, fmt.Errorf("%w: invalid op %d at offset %d", ErrCorruptLog, op, offset)
	}
	flags := hdr[7]
	if flags&^knownFlags != 0 {
		return frameRecord{}, offset, false, fmt.Errorf("%w: unknown flags 0x%02x at offset %d", ErrCorruptLog, flags, offset)
	}

	seq := binary.BigEndian.Uint64(hdr[8:16])
	epoch := binary.BigEndian.Uint64(hdr[16:24])
	entryVer := binary.BigEndian.Uint64(hdr[24:32])
	expiresAt := int64(binary.BigEndian.Uint64(hdr[32:40]))
	keyLen := binary.BigEndian.Uint32(hdr[40:44])
	valLen := binary.BigEndian.Uint32(hdr[44:48])
	ownerLen := binary.BigEndian.Uint32(hdr[48:52])
	tokenLen := binary.BigEndian.Uint32(hdr[52:56])

	payloadLen64 := uint64(keyLen) + uint64(valLen) + uint64(ownerLen) + uint64(tokenLen)
	if maxPayload > 0 && payloadLen64 > uint64(maxPayload) {
		return frameRecord{}, offset, false, fmt.Errorf("%w: payload length %d exceeds max %d at offset %d", ErrCorruptLog, payloadLen64, maxPayload, offset)
	}

	totalLenU64 := uint64(frameHeaderSize) + payloadLen64 + uint64(frameCRCSize)
	// Header passed HeaderCRC32C, magic, and version, so the file ending early
	// indicates a torn payload/CRC write at EOF.
	if uint64(remaining) < totalLenU64 {
		return frameRecord{}, offset, true, nil
	}
	totalLen := int64(totalLenU64)

	payloadAndCRC := make([]byte, int(payloadLen64)+frameCRCSize)
	if _, err := readAtFull(r, payloadAndCRC, offset+frameHeaderSize); err != nil {
		return frameRecord{}, offset, false, fmt.Errorf("%w: read payload at %d: %v", ErrCorruptLog, offset, err)
	}

	payloadEnd := int(payloadLen64)
	h := crc32.New(castagnoliTable)
	_, _ = h.Write(hdr[:])
	_, _ = h.Write(payloadAndCRC[:payloadEnd])
	gotCRC := h.Sum32()
	wantCRC := binary.BigEndian.Uint32(payloadAndCRC[payloadEnd:])
	if gotCRC != wantCRC {
		return frameRecord{}, offset, false, fmt.Errorf("%w: CRC32C mismatch at offset %d (want 0x%08x, got 0x%08x)", ErrCorruptLog, offset, wantCRC, gotCRC)
	}

	p := payloadAndCRC[:payloadEnd]
	kEnd := int(keyLen)
	vEnd := kEnd + int(valLen)
	oEnd := vEnd + int(ownerLen)
	tEnd := oEnd + int(tokenLen)

	var val []byte
	if flags&flagNilValue != 0 {
		if valLen != 0 {
			return frameRecord{}, offset, false, fmt.Errorf("%w: nil-value flag set with non-zero value length %d at offset %d", ErrCorruptLog, valLen, offset)
		}
		val = nil
	} else if valLen == 0 {
		val = []byte{}
	} else {
		val = make([]byte, valLen)
		copy(val, p[kEnd:vEnd])
	}

	rec = frameRecord{
		Op:           op,
		Flags:        flags,
		Seq:          seq,
		Epoch:        epoch,
		EntryVersion: entryVer,
		ExpiresAt:    expiresAt,
		Key:          append([]byte(nil), p[:kEnd]...),
		Value:        val,
		Owner:        append([]byte(nil), p[vEnd:oEnd]...),
		Token:        append([]byte(nil), p[oEnd:tEnd]...),
	}
	return rec, offset + totalLen, false, nil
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
