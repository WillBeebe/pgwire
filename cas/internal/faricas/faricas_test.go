package faricas

import (
	"bytes"
	"testing"
)

func TestCasTransitionAndLargeTokens(t *testing.T) {
	ok, err := TryValidateKeyBytes([]byte("k1"))
	if err != nil || !ok {
		t.Fatalf("TryValidateKeyBytes(k1) = (%v, %v), want (true, nil)", ok, err)
	}
	if ok, err := TryValidateKeyBytes([]byte{}); err != nil || ok {
		t.Fatalf("TryValidateKeyBytes(empty) = (%v, %v), want (false, nil)", ok, err)
	}
	if ok, err := TryValidateKeyBytes([]byte{0xff, 0xfe}); err != nil || ok {
		t.Fatalf("TryValidateKeyBytes(invalid utf8) = (%v, %v), want (false, nil)", ok, err)
	}

	if code, err := TryValidateFenceRequest([]byte("k"), []byte("o"), 100); err != nil || code != 0 {
		t.Fatalf("TryValidateFenceRequest(valid) = (%d, %v), want (0, nil)", code, err)
	}
	if code, err := TryValidateFenceRequest([]byte("k"), []byte{}, 100); err != nil || code == 0 {
		t.Fatalf("TryValidateFenceRequest(empty owner) = (%d, %v), want non-zero code", code, err)
	}
	if code, err := TryValidateFenceRequest([]byte("k"), []byte("o"), -1); err != nil || code == 0 {
		t.Fatalf("TryValidateFenceRequest(neg ttl) = (%d, %v), want non-zero code", code, err)
	}

	largeTok := bytes.Repeat([]byte{'t'}, 70*1024)
	out, err := TryEvalCasTransition(CasTransitionReq{
		Key:             []byte("k1"),
		ExpectedVersion: 1,
		ReqFenceEpoch:   2,
		ReqLeaseToken:   largeTok,
		HasEntry:        true,
		CurrVersion:     1,
		EntryEpoch:      2,
		HasLease:        true,
		LeaseEpoch:      2,
		LeaseToken:      largeTok,
		LeaseHasExpiry:  true,
		NowSec:          100,
		NowNsec:         999,
		ExpSec:          100,
		ExpNsec:         1000,
	})
	if err != nil {
		t.Fatalf("TryEvalCasTransition large token failed: %v", err)
	}
	if !out.Ok || out.NextVersion != 2 || out.NextEpoch != 2 {
		t.Fatalf("TryEvalCasTransition large token = %+v, want ok next_version=2 next_epoch=2", out)
	}

	expiredOut, err := TryEvalCasTransition(CasTransitionReq{
		Key:             []byte("k1"),
		ExpectedVersion: 1,
		ReqFenceEpoch:   2,
		ReqLeaseToken:   largeTok,
		HasEntry:        true,
		CurrVersion:     1,
		EntryEpoch:      2,
		HasLease:        true,
		LeaseEpoch:      2,
		LeaseToken:      largeTok,
		LeaseHasExpiry:  true,
		NowSec:          100,
		NowNsec:         1000,
		ExpSec:          100,
		ExpNsec:         1000,
	})
	if err != nil {
		t.Fatalf("TryEvalCasTransition boundary failed: %v", err)
	}
	if expiredOut.Ok || expiredOut.ErrCode != 5 {
		t.Fatalf("TryEvalCasTransition at expiry = %+v, want !ok ErrCode=5", expiredOut)
	}
}

func TestWalHeaderAndEngineLargeOwner(t *testing.T) {
	enc, err := TryEncodeWalHeaderPrefix(WalHeaderEncodeIn{
		Op:           1,
		Flags:        0,
		Seq:          7,
		Epoch:        3,
		EntryVersion: 2,
		ExpiresAt:    -123,
		KeyLen:       2,
		ValLen:       4,
		OwnerLen:     1,
		TokenLen:     0,
		MaxPayload:   64,
	})
	if err != nil || !enc.Ok || len(enc.Header56) != 56 || enc.TotalLen != 71 {
		t.Fatalf("TryEncodeWalHeaderPrefix = (%+v, %v)", enc, err)
	}

	hdr60 := append(append([]byte{}, enc.Header56...), 0, 0, 0, 0)
	dec, err := TryDecodeWalHeader(hdr60, 71, 64, 0)
	if err != nil || !dec.Ok || dec.TornTail || dec.ExpiresAt != -123 || dec.Seq != 7 {
		t.Fatalf("TryDecodeWalHeader(exact) = (%+v, %v)", dec, err)
	}
	torn, err := TryDecodeWalHeader(hdr60, 70, 64, 0)
	if err != nil || !torn.Ok || !torn.TornTail {
		t.Fatalf("TryDecodeWalHeader(torn) = (%+v, %v)", torn, err)
	}

	badOp, err := TryEncodeWalHeaderPrefix(WalHeaderEncodeIn{
		Op: 9, Flags: 0, Seq: 1, KeyLen: 1, ValLen: 1, MaxPayload: 64,
	})
	if err != nil || badOp.Ok {
		t.Fatalf("TryEncodeWalHeaderPrefix(bad op) = (%+v, %v), want !Ok", badOp, err)
	}

	largeOwner := bytes.Repeat([]byte{'o'}, 70*1024)
	largeToken := bytes.Repeat([]byte{'k'}, 70*1024)
	walOk, err := TryEvalWalEngineCas(WalEngineCasIn{
		ExpectedVersion: 2,
		ReqDelete:       true,
		ReqEpoch:        1,
		ReqOwner:        largeOwner,
		ReqToken:        largeToken,
		HasEntry:        true,
		CurrVersion:     2,
		HasLease:        true,
		LeaseEpoch:      1,
		LeaseOwner:      largeOwner,
		LeaseToken:      largeToken,
		LeaseHasExpiry:  true,
		NowSec:          100,
		NowNsec:         500,
		ExpSec:          100,
		ExpNsec:         500,
		CurrSeq:         10,
		ValIsNil:        true,
	})
	if err != nil || !walOk.Ok || walOk.Op != 2 || walOk.Flags != 1 || walOk.NextVersion != 0 || walOk.NextSeq != 11 {
		t.Fatalf("TryEvalWalEngineCas at After boundary = (%+v, %v)", walOk, err)
	}

	walExp, err := TryEvalWalEngineCas(WalEngineCasIn{
		ExpectedVersion: 2,
		ReqEpoch:        1,
		ReqOwner:        largeOwner,
		ReqToken:        largeToken,
		HasEntry:        true,
		CurrVersion:     2,
		HasLease:        true,
		LeaseEpoch:      1,
		LeaseOwner:      largeOwner,
		LeaseToken:      largeToken,
		LeaseHasExpiry:  true,
		NowSec:          100,
		NowNsec:         501,
		ExpSec:          100,
		ExpNsec:         500,
		CurrSeq:         10,
	})
	if err != nil || walExp.Ok || walExp.ErrCode != 10 {
		t.Fatalf("TryEvalWalEngineCas past After boundary = (%+v, %v), want ErrCode=10", walExp, err)
	}
}

func TestRpcFramingAndNilPreservation(t *testing.T) {
	hdr, err := TryEncodeRpcHeader(4, 1, 2, 99, -500, 12, 64)
	if err != nil || !hdr.Ok || len(hdr.Header28) != 28 {
		t.Fatalf("TryEncodeRpcHeader = (%+v, %v)", hdr, err)
	}
	dec, err := TryDecodeRpcHeader(hdr.Header28, 64)
	if err != nil || !dec.Ok || !dec.IsResponse || dec.RequestId != 99 || dec.DeadlineNs != -500 || dec.PayloadLen != 12 {
		t.Fatalf("TryDecodeRpcHeader = (%+v, %v)", dec, err)
	}

	casNilWire, err := TryEncodeRpcCasReq([]byte("k"), 5, true, nil, []byte("tok"), 9)
	if err != nil {
		t.Fatalf("TryEncodeRpcCasReq(nil): %v", err)
	}
	casNilDec, err := TryDecodeRpcCasReq(casNilWire)
	if err != nil || !casNilDec.Ok || !casNilDec.ValIsNil || casNilDec.ExpectedVersion != 5 || casNilDec.FenceEpoch != 9 {
		t.Fatalf("TryDecodeRpcCasReq(nil) = (%+v, %v)", casNilDec, err)
	}

	entEmptyWire, err := TryEncodeRpcEntry([]byte("k"), false, []byte{}, 3, 9, true, 1700000000, 42)
	if err != nil {
		t.Fatalf("TryEncodeRpcEntry(empty): %v", err)
	}
	entEmptyDec, err := TryDecodeRpcEntryAt(entEmptyWire, 0, true)
	if err != nil || !entEmptyDec.Ok || entEmptyDec.ValIsNil || len(entEmptyDec.Val) != 0 || !entEmptyDec.HasTime || entEmptyDec.UnixSec != 1700000000 {
		t.Fatalf("TryDecodeRpcEntryAt(empty) = (%+v, %v)", entEmptyDec, err)
	}

	leaseWire, err := TryEncodeRpcLease([]byte("k"), []byte("o"), 7, []byte("t"), true, 200, 5)
	if err != nil {
		t.Fatalf("TryEncodeRpcLease: %v", err)
	}
	leaseDec, err := TryDecodeRpcLease(leaseWire)
	if err != nil || !leaseDec.Ok || leaseDec.Epoch != 7 || !leaseDec.HasTime || leaseDec.UnixSec != 200 {
		t.Fatalf("TryDecodeRpcLease = (%+v, %v)", leaseDec, err)
	}
	if leaseErr, err := TryDecodeRpcLease(append(leaseWire, 0)); err != nil || leaseErr.Ok {
		t.Fatalf("TryDecodeRpcLease(trailing) = (%+v, %v), want !Ok", leaseErr, err)
	}

	fenceWire, err := TryEncodeRpcFenceReq([]byte("k"), []byte("o"), 11, 5000)
	if err != nil {
		t.Fatalf("TryEncodeRpcFenceReq: %v", err)
	}
	fenceDec, err := TryDecodeRpcFenceReq(fenceWire)
	if err != nil || !fenceDec.Ok || fenceDec.MinEpoch != 11 || fenceDec.TtlNs != 5000 {
		t.Fatalf("TryDecodeRpcFenceReq = (%+v, %v)", fenceDec, err)
	}

	batchErr, err := TryDecodeRpcBatchHeader([]byte{0, 0, 0, 2, 0, 1}, 4)
	if err != nil || batchErr.Ok {
		t.Fatalf("TryDecodeRpcBatchHeader(short) = (%+v, %v), want !Ok", batchErr, err)
	}
}

func TestPgHelpers(t *testing.T) {
	okOut, err := TryPgQuoteTableIdent([]byte(`public.cas"tbl`))
	if err != nil || !okOut.Ok || okOut.Ident != `"public"."cas""tbl"` {
		t.Fatalf("TryPgQuoteTableIdent(valid) = (%+v, %v)", okOut, err)
	}
	badOut, err := TryPgQuoteTableIdent([]byte("a.b.c"))
	if err != nil || badOut.Ok {
		t.Fatalf("TryPgQuoteTableIdent(a.b.c) = (%+v, %v), want !Ok", badOut, err)
	}
}
