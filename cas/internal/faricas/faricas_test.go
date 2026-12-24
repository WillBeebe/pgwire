package faricas

import (
	"bytes"
	"math"
	"strings"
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

	casNilWire, err := TryEncodeRpcCasReq([]byte("k"), 5, true, nil, []byte("tok"), 9, 64<<20)
	if err != nil || !casNilWire.Ok {
		t.Fatalf("TryEncodeRpcCasReq(nil) = (%+v, %v)", casNilWire, err)
	}
	casNilDec, err := TryDecodeRpcCasReq(casNilWire.Data)
	if err != nil || !casNilDec.Ok || !casNilDec.ValIsNil || casNilDec.ExpectedVersion != 5 || casNilDec.FenceEpoch != 9 {
		t.Fatalf("TryDecodeRpcCasReq(nil) = (%+v, %v)", casNilDec, err)
	}

	entEmptyWire, err := TryEncodeRpcEntry([]byte("k"), false, []byte{}, 3, 9, true, 1700000000, 42, 64<<20)
	if err != nil || !entEmptyWire.Ok {
		t.Fatalf("TryEncodeRpcEntry(empty) = (%+v, %v)", entEmptyWire, err)
	}
	entEmptyDec, err := TryDecodeRpcEntryAt(entEmptyWire.Data, 0, true)
	if err != nil || !entEmptyDec.Ok || entEmptyDec.ValIsNil || len(entEmptyDec.Val) != 0 || !entEmptyDec.HasTime || entEmptyDec.UnixSec != 1700000000 {
		t.Fatalf("TryDecodeRpcEntryAt(empty) = (%+v, %v)", entEmptyDec, err)
	}

	leaseWire, err := TryEncodeRpcLease([]byte("k"), []byte("o"), 7, []byte("t"), true, 200, 5, 64<<20)
	if err != nil || !leaseWire.Ok {
		t.Fatalf("TryEncodeRpcLease = (%+v, %v)", leaseWire, err)
	}
	leaseDec, err := TryDecodeRpcLease(leaseWire.Data)
	if err != nil || !leaseDec.Ok || leaseDec.Epoch != 7 || !leaseDec.HasTime || leaseDec.UnixSec != 200 {
		t.Fatalf("TryDecodeRpcLease = (%+v, %v)", leaseDec, err)
	}
	if leaseErr, err := TryDecodeRpcLease(append(append([]byte{}, leaseWire.Data...), 0)); err != nil || leaseErr.Ok {
		t.Fatalf("TryDecodeRpcLease(trailing) = (%+v, %v), want !Ok", leaseErr, err)
	}

	fenceWire, err := TryEncodeRpcFenceReq([]byte("k"), []byte("o"), 11, 5000, 64<<20)
	if err != nil || !fenceWire.Ok {
		t.Fatalf("TryEncodeRpcFenceReq = (%+v, %v)", fenceWire, err)
	}
	fenceDec, err := TryDecodeRpcFenceReq(fenceWire.Data)
	if err != nil || !fenceDec.Ok || fenceDec.MinEpoch != 11 || fenceDec.TtlNs != 5000 {
		t.Fatalf("TryDecodeRpcFenceReq = (%+v, %v)", fenceDec, err)
	}

	batchErr, err := TryDecodeRpcBatchHeader([]byte{0, 0, 0, 2, 0, 1}, 4)
	if err != nil || batchErr.Ok {
		t.Fatalf("TryDecodeRpcBatchHeader(short) = (%+v, %v), want !Ok", batchErr, err)
	}

	// Guard uint64 pos+4 overflow on decode helpers.
	if sErr, err := TryDecodeRpcStringAt([]byte{0, 0, 0, 0}, math.MaxUint64); err != nil || sErr.Ok {
		t.Fatalf("TryDecodeRpcStringAt(MaxUint64) = (%+v, %v), want !Ok", sErr, err)
	}
	if eErr, err := TryDecodeRpcEntryAt([]byte{0, 0, 0, 0}, math.MaxUint64, false); err != nil || eErr.Ok {
		t.Fatalf("TryDecodeRpcEntryAt(MaxUint64) = (%+v, %v), want !Ok", eErr, err)
	}
}

func TestRpcEncodeOverflowAndBounds(t *testing.T) {
	// Repro A: >64 MiB value with default 64 MiB maxPayload fails explicitly without truncation.
	over64 := make([]byte, (64<<20)+1)
	outA, err := TryEncodeRpcCasReq([]byte("k"), 0, false, over64, nil, 0, 64<<20)
	if err != nil {
		t.Fatalf("TryEncodeRpcCasReq(64MiB+1, max=64MiB) trap err = %v", err)
	}
	if outA.Ok || outA.ErrMsg != "payload_exceeds_max" {
		t.Fatalf("TryEncodeRpcCasReq(64MiB+1, max=64MiB) = %+v, want !Ok payload_exceeds_max", outA)
	}

	// Repro B: Key=64 MiB + Value=64 MiB overflows 128 MiB buffer; must fail explicitly (never drop Value).
	buf64 := make([]byte, 64<<20)
	outB, err := TryEncodeRpcCasReq(buf64, 1, false, buf64, nil, 0, 0)
	if err != nil {
		t.Fatalf("TryEncodeRpcCasReq(64MiB+64MiB) trap err = %v", err)
	}
	if outB.Ok || outB.ErrMsg != "payload_exceeds_max_buffer" {
		t.Fatalf("TryEncodeRpcCasReq(64MiB+64MiB) = %+v, want !Ok payload_exceeds_max_buffer", outB)
	}

	// >64 MiB value with larger maxPayload succeeds and round-trips cleanly.
	val65 := make([]byte, 65<<20)
	val65[0] = 0xAB
	val65[len(val65)-1] = 0xCD
	outC, err := TryEncodeRpcCasReq([]byte("k"), 2, false, val65, []byte("tok"), 3, 70<<20)
	if err != nil || !outC.Ok {
		t.Fatalf("TryEncodeRpcCasReq(65MiB, max=70MiB) = (ok=%v errMsg=%q, err=%v)", outC.Ok, outC.ErrMsg, err)
	}
	decC, err := TryDecodeRpcCasReq(outC.Data)
	if err != nil || !decC.Ok || len(decC.Val) != len(val65) || decC.Val[0] != 0xAB || decC.Val[len(decC.Val)-1] != 0xCD {
		t.Fatalf("TryDecodeRpcCasReq(65MiB) failed: ok=%v len=%d err=%v", decC.Ok, len(decC.Val), err)
	}

	// Explicit maxPayload rejection on get/fence/entry/lease encoders.
	if g, err := TryEncodeRpcGetReq([]byte("0123456789"), 8); err != nil || g.Ok {
		t.Fatalf("TryEncodeRpcGetReq overflow = (%+v, %v), want !Ok", g, err)
	}
	if f, err := TryEncodeRpcFenceReq([]byte("k"), []byte("owner"), 1, 10, 16); err != nil || f.Ok {
		t.Fatalf("TryEncodeRpcFenceReq overflow = (%+v, %v), want !Ok", f, err)
	}
	if e, err := TryEncodeRpcEntry([]byte("k"), false, []byte("0123456789"), 1, 0, false, 0, 0, 24); err != nil || e.Ok {
		t.Fatalf("TryEncodeRpcEntry overflow = (%+v, %v), want !Ok", e, err)
	}
	if l, err := TryEncodeRpcLease([]byte("k"), []byte("owner"), 1, []byte("token"), false, 0, 0, 20); err != nil || l.Ok {
		t.Fatalf("TryEncodeRpcLease overflow = (%+v, %v), want !Ok", l, err)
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

	// Defect 1: SSLMode > 32B, invalid UTF-8, and unknown modes fail cleanly via TryPgValidatePoolConfig.
	if _, err := TryPgValidatePoolConfig(true, false, 0, 0, 1024, strings.Repeat("x", 33)); err == nil {
		t.Fatalf("TryPgValidatePoolConfig(33B ssl_mode) err = nil, want bound error")
	}
	if _, err := TryPgValidatePoolConfig(true, false, 0, 0, 1024, "\xff\xfe"); err == nil {
		t.Fatalf("TryPgValidatePoolConfig(invalid utf8 ssl_mode) err = nil, want utf8 error")
	}
	if badSSL, err := TryPgValidatePoolConfig(true, false, 0, 0, 1024, "bogus"); err != nil || badSSL.Ok || badSSL.ErrCode != 3 {
		t.Fatalf("TryPgValidatePoolConfig(bogus) = (%+v, %v), want !Ok ErrCode=3", badSSL, err)
	}
	for _, m := range []string{"", "disable", "allow", "prefer", "require", "verify-ca", "verify-full"} {
		v, err := TryPgValidatePoolConfig(true, false, 0, 0, 1024, m)
		if err != nil || !v.Ok {
			t.Fatalf("TryPgValidatePoolConfig(%q) = (%+v, %v), want Ok", m, v, err)
		}
	}

	// Defect 3: quote-doubling overflow and SQL length overflow never silently truncate.
	dblQuotes := strings.Repeat(`"`, 1500) + "." + strings.Repeat(`"`, 1500)
	if qOut, err := TryPgQuoteTableIdent([]byte(dblQuotes)); err != nil || qOut.Ok {
		t.Fatalf("TryPgQuoteTableIdent(1500 quotes.1500 quotes) = (%+v, %v), want !Ok", qOut, err)
	}
	if qOut, err := TryPgQuoteTableIdent([]byte(strings.Repeat(`"`, 3000))); err != nil || qOut.Ok {
		t.Fatalf("TryPgQuoteTableIdent(3000 quotes) = (%+v, %v), want !Ok", qOut, err)
	}
	if qOut, err := TryPgQuoteTableIdent([]byte(strings.Repeat("a", 625))); err != nil || qOut.Ok {
		t.Fatalf("TryPgQuoteTableIdent(625B) = (%+v, %v), want !Ok", qOut, err)
	}

	// Max accepted quoted length (600B: 598 'a' + 2 quotes) builds complete, non-truncated SQL.
	maxValid, err := TryPgQuoteTableIdent([]byte(strings.Repeat("a", 598)))
	if err != nil || !maxValid.Ok || len(maxValid.Ident) != 600 {
		t.Fatalf("TryPgQuoteTableIdent(598B) = (ok=%v len=%d err=%v), want ok len=600", maxValid.Ok, len(maxValid.Ident), err)
	}
	sqls, err := TryPgBuildSqls(maxValid.Ident)
	if err != nil || !sqls.Ok {
		t.Fatalf("TryPgBuildSqls(600B ident) = (ok=%v errMsg=%q err=%v), want Ok", sqls.Ok, sqls.ErrMsg, err)
	}
	if !strings.HasSuffix(sqls.CasSql, "AND NOT EXISTS (SELECT 1 FROM ins)") {
		t.Fatalf("CasSql unexpectedly truncated: tail=%q", sqls.CasSql[len(sqls.CasSql)-60:])
	}
	if !strings.HasSuffix(sqls.FenceSql, "RETURNING key, lease_owner, epoch, lease_token, lease_exp") {
		t.Fatalf("FenceSql unexpectedly truncated")
	}

	// Direct TryPgBuildSqls overflow returns Ok=false rather than truncated CasSql.
	overSqls, err := TryPgBuildSqls(`"` + strings.Repeat("a", 700) + `"`)
	if err != nil || overSqls.Ok {
		t.Fatalf("TryPgBuildSqls(702B ident) = (ok=%v err=%v), want !Ok", overSqls.Ok, err)
	}
}
