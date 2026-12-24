package wire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/pgwire/wire/internal/fariwire"
)

func TestStartupMessageRoundTripsAndWireBytes(t *testing.T) {
	t.Run("startup_message_default_protocol_and_sorted_keys", func(t *testing.T) {
		msg := &StartupMessage{
			Parameters: map[string]string{
				"user":     "alice",
				"database": "casdb",
			},
		}
		raw, err := EncodeFrontend(msg)
		if err != nil {
			t.Fatalf("EncodeFrontend: %v", err)
		}
		// Expected: 4B len + 4B 196608 + "database\0casdb\0user\0alice\0\0"
		wantBody := "\x00\x03\x00\x00database\x00casdb\x00user\x00alice\x00\x00"
		wantLen := uint32(4 + len(wantBody))
		if len(raw) != int(wantLen) {
			t.Fatalf("len(raw) = %d, want %d", len(raw), wantLen)
		}
		if gotLen := binary.BigEndian.Uint32(raw[:4]); gotLen != wantLen {
			t.Fatalf("header len = %d, want %d", gotLen, wantLen)
		}
		if string(raw[4:]) != wantBody {
			t.Fatalf("body = %q, want %q", raw[4:], wantBody)
		}

		payload, err := ReadStartupFrame(bytes.NewReader(raw), 0)
		if err != nil {
			t.Fatalf("ReadStartupFrame: %v", err)
		}
		decoded, err := DecodeStartup(payload)
		if err != nil {
			t.Fatalf("DecodeStartup: %v", err)
		}
		got, ok := decoded.(*StartupMessage)
		if !ok {
			t.Fatalf("decoded type = %T, want *StartupMessage", decoded)
		}
		want := &StartupMessage{
			ProtocolVersion: ProtocolVersion3,
			Parameters: map[string]string{
				"user":     "alice",
				"database": "casdb",
			},
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %#v, want %#v", got, want)
		}
	})

	t.Run("startup_message_empty_params", func(t *testing.T) {
		msg := &StartupMessage{ProtocolVersion: ProtocolVersion3}
		raw, err := msg.Encode()
		if err != nil {
			t.Fatalf("Encode: %v", err)
		}
		payload, rest, err := DecodeStartupFrame(raw, 0)
		if err != nil {
			t.Fatalf("DecodeStartupFrame: %v", err)
		}
		if len(rest) != 0 {
			t.Fatalf("unexpected trailing bytes: %d", len(rest))
		}
		decoded, err := DecodeStartup(payload)
		if err != nil {
			t.Fatalf("DecodeStartup: %v", err)
		}
		got := decoded.(*StartupMessage)
		if got.ProtocolVersion != ProtocolVersion3 || len(got.Parameters) != 0 {
			t.Fatalf("got %#v", got)
		}
	})

	t.Run("ssl_request", func(t *testing.T) {
		msg := &SSLRequest{}
		raw, err := msg.Encode()
		if err != nil {
			t.Fatalf("Encode: %v", err)
		}
		want := []byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}
		if !bytes.Equal(raw, want) {
			t.Fatalf("raw = %x, want %x", raw, want)
		}
		payload, err := ReadStartupFrame(bytes.NewReader(raw), 0)
		if err != nil {
			t.Fatalf("ReadStartupFrame: %v", err)
		}
		decoded, err := DecodeStartup(payload)
		if err != nil {
			t.Fatalf("DecodeStartup: %v", err)
		}
		if _, ok := decoded.(*SSLRequest); !ok {
			t.Fatalf("decoded = %T, want *SSLRequest", decoded)
		}
	})

	t.Run("cancel_request", func(t *testing.T) {
		msg := &CancelRequest{PID: 4242, SecretKey: -987654321}
		raw, err := msg.Encode()
		if err != nil {
			t.Fatalf("Encode: %v", err)
		}
		if len(raw) != 16 {
			t.Fatalf("len(raw) = %d, want 16", len(raw))
		}
		payload, err := ReadStartupFrame(bytes.NewReader(raw), 0)
		if err != nil {
			t.Fatalf("ReadStartupFrame: %v", err)
		}
		decoded, err := DecodeStartup(payload)
		if err != nil {
			t.Fatalf("DecodeStartup: %v", err)
		}
		got, ok := decoded.(*CancelRequest)
		if !ok {
			t.Fatalf("decoded = %T, want *CancelRequest", decoded)
		}
		if !reflect.DeepEqual(got, msg) {
			t.Fatalf("got %#v, want %#v", got, msg)
		}
	})
}

func TestFrontendRoundTrips(t *testing.T) {
	cases := []struct {
		name     string
		msg      FrontendMessage
		authMode AuthMode
		wantTag  byte
	}{
		{
			name:    "password_message",
			msg:     &PasswordMessage{Password: "md5deadbeef"},
			wantTag: TagPasswordMessage,
		},
		{
			name:     "sasl_initial_response_with_data",
			msg:      &SASLInitialResponse{Mechanism: "SCRAM-SHA-256", Data: []byte("n,,n=user,r=nonce")},
			authMode: AuthModeSASLInitial,
			wantTag:  TagPasswordMessage,
		},
		{
			name:     "sasl_initial_response_nil_data",
			msg:      &SASLInitialResponse{Mechanism: "EXTERNAL", Data: nil},
			authMode: AuthModeSASLInitial,
			wantTag:  TagPasswordMessage,
		},
		{
			name:     "sasl_initial_response_empty_data",
			msg:      &SASLInitialResponse{Mechanism: "PLAIN", Data: []byte{}},
			authMode: AuthModeSASLInitial,
			wantTag:  TagPasswordMessage,
		},
		{
			name:     "sasl_response",
			msg:      &SASLResponse{Data: []byte("c=biws,r=nonce,p=proof")},
			authMode: AuthModeSASL,
			wantTag:  TagPasswordMessage,
		},
		{
			name:     "sasl_response_empty",
			msg:      &SASLResponse{Data: []byte{}},
			authMode: AuthModeSASL,
			wantTag:  TagPasswordMessage,
		},
		{
			name:    "query",
			msg:     &Query{Query: "SELECT 1;"},
			wantTag: TagQuery,
		},
		{
			name:    "parse_with_oids",
			msg:     &Parse{Name: "stmt1", Query: "SELECT $1::int4, $2::text", ParameterOIDs: []uint32{23, 25}},
			wantTag: TagParse,
		},
		{
			name:    "parse_unnamed_no_oids",
			msg:     &Parse{Name: "", Query: "SELECT 1"},
			wantTag: TagParse,
		},
		{
			name: "bind_mixed_null_empty_binary",
			msg: &Bind{
				DestinationPortal:    "p1",
				PreparedStatement:    "s1",
				ParameterFormatCodes: []int16{FormatText, FormatBinary, FormatText},
				Parameters:           [][]byte{nil, {}, []byte("val"), {0x00, 0x01, 0xff}},
				ResultFormatCodes:    []int16{FormatBinary},
			},
			wantTag: TagBind,
		},
		{
			name:    "bind_empty",
			msg:     &Bind{},
			wantTag: TagBind,
		},
		{
			name:    "execute",
			msg:     &Execute{Portal: "p1", MaxRows: 500},
			wantTag: TagExecute,
		},
		{
			name:    "describe_statement",
			msg:     &Describe{ObjectType: ObjectStatement, Name: "s1"},
			wantTag: TagDescribe,
		},
		{
			name:    "describe_portal",
			msg:     &Describe{ObjectType: ObjectPortal, Name: ""},
			wantTag: TagDescribe,
		},
		{
			name:    "close_statement",
			msg:     &Close{ObjectType: ObjectStatement, Name: "s1"},
			wantTag: TagClose,
		},
		{
			name:    "close_portal",
			msg:     &Close{ObjectType: ObjectPortal, Name: "p1"},
			wantTag: TagClose,
		},
		{
			name:    "flush",
			msg:     &Flush{},
			wantTag: TagFlush,
		},
		{
			name:    "sync",
			msg:     &Sync{},
			wantTag: TagSync,
		},
		{
			name:    "terminate",
			msg:     &Terminate{},
			wantTag: TagTerminate,
		},
		{
			name:    "copy_data",
			msg:     &CopyData{Data: []byte("1\talpha\n2\tbeta\n")},
			wantTag: TagCopyData,
		},
		{
			name:    "copy_data_empty",
			msg:     &CopyData{Data: []byte{}},
			wantTag: TagCopyData,
		},
		{
			name:    "copy_done",
			msg:     &CopyDone{},
			wantTag: TagCopyDone,
		},
		{
			name:    "copy_fail",
			msg:     &CopyFail{Message: "aborted by client"},
			wantTag: TagCopyFail,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.msg.MessageType() != tc.wantTag {
				t.Fatalf("MessageType() = %q, want %q", tc.msg.MessageType(), tc.wantTag)
			}
			raw, err := EncodeFrontend(tc.msg)
			if err != nil {
				t.Fatalf("EncodeFrontend: %v", err)
			}
			tag, payload, err := ReadFrame(bytes.NewReader(raw), 0)
			if err != nil {
				t.Fatalf("ReadFrame: %v", err)
			}
			if tag != tc.wantTag {
				t.Fatalf("tag = %q, want %q", tag, tc.wantTag)
			}
			got, err := DecodeFrontendAuth(tag, payload, tc.authMode)
			if err != nil {
				t.Fatalf("DecodeFrontendAuth: %v", err)
			}
			if !reflect.DeepEqual(got, tc.msg) {
				t.Fatalf("round-trip mismatch:\n got: %#v\nwant: %#v", got, tc.msg)
			}
		})
	}
}

func TestBackendRoundTrips(t *testing.T) {
	cases := []struct {
		name    string
		msg     BackendMessage
		wantTag byte
	}{
		{name: "auth_ok", msg: &AuthenticationOk{}, wantTag: TagAuthentication},
		{name: "auth_kerberos_v5", msg: &AuthenticationKerberosV5{}, wantTag: TagAuthentication},
		{name: "auth_cleartext", msg: &AuthenticationCleartextPassword{}, wantTag: TagAuthentication},
		{name: "auth_md5", msg: &AuthenticationMD5Password{Salt: [4]byte{1, 2, 3, 4}}, wantTag: TagAuthentication},
		{name: "auth_scm", msg: &AuthenticationSCMCredential{}, wantTag: TagAuthentication},
		{name: "auth_gss", msg: &AuthenticationGSS{}, wantTag: TagAuthentication},
		{name: "auth_gss_continue", msg: &AuthenticationGSSContinue{Data: []byte{0xaa, 0xbb}}, wantTag: TagAuthentication},
		{name: "auth_sspi", msg: &AuthenticationSSPI{}, wantTag: TagAuthentication},
		{name: "auth_sasl", msg: &AuthenticationSASL{Mechanisms: []string{"SCRAM-SHA-256", "SCRAM-SHA-256-PLUS"}}, wantTag: TagAuthentication},
		{name: "auth_sasl_empty", msg: &AuthenticationSASL{}, wantTag: TagAuthentication},
		{name: "auth_sasl_continue", msg: &AuthenticationSASLContinue{Data: []byte("r=nonce,s=c2FsdA==,i=4096")}, wantTag: TagAuthentication},
		{name: "auth_sasl_final", msg: &AuthenticationSASLFinal{Data: []byte("v=sig")}, wantTag: TagAuthentication},
		{name: "backend_key_data", msg: &BackendKeyData{PID: 12345, SecretKey: 67890}, wantTag: TagBackendKeyData},
		{name: "bind_complete", msg: &BindComplete{}, wantTag: TagBindComplete},
		{name: "close_complete", msg: &CloseComplete{}, wantTag: TagCloseComplete},
		{name: "command_complete", msg: &CommandComplete{CommandTag: "INSERT 0 1"}, wantTag: TagCommandComplete},
		{name: "copy_in_response", msg: &CopyInResponse{OverallFormat: int8(FormatText), ColumnFormats: []int16{FormatText, FormatText}}, wantTag: TagCopyInResponse},
		{name: "copy_out_response", msg: &CopyOutResponse{OverallFormat: int8(FormatBinary), ColumnFormats: []int16{FormatBinary, FormatText}}, wantTag: TagCopyOutResponse},
		{name: "copy_both_response", msg: &CopyBothResponse{OverallFormat: int8(FormatText)}, wantTag: TagCopyBothResponse},
		{name: "copy_data_backend", msg: &CopyData{Data: []byte("payload")}, wantTag: TagCopyData},
		{name: "copy_done_backend", msg: &CopyDone{}, wantTag: TagCopyDone},
		{name: "data_row", msg: &DataRow{Values: [][]byte{nil, {}, []byte("hello"), {0, 255}}}, wantTag: TagDataRow},
		{name: "data_row_zero_cols", msg: &DataRow{}, wantTag: TagDataRow},
		{name: "empty_query_response", msg: &EmptyQueryResponse{}, wantTag: TagEmptyQueryResponse},
		{
			name: "error_response_all_fields",
			msg: &PGError{
				Severity:            "ERROR",
				SeverityUnlocalized: "ERROR",
				Code:                "23505",
				Message:             "duplicate key value violates unique constraint",
				Detail:              "Key (k)=(foo) already exists.",
				Hint:                "Use ON CONFLICT.",
				Position:            15,
				InternalPosition:    4,
				InternalQuery:       "SELECT 1",
				Where:               "PL/pgSQL function f() line 3",
				SchemaName:          "public",
				TableName:           "kv",
				ColumnName:          "k",
				DataTypeName:        "text",
				ConstraintName:      "kv_pkey",
				File:                "nbtinsert.c",
				Line:                663,
				Routine:             "_bt_check_unique",
				Extra:               map[byte]string{'Z': "custom"},
			},
			wantTag: TagErrorResponse,
		},
		{
			name: "notice_response",
			msg: &NoticeResponse{
				Severity: "NOTICE",
				Code:     "00000",
				Message:  "table already exists, skipping",
				File:     "tablecmds.c",
				Line:     120,
			},
			wantTag: TagNoticeResponse,
		},
		{name: "no_data", msg: &NoData{}, wantTag: TagNoData},
		{name: "notification_response", msg: &NotificationResponse{PID: 999, Channel: "cas_events", Payload: `{"k":"v"}`}, wantTag: TagNotificationResponse},
		{name: "parameter_description", msg: &ParameterDescription{ParameterOIDs: []uint32{23, 25, 17}}, wantTag: TagParameterDescription},
		{name: "parameter_description_empty", msg: &ParameterDescription{}, wantTag: TagParameterDescription},
		{name: "parameter_status", msg: &ParameterStatus{Name: "server_version", Value: "16.4"}, wantTag: TagParameterStatus},
		{name: "parse_complete", msg: &ParseComplete{}, wantTag: TagParseComplete},
		{name: "portal_suspended", msg: &PortalSuspended{}, wantTag: TagPortalSuspended},
		{name: "ready_for_query_idle", msg: &ReadyForQuery{TxStatus: TxIdle}, wantTag: TagReadyForQuery},
		{name: "ready_for_query_tx", msg: &ReadyForQuery{TxStatus: TxInTransaction}, wantTag: TagReadyForQuery},
		{name: "ready_for_query_failed", msg: &ReadyForQuery{TxStatus: TxFailed}, wantTag: TagReadyForQuery},
		{
			name: "row_description",
			msg: &RowDescription{
				Fields: []FieldDescription{
					{Name: "id", TableOID: 16384, ColumnAttr: 1, TypeOID: 23, TypeSize: 4, TypeModifier: -1, Format: FormatText},
					{Name: "payload", TableOID: 16384, ColumnAttr: 2, TypeOID: 17, TypeSize: -1, TypeModifier: -1, Format: FormatBinary},
				},
			},
			wantTag: TagRowDescription,
		},
		{name: "row_description_empty", msg: &RowDescription{}, wantTag: TagRowDescription},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.msg.MessageType() != tc.wantTag {
				t.Fatalf("MessageType() = %q, want %q", tc.msg.MessageType(), tc.wantTag)
			}
			raw, err := EncodeBackend(tc.msg)
			if err != nil {
				t.Fatalf("EncodeBackend: %v", err)
			}
			tag, payload, err := ReadFrame(bytes.NewReader(raw), 0)
			if err != nil {
				t.Fatalf("ReadFrame: %v", err)
			}
			if tag != tc.wantTag {
				t.Fatalf("tag = %q, want %q", tag, tc.wantTag)
			}
			got, err := DecodeBackend(tag, payload)
			if err != nil {
				t.Fatalf("DecodeBackend: %v", err)
			}
			if !reflect.DeepEqual(got, tc.msg) {
				t.Fatalf("round-trip mismatch:\n got: %#v\nwant: %#v", got, tc.msg)
			}
		})
	}
}

func TestPGErrorAndNoticeSemantics(t *testing.T) {
	pgErr := &PGError{
		Severity: "ERROR",
		Code:     "42P01",
		Message:  `relation "missing" does not exist`,
	}
	var err error = pgErr
	var asErr *ErrorResponse
	if !errors.As(err, &asErr) {
		t.Fatalf("errors.As(*ErrorResponse) failed")
	}
	if !strings.Contains(err.Error(), "ERROR") || !strings.Contains(err.Error(), "42P01") || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("unexpected Error() string: %q", err.Error())
	}

	// Ensure NoticeResponse implements BackendMessage and String() without implementing error.
	notice := &NoticeResponse{Severity: "NOTICE", Message: "ok"}
	if _, isErr := any(notice).(error); isErr {
		t.Fatalf("NoticeResponse must not implement error")
	}
	if !strings.Contains(notice.String(), "NOTICE") {
		t.Fatalf("unexpected NoticeResponse.String(): %q", notice.String())
	}

	var nilPG *PGError
	if nilPG.Error() != "<nil>" {
		t.Fatalf("nil PGError.Error() = %q", nilPG.Error())
	}
}

func TestNullVsEmptyAndBufferIsolation(t *testing.T) {
	t.Run("data_row_null_vs_empty", func(t *testing.T) {
		row := &DataRow{
			Values: [][]byte{nil, {}, []byte("x")},
		}
		raw, err := row.Encode()
		if err != nil {
			t.Fatalf("Encode: %v", err)
		}
		// Raw wire layout: 'D' | len(18) | colCount(3) | -1 | 0 | 1,'x'
		want := []byte{
			'D',
			0, 0, 0, 19,
			0, 3,
			0xff, 0xff, 0xff, 0xff,
			0, 0, 0, 0,
			0, 0, 0, 1, 'x',
		}
		if !bytes.Equal(raw, want) {
			t.Fatalf("raw = %x, want %x", raw, want)
		}

		tag, payload, err := ReadFrame(bytes.NewReader(raw), 0)
		if err != nil {
			t.Fatalf("ReadFrame: %v", err)
		}
		msg, err := DecodeBackend(tag, payload)
		if err != nil {
			t.Fatalf("DecodeBackend: %v", err)
		}
		// Mutate payload in place to prove decoded slices are isolated copies.
		for i := range payload {
			payload[i] = 0x7f
		}
		got := msg.(*DataRow)
		if len(got.Values) != 3 {
			t.Fatalf("len(Values) = %d, want 3", len(got.Values))
		}
		if got.Values[0] != nil {
			t.Fatalf("Values[0] = %#v, want nil (NULL)", got.Values[0])
		}
		if got.Values[1] == nil || len(got.Values[1]) != 0 {
			t.Fatalf("Values[1] = %#v, want non-nil empty []byte{}", got.Values[1])
		}
		if string(got.Values[2]) != "x" {
			t.Fatalf("Values[2] = %q, want %q", got.Values[2], "x")
		}
	})

	t.Run("bind_null_vs_empty", func(t *testing.T) {
		bind := &Bind{
			Parameters: [][]byte{nil, {}, []byte("abc")},
		}
		raw, err := bind.Encode()
		if err != nil {
			t.Fatalf("Encode: %v", err)
		}
		tag, payload, err := ReadFrame(bytes.NewReader(raw), 0)
		if err != nil {
			t.Fatalf("ReadFrame: %v", err)
		}
		msg, err := DecodeFrontend(tag, payload)
		if err != nil {
			t.Fatalf("DecodeFrontend: %v", err)
		}
		for i := range payload {
			payload[i] = 0x55
		}
		got := msg.(*Bind)
		if len(got.Parameters) != 3 {
			t.Fatalf("len(Parameters) = %d, want 3", len(got.Parameters))
		}
		if got.Parameters[0] != nil {
			t.Fatalf("Parameters[0] = %#v, want nil (NULL)", got.Parameters[0])
		}
		if got.Parameters[1] == nil || len(got.Parameters[1]) != 0 {
			t.Fatalf("Parameters[1] = %#v, want non-nil empty []byte{}", got.Parameters[1])
		}
		if string(got.Parameters[2]) != "abc" {
			t.Fatalf("Parameters[2] = %q, want %q", got.Parameters[2], "abc")
		}
	})

	t.Run("sasl_initial_nil_vs_empty", func(t *testing.T) {
		nilMsg := &SASLInitialResponse{Mechanism: "SCRAM-SHA-256", Data: nil}
		emptyMsg := &SASLInitialResponse{Mechanism: "SCRAM-SHA-256", Data: []byte{}}

		nilRaw, err := nilMsg.Encode()
		if err != nil {
			t.Fatalf("Encode nilMsg: %v", err)
		}
		emptyRaw, err := emptyMsg.Encode()
		if err != nil {
			t.Fatalf("Encode emptyMsg: %v", err)
		}
		_, nilPayload, err := ReadFrame(bytes.NewReader(nilRaw), 0)
		if err != nil {
			t.Fatalf("ReadFrame nil: %v", err)
		}
		_, emptyPayload, err := ReadFrame(bytes.NewReader(emptyRaw), 0)
		if err != nil {
			t.Fatalf("ReadFrame empty: %v", err)
		}
		gotNil, err := DecodeSASLInitialResponse(nilPayload)
		if err != nil {
			t.Fatalf("DecodeSASLInitialResponse nil: %v", err)
		}
		gotEmpty, err := DecodeSASLInitialResponse(emptyPayload)
		if err != nil {
			t.Fatalf("DecodeSASLInitialResponse empty: %v", err)
		}
		if gotNil.Data != nil {
			t.Fatalf("gotNil.Data = %#v, want nil", gotNil.Data)
		}
		if gotEmpty.Data == nil || len(gotEmpty.Data) != 0 {
			t.Fatalf("gotEmpty.Data = %#v, want non-nil empty []byte{}", gotEmpty.Data)
		}
	})
}

// headerOnlyReader yields exactly one header buffer and errors if called again,
// proving ReadFrame rejects oversized lengths before reading/allocating the body.
type headerOnlyReader struct {
	hdr   []byte
	reads int
}

func (r *headerOnlyReader) Read(p []byte) (int, error) {
	r.reads++
	if r.reads > 1 {
		return 0, errors.New("unexpected read past oversized header")
	}
	n := copy(p, r.hdr)
	r.hdr = r.hdr[n:]
	return n, nil
}

func TestMaxFrameSizeGuard(t *testing.T) {
	t.Run("tagged_frame_exceeds_default_limit_without_body_read", func(t *testing.T) {
		var hdr [5]byte
		hdr[0] = TagQuery
		binary.BigEndian.PutUint32(hdr[1:5], uint32(DefaultMaxFrameSize+1))
		r := &headerOnlyReader{hdr: hdr[:]}
		_, _, err := ReadFrame(r, 0)
		if !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("err = %v, want ErrFrameTooLarge", err)
		}
		if r.reads != 1 {
			t.Fatalf("reads = %d, want 1 (must reject before reading body)", r.reads)
		}
	})

	t.Run("tagged_frame_corrupt_max_int32_length", func(t *testing.T) {
		var hdr [5]byte
		hdr[0] = TagDataRow
		binary.BigEndian.PutUint32(hdr[1:5], math.MaxInt32)
		r := &headerOnlyReader{hdr: hdr[:]}
		_, _, err := ReadFrame(r, 1024)
		if !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("err = %v, want ErrFrameTooLarge", err)
		}
		if r.reads != 1 {
			t.Fatalf("reads = %d, want 1", r.reads)
		}
	})

	t.Run("startup_frame_exceeds_limit_without_body_read", func(t *testing.T) {
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(DefaultMaxFrameSize+1))
		r := &headerOnlyReader{hdr: hdr[:]}
		_, err := ReadStartupFrame(r, 0)
		if !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("err = %v, want ErrFrameTooLarge", err)
		}
		if r.reads != 1 {
			t.Fatalf("reads = %d, want 1", r.reads)
		}
	})

	t.Run("reader_and_writer_custom_limits", func(t *testing.T) {
		q := &Query{Query: strings.Repeat("a", 200)}
		raw, err := q.Encode()
		if err != nil {
			t.Fatalf("Encode: %v", err)
		}

		rd, err := NewReaderWithLimit(bytes.NewReader(raw), 100)
		if err != nil {
			t.Fatalf("NewReaderWithLimit: %v", err)
		}
		if rd.MaxFrameSize() != 100 {
			t.Fatalf("MaxFrameSize = %d, want 100", rd.MaxFrameSize())
		}
		if _, err := rd.ReadFrontend(); !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("ReadFrontend err = %v, want ErrFrameTooLarge", err)
		}

		wr, err := NewWriterWithLimit(&bytes.Buffer{}, 100)
		if err != nil {
			t.Fatalf("NewWriterWithLimit: %v", err)
		}
		if err := wr.WriteFrontend(q); !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("WriteFrontend err = %v, want ErrFrameTooLarge", err)
		}
		if err := wr.WriteBackend(&CommandComplete{CommandTag: strings.Repeat("x", 200)}); !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("WriteBackend err = %v, want ErrFrameTooLarge", err)
		}
		if err := wr.WriteFrame(TagQuery, make([]byte, 100)); !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("WriteFrame err = %v, want ErrFrameTooLarge", err)
		}
		if err := wr.WriteStartupFrame(make([]byte, 100)); !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("WriteStartupFrame err = %v, want ErrFrameTooLarge", err)
		}
	})

	t.Run("invalid_frame_lengths_and_limits", func(t *testing.T) {
		for _, badLen := range []int32{-100, -1, 0, 3} {
			var hdr [5]byte
			hdr[0] = TagSync
			binary.BigEndian.PutUint32(hdr[1:5], uint32(badLen))
			if _, _, err := ReadFrame(bytes.NewReader(hdr[:]), 0); !errors.Is(err, ErrInvalidFrameLength) {
				t.Fatalf("ReadFrame(len=%d) err = %v, want ErrInvalidFrameLength", badLen, err)
			}
			if _, _, _, err := DecodeFrame(hdr[:], 0); !errors.Is(err, ErrInvalidFrameLength) {
				t.Fatalf("DecodeFrame(len=%d) err = %v, want ErrInvalidFrameLength", badLen, err)
			}
		}
		for _, badStartupLen := range []int32{-1, 0, 4, 7} {
			var hdr [4]byte
			binary.BigEndian.PutUint32(hdr[:], uint32(badStartupLen))
			if _, err := ReadStartupFrame(bytes.NewReader(hdr[:]), 0); !errors.Is(err, ErrInvalidFrameLength) {
				t.Fatalf("ReadStartupFrame(len=%d) err = %v, want ErrInvalidFrameLength", badStartupLen, err)
			}
			if _, _, err := DecodeStartupFrame(hdr[:], 0); !errors.Is(err, ErrInvalidFrameLength) {
				t.Fatalf("DecodeStartupFrame(len=%d) err = %v, want ErrInvalidFrameLength", badStartupLen, err)
			}
		}
		if _, err := NewReaderWithLimit(bytes.NewReader(nil), 3); !errors.Is(err, ErrInvalidFrameLength) {
			t.Fatalf("NewReaderWithLimit(3) err = %v, want ErrInvalidFrameLength", err)
		}
		if _, err := NewWriterWithLimit(&bytes.Buffer{}, -1); !errors.Is(err, ErrInvalidFrameLength) {
			t.Fatalf("NewWriterWithLimit(-1) err = %v, want ErrInvalidFrameLength", err)
		}
		if err := NewReader(nil).SetMaxFrameSize(2); !errors.Is(err, ErrInvalidFrameLength) {
			t.Fatalf("SetMaxFrameSize(2) err = %v, want ErrInvalidFrameLength", err)
		}
		if err := NewWriter(nil).SetMaxFrameSize(2); !errors.Is(err, ErrInvalidFrameLength) {
			t.Fatalf("SetMaxFrameSize(2) err = %v, want ErrInvalidFrameLength", err)
		}
		if _, _, _, err := DecodeFrame([]byte{TagSync, 0, 0, 0, 4, 0xff}, 500); err != nil {
			t.Fatalf("DecodeFrame valid unexpectedly failed: %v", err)
		}
		if _, _, _, err := DecodeFrame([]byte{TagQuery, 0, 0, 0, 100}, 50); !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("DecodeFrame oversized err = %v, want ErrFrameTooLarge", err)
		}
		if _, _, err := DecodeStartupFrame([]byte{0, 0, 0, 100}, 50); !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("DecodeStartupFrame oversized err = %v, want ErrFrameTooLarge", err)
		}
	})
}

func TestMalformedFramesAndValidation(t *testing.T) {
	t.Run("decode_backend_errors", func(t *testing.T) {
		cases := []struct {
			name    string
			tag     byte
			payload []byte
			wantErr error
		}{
			{name: "unknown_tag", tag: '?', payload: nil, wantErr: ErrUnknownMessageType},
			{name: "auth_truncated", tag: TagAuthentication, payload: []byte{0, 0}, wantErr: ErrMalformedMessage},
			{name: "auth_unknown_type", tag: TagAuthentication, payload: []byte{0, 0, 0, 99}, wantErr: ErrUnsupportedAuth},
			{name: "auth_ok_trailing", tag: TagAuthentication, payload: []byte{0, 0, 0, 0, 1}, wantErr: ErrMalformedMessage},
			{name: "auth_md5_bad_salt_len", tag: TagAuthentication, payload: []byte{0, 0, 0, 5, 1, 2}, wantErr: ErrMalformedMessage},
			{name: "auth_sasl_missing_terminator", tag: TagAuthentication, payload: append([]byte{0, 0, 0, 10}, "SCRAM-SHA-256\x00"...), wantErr: ErrMalformedMessage},
			{name: "auth_sasl_trailing", tag: TagAuthentication, payload: append([]byte{0, 0, 0, 10}, "SCRAM\x00\x00x"...), wantErr: ErrMalformedMessage},
			{name: "backend_key_bad_len", tag: TagBackendKeyData, payload: []byte{1, 2, 3}, wantErr: ErrMalformedMessage},
			{name: "parse_complete_trailing", tag: TagParseComplete, payload: []byte{0}, wantErr: ErrMalformedMessage},
			{name: "bind_complete_trailing", tag: TagBindComplete, payload: []byte{0}, wantErr: ErrMalformedMessage},
			{name: "close_complete_trailing", tag: TagCloseComplete, payload: []byte{0}, wantErr: ErrMalformedMessage},
			{name: "empty_query_trailing", tag: TagEmptyQueryResponse, payload: []byte{0}, wantErr: ErrMalformedMessage},
			{name: "no_data_trailing", tag: TagNoData, payload: []byte{0}, wantErr: ErrMalformedMessage},
			{name: "portal_suspended_trailing", tag: TagPortalSuspended, payload: []byte{0}, wantErr: ErrMalformedMessage},
			{name: "copy_done_trailing", tag: TagCopyDone, payload: []byte{0}, wantErr: ErrMalformedMessage},
			{name: "command_complete_unterminated", tag: TagCommandComplete, payload: []byte("SELECT 1"), wantErr: ErrMalformedMessage},
			{name: "command_complete_trailing", tag: TagCommandComplete, payload: []byte("SELECT 1\x00x"), wantErr: ErrMalformedMessage},
			{name: "ready_for_query_bad_len", tag: TagReadyForQuery, payload: []byte{'I', 'T'}, wantErr: ErrMalformedMessage},
			{name: "ready_for_query_bad_status", tag: TagReadyForQuery, payload: []byte{'X'}, wantErr: ErrMalformedMessage},
			{name: "data_row_negative_count", tag: TagDataRow, payload: []byte{0xff, 0xff}, wantErr: ErrMalformedMessage},
			{name: "data_row_inflated_count", tag: TagDataRow, payload: []byte{0x7f, 0xff, 0, 0, 0, 0}, wantErr: ErrMalformedMessage},
			{name: "data_row_negative_col_len", tag: TagDataRow, payload: []byte{0, 1, 0xff, 0xff, 0xff, 0xfe}, wantErr: ErrMalformedMessage},
			{name: "data_row_col_exceeds_payload", tag: TagDataRow, payload: []byte{0, 1, 0, 0, 0, 50, 'a'}, wantErr: ErrMalformedMessage},
			{name: "data_row_trailing", tag: TagDataRow, payload: []byte{0, 0, 9}, wantErr: ErrMalformedMessage},
			{name: "row_desc_negative_count", tag: TagRowDescription, payload: []byte{0xff, 0xff}, wantErr: ErrMalformedMessage},
			{name: "row_desc_inflated_count", tag: TagRowDescription, payload: []byte{0x7f, 0xff, 0, 0}, wantErr: ErrMalformedMessage},
			{name: "row_desc_bad_format", tag: TagRowDescription, payload: append([]byte{0, 1, 'a', 0}, make([]byte, 17)...), wantErr: nil},
			{name: "error_missing_terminator", tag: TagErrorResponse, payload: []byte{'M', 'e', 'r', 'r', 0}, wantErr: ErrMalformedMessage},
			{name: "error_trailing_after_terminator", tag: TagErrorResponse, payload: []byte{0, 1}, wantErr: ErrMalformedMessage},
			{name: "error_invalid_position", tag: TagErrorResponse, payload: []byte{'P', 'a', 'b', 'c', 0, 0}, wantErr: ErrMalformedMessage},
			{name: "copy_in_bad_overall_format", tag: TagCopyInResponse, payload: []byte{9, 0, 0}, wantErr: ErrMalformedMessage},
			{name: "copy_out_negative_cols", tag: TagCopyOutResponse, payload: []byte{0, 0xff, 0xff}, wantErr: ErrMalformedMessage},
			{name: "copy_both_mismatched_len", tag: TagCopyBothResponse, payload: []byte{0, 0, 2, 0, 0}, wantErr: ErrMalformedMessage},
			{name: "param_desc_negative_count", tag: TagParameterDescription, payload: []byte{0xff, 0xff}, wantErr: ErrMalformedMessage},
			{name: "param_desc_mismatched_len", tag: TagParameterDescription, payload: []byte{0, 1, 0, 0}, wantErr: ErrMalformedMessage},
			{name: "param_status_trailing", tag: TagParameterStatus, payload: []byte("a\x00b\x00c"), wantErr: ErrMalformedMessage},
			{name: "notification_unterminated", tag: TagNotificationResponse, payload: []byte{0, 0, 0, 1, 'c', 0, 'p'}, wantErr: ErrMalformedMessage},
		}
		// Fix row_desc_bad_format payload with format=2
		for i := range cases {
			if cases[i].name == "row_desc_bad_format" {
				p := append([]byte{0, 1, 'a', 0}, make([]byte, 18)...)
				p[len(p)-1] = 2
				cases[i].payload = p
				cases[i].wantErr = ErrMalformedMessage
			}
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := DecodeBackend(tc.tag, tc.payload)
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("DecodeBackend(%q) err = %v, want %v", tc.tag, err, tc.wantErr)
				}
			})
		}
	})

	t.Run("decode_frontend_and_startup_errors", func(t *testing.T) {
		if _, err := DecodeStartup([]byte{0, 2, 0, 0}); !errors.Is(err, ErrUnsupportedProtocol) {
			t.Fatalf("DecodeStartup v2 err = %v, want ErrUnsupportedProtocol", err)
		}
		if _, err := DecodeStartup([]byte{0x04, 0xd2, 0x16, 0x2f, 0}); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("DecodeStartup trailing SSLRequest err = %v, want ErrMalformedMessage", err)
		}
		if _, err := DecodeStartup([]byte{0x04, 0xd2, 0x16, 0x2e, 0, 0, 0, 1}); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("DecodeStartup short CancelRequest err = %v, want ErrMalformedMessage", err)
		}
		if _, err := DecodeStartup([]byte{0, 3, 0, 0, 'u', 0, 'v', 0}); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("DecodeStartup missing terminator err = %v, want ErrMalformedMessage", err)
		}
		if _, err := DecodeStartup([]byte{0, 3, 0, 0, 0, 1}); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("DecodeStartup trailing after terminator err = %v, want ErrMalformedMessage", err)
		}

		frontendCases := []struct {
			name    string
			tag     byte
			payload []byte
			mode    AuthMode
			wantErr error
		}{
			{name: "unknown_tag", tag: '?', wantErr: ErrUnknownMessageType},
			{name: "invalid_auth_mode", tag: TagPasswordMessage, mode: AuthMode(99), wantErr: ErrMalformedMessage},
			{name: "sasl_initial_neg_len", tag: TagPasswordMessage, payload: []byte{'S', 0, 0xff, 0xff, 0xff, 0xfe}, mode: AuthModeSASLInitial, wantErr: ErrMalformedMessage},
			{name: "sasl_initial_nil_trailing", tag: TagPasswordMessage, payload: []byte{'S', 0, 0xff, 0xff, 0xff, 0xff, 1}, mode: AuthModeSASLInitial, wantErr: ErrMalformedMessage},
			{name: "sasl_initial_len_mismatch", tag: TagPasswordMessage, payload: []byte{'S', 0, 0, 0, 0, 5, 'a'}, mode: AuthModeSASLInitial, wantErr: ErrMalformedMessage},
			{name: "query_unterminated", tag: TagQuery, payload: []byte("SELECT 1"), wantErr: ErrMalformedMessage},
			{name: "query_trailing", tag: TagQuery, payload: []byte("SELECT 1\x00x"), wantErr: ErrMalformedMessage},
			{name: "parse_negative_count", tag: TagParse, payload: []byte("\x00\x00\xff\xff"), wantErr: ErrMalformedMessage},
			{name: "parse_mismatched_oids", tag: TagParse, payload: []byte("\x00\x00\x00\x01\x00"), wantErr: ErrMalformedMessage},
			{name: "bind_negative_param_fmt_count", tag: TagBind, payload: []byte("\x00\x00\xff\xff"), wantErr: ErrMalformedMessage},
			{name: "bind_bad_param_fmt", tag: TagBind, payload: []byte("\x00\x00\x00\x01\x00\x02\x00\x00\x00\x00"), wantErr: ErrMalformedMessage},
			{name: "bind_inflated_param_count", tag: TagBind, payload: []byte("\x00\x00\x00\x00\x7f\xff\x00\x00\x00\x00"), wantErr: ErrMalformedMessage},
			{name: "bind_bad_param_len", tag: TagBind, payload: []byte("\x00\x00\x00\x00\x00\x01\xff\xff\xff\xfe\x00\x00"), wantErr: ErrMalformedMessage},
			{name: "execute_trailing", tag: TagExecute, payload: []byte("\x00\x00\x00\x00\x00\x01"), wantErr: ErrMalformedMessage},
			{name: "describe_bad_obj", tag: TagDescribe, payload: []byte{'X', 0}, wantErr: ErrMalformedMessage},
			{name: "close_bad_obj", tag: TagClose, payload: []byte{'X', 0}, wantErr: ErrMalformedMessage},
			{name: "flush_trailing", tag: TagFlush, payload: []byte{1}, wantErr: ErrMalformedMessage},
			{name: "sync_trailing", tag: TagSync, payload: []byte{1}, wantErr: ErrMalformedMessage},
			{name: "terminate_trailing", tag: TagTerminate, payload: []byte{1}, wantErr: ErrMalformedMessage},
			{name: "copy_done_trailing", tag: TagCopyDone, payload: []byte{1}, wantErr: ErrMalformedMessage},
			{name: "copy_fail_unterminated", tag: TagCopyFail, payload: []byte("err"), wantErr: ErrMalformedMessage},
		}
		for _, tc := range frontendCases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := DecodeFrontendAuth(tc.tag, tc.payload, tc.mode)
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("DecodeFrontendAuth(%q) err = %v, want %v", tc.tag, err, tc.wantErr)
				}
			})
		}
	})

	t.Run("encode_validation_errors", func(t *testing.T) {
		badEncodes := []func() ([]byte, error){
			func() ([]byte, error) { return EncodeFrontend(nil) },
			func() ([]byte, error) { return EncodeBackend(nil) },
			func() ([]byte, error) { return (&StartupMessage{Parameters: map[string]string{"": "v"}}).Encode() },
			func() ([]byte, error) { return (&StartupMessage{Parameters: map[string]string{"k\x00": "v"}}).Encode() },
			func() ([]byte, error) { return (&Query{Query: "SELECT\x001"}).Encode() },
			func() ([]byte, error) { return (&Describe{ObjectType: 'X'}).Encode() },
			func() ([]byte, error) { return (&Close{ObjectType: 'X'}).Encode() },
			func() ([]byte, error) { return (&Bind{ParameterFormatCodes: []int16{2}}).Encode() },
			func() ([]byte, error) { return (&Bind{ResultFormatCodes: []int16{2}}).Encode() },
			func() ([]byte, error) { return (&ReadyForQuery{TxStatus: 'X'}).Encode() },
			func() ([]byte, error) { return (&AuthenticationSASL{Mechanisms: []string{""}}).Encode() },
			func() ([]byte, error) { return (&PGError{Position: -1}).Encode() },
			func() ([]byte, error) { return (&PGError{Extra: map[byte]string{0: "x"}}).Encode() },
			func() ([]byte, error) { return (&RowDescription{Fields: []FieldDescription{{Format: 2}}}).Encode() },
			func() ([]byte, error) { return (&CopyInResponse{OverallFormat: 2}).Encode() },
			func() ([]byte, error) { return (&CopyOutResponse{ColumnFormats: []int16{2}}).Encode() },
		}
		for i, fn := range badEncodes {
			if _, err := fn(); !errors.Is(err, ErrMalformedMessage) {
				t.Fatalf("case %d: err = %v, want ErrMalformedMessage", i, err)
			}
		}
	})

	t.Run("ssl_response_and_eof", func(t *testing.T) {
		var buf bytes.Buffer
		if err := WriteSSLResponse(&buf, true); err != nil {
			t.Fatalf("WriteSSLResponse(true): %v", err)
		}
		if err := WriteSSLResponse(&buf, false); err != nil {
			t.Fatalf("WriteSSLResponse(false): %v", err)
		}
		buf.WriteByte('Z')

		ok, err := ReadSSLResponse(&buf)
		if err != nil || !ok {
			t.Fatalf("ReadSSLResponse #1 = (%v, %v), want (true, nil)", ok, err)
		}
		ok, err = ReadSSLResponse(&buf)
		if err != nil || ok {
			t.Fatalf("ReadSSLResponse #2 = (%v, %v), want (false, nil)", ok, err)
		}
		if _, err := ReadSSLResponse(&buf); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("ReadSSLResponse #3 err = %v, want ErrMalformedMessage", err)
		}
		if _, err := ReadSSLResponse(&buf); !errors.Is(err, io.EOF) {
			t.Fatalf("ReadSSLResponse EOF err = %v, want io.EOF", err)
		}
	})
}

type partialWriter struct {
	buf       bytes.Buffer
	chunkSize int
}

func (p *partialWriter) Write(data []byte) (int, error) {
	n := len(data)
	if n > p.chunkSize {
		n = p.chunkSize
	}
	return p.buf.Write(data[:n])
}

type zeroWriter struct{}

func (zeroWriter) Write([]byte) (int, error) { return 0, nil }

func TestRawFrameHelpersAndShortWrites(t *testing.T) {
	pw := &partialWriter{chunkSize: 2}
	if err := WriteStartupFrame(pw, []byte{0, 3, 0, 0, 0}); err != nil {
		t.Fatalf("WriteStartupFrame: %v", err)
	}
	if err := WriteFrame(pw, TagQuery, []byte("SELECT 1\x00")); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}

	wr := NewWriter(pw)
	if err := wr.SetMaxFrameSize(4096); err != nil {
		t.Fatalf("Writer.SetMaxFrameSize: %v", err)
	}
	if wr.MaxFrameSize() != 4096 {
		t.Fatalf("Writer.MaxFrameSize = %d, want 4096", wr.MaxFrameSize())
	}
	if err := wr.WriteStartupFrame([]byte{0x04, 0xd2, 0x16, 0x2f}); err != nil {
		t.Fatalf("Writer.WriteStartupFrame: %v", err)
	}
	if err := wr.WriteFrame(TagSync, nil); err != nil {
		t.Fatalf("Writer.WriteFrame: %v", err)
	}

	rd := NewReader(&pw.buf)
	if err := rd.SetMaxFrameSize(4096); err != nil {
		t.Fatalf("Reader.SetMaxFrameSize: %v", err)
	}
	if rd.MaxFrameSize() != 4096 || rd.AuthMode() != AuthModePassword {
		t.Fatalf("unexpected reader settings: max=%d auth=%d", rd.MaxFrameSize(), rd.AuthMode())
	}

	s1, err := rd.ReadStartup()
	if err != nil {
		t.Fatalf("ReadStartup #1: %v", err)
	}
	if _, ok := s1.(*StartupMessage); !ok {
		t.Fatalf("got %T, want *StartupMessage", s1)
	}
	f1, err := rd.ReadFrontend()
	if err != nil {
		t.Fatalf("ReadFrontend #1: %v", err)
	}
	if q, ok := f1.(*Query); !ok || q.Query != "SELECT 1" {
		t.Fatalf("got %#v, want Query(SELECT 1)", f1)
	}
	s2, err := rd.ReadStartup()
	if err != nil {
		t.Fatalf("ReadStartup #2: %v", err)
	}
	if _, ok := s2.(*SSLRequest); !ok {
		t.Fatalf("got %T, want *SSLRequest", s2)
	}
	f2, err := rd.ReadFrontend()
	if err != nil {
		t.Fatalf("ReadFrontend #2: %v", err)
	}
	if _, ok := f2.(*Sync); !ok {
		t.Fatalf("got %T, want *Sync", f2)
	}

	// Verify zero-progress writer triggers io.ErrShortWrite.
	if err := WriteFrame(zeroWriter{}, TagSync, nil); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("WriteFrame(zeroWriter) err = %v, want io.ErrShortWrite", err)
	}
	if err := WriteStartupFrame(zeroWriter{}, []byte{1, 2}); !errors.Is(err, ErrInvalidFrameLength) {
		t.Fatalf("WriteStartupFrame(short payload) err = %v, want ErrInvalidFrameLength", err)
	}

	// Verify AuthType() codes on Authentication* messages.
	authTypes := []struct {
		got  int32
		want int32
	}{
		{(&AuthenticationOk{}).AuthType(), AuthOK},
		{(&AuthenticationKerberosV5{}).AuthType(), AuthKerberosV5},
		{(&AuthenticationCleartextPassword{}).AuthType(), AuthCleartextPassword},
		{(&AuthenticationMD5Password{}).AuthType(), AuthMD5Password},
		{(&AuthenticationSCMCredential{}).AuthType(), AuthSCMCredential},
		{(&AuthenticationGSS{}).AuthType(), AuthGSS},
		{(&AuthenticationGSSContinue{}).AuthType(), AuthGSSContinue},
		{(&AuthenticationSSPI{}).AuthType(), AuthSSPI},
		{(&AuthenticationSASL{}).AuthType(), AuthSASL},
		{(&AuthenticationSASLContinue{}).AuthType(), AuthSASLContinue},
		{(&AuthenticationSASLFinal{}).AuthType(), AuthSASLFinal},
	}
	for _, tc := range authTypes {
		if tc.got != tc.want {
			t.Fatalf("AuthType() = %d, want %d", tc.got, tc.want)
		}
	}
}

// oneByteReader forces fragmented 1-byte reads to verify frame assembly over arbitrary boundaries.
type oneByteReader struct {
	r io.Reader
}

func (o oneByteReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return o.r.Read(p[:1])
}

func TestFragmentedStreamingAndPipelinedBuffer(t *testing.T) {
	var stream bytes.Buffer
	wr := NewWriter(&stream)
	msgs := []FrontendMessage{
		&Parse{Name: "get_cas", Query: "SELECT val, ver FROM kv WHERE k = $1", ParameterOIDs: []uint32{25}},
		&Bind{
			PreparedStatement:    "get_cas",
			ParameterFormatCodes: []int16{FormatText},
			Parameters:           [][]byte{[]byte("key1")},
			ResultFormatCodes:    []int16{FormatText, FormatBinary},
		},
		&Describe{ObjectType: ObjectPortal},
		&Execute{MaxRows: 0},
		&Sync{},
	}
	if err := wr.WriteFrontend(msgs...); err != nil {
		t.Fatalf("WriteFrontend batch: %v", err)
	}

	// Verify DecodeFrame iteration across concatenated frames.
	rem := stream.Bytes()
	for i, want := range msgs {
		tag, payload, next, err := DecodeFrame(rem, 0)
		if err != nil {
			t.Fatalf("DecodeFrame[%d]: %v", i, err)
		}
		got, err := DecodeFrontend(tag, payload)
		if err != nil {
			t.Fatalf("DecodeFrontend[%d]: %v", i, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("DecodeFrame[%d] got %#v, want %#v", i, got, want)
		}
		rem = next
	}
	if len(rem) != 0 {
		t.Fatalf("leftover bytes after pipeline decode: %d", len(rem))
	}

	// Verify Reader handles 1-byte fragmented streaming cleanly.
	rd := NewReader(oneByteReader{r: bytes.NewReader(stream.Bytes())})
	for i, want := range msgs {
		got, err := rd.ReadFrontend()
		if err != nil {
			t.Fatalf("ReadFrontend[%d]: %v", i, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("ReadFrontend[%d] got %#v, want %#v", i, got, want)
		}
	}
	if _, err := rd.ReadFrontend(); !errors.Is(err, io.EOF) {
		t.Fatalf("trailing ReadFrontend err = %v, want io.EOF", err)
	}
}

func TestNetPipeStreamingSession(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	_ = clientConn.SetDeadline(time.Now().Add(5 * time.Second))
	_ = serverConn.SetDeadline(time.Now().Add(5 * time.Second))

	serverErr := make(chan error, 1)
	go func() {
		defer close(serverErr)
		sr := NewReader(serverConn)
		sw := NewWriter(serverConn)

		// 1. SSLRequest -> reject TLS
		msg, err := sr.ReadStartup()
		if err != nil {
			serverErr <- err
			return
		}
		if _, ok := msg.(*SSLRequest); !ok {
			serverErr <- errors.New("expected SSLRequest")
			return
		}
		if err := WriteSSLResponse(serverConn, false); err != nil {
			serverErr <- err
			return
		}

		// 2. StartupMessage -> SASL exchange
		msg, err = sr.ReadStartup()
		if err != nil {
			serverErr <- err
			return
		}
		startup, ok := msg.(*StartupMessage)
		if !ok || startup.Parameters["user"] != "pgwire" {
			serverErr <- errors.New("unexpected StartupMessage")
			return
		}
		if err := sw.WriteBackend(&AuthenticationSASL{Mechanisms: []string{"SCRAM-SHA-256"}}); err != nil {
			serverErr <- err
			return
		}

		sr.SetAuthMode(AuthModeSASLInitial)
		msg, err = sr.ReadFrontend()
		if err != nil {
			serverErr <- err
			return
		}
		initResp, ok := msg.(*SASLInitialResponse)
		if !ok || initResp.Mechanism != "SCRAM-SHA-256" {
			serverErr <- errors.New("expected SASLInitialResponse")
			return
		}
		if err := sw.WriteBackend(&AuthenticationSASLContinue{Data: []byte("server-first")}); err != nil {
			serverErr <- err
			return
		}

		sr.SetAuthMode(AuthModeSASL)
		msg, err = sr.ReadFrontend()
		if err != nil {
			serverErr <- err
			return
		}
		if _, ok := msg.(*SASLResponse); !ok {
			serverErr <- errors.New("expected SASLResponse")
			return
		}

		err = sw.WriteBackend(
			&AuthenticationSASLFinal{Data: []byte("server-final")},
			&AuthenticationOk{},
			&ParameterStatus{Name: "server_version", Value: "16.4"},
			&BackendKeyData{PID: 777, SecretKey: 888},
			&ReadyForQuery{TxStatus: TxIdle},
		)
		if err != nil {
			serverErr <- err
			return
		}

		// 3. Extended query pipeline: Parse, Bind, Describe, Execute, Sync
		for range 5 {
			if _, err := sr.ReadFrontend(); err != nil {
				serverErr <- err
				return
			}
		}
		err = sw.WriteBackend(
			&ParseComplete{},
			&BindComplete{},
			&RowDescription{Fields: []FieldDescription{
				{Name: "k", TypeOID: 25, TypeSize: -1, TypeModifier: -1, Format: FormatText},
				{Name: "v", TypeOID: 17, TypeSize: -1, TypeModifier: -1, Format: FormatBinary},
			}},
			&DataRow{Values: [][]byte{nil, {}}},
			&CommandComplete{CommandTag: "SELECT 1"},
			&ReadyForQuery{TxStatus: TxIdle},
		)
		if err != nil {
			serverErr <- err
			return
		}

		// 4. Simple query returning NoticeResponse + PGError + ReadyForQuery(TxFailed)
		if _, err := sr.ReadFrontend(); err != nil {
			serverErr <- err
			return
		}
		err = sw.WriteBackend(
			&NoticeResponse{Severity: "NOTICE", Message: "retrying"},
			&PGError{Severity: "ERROR", Code: "40001", Message: "serialization failure"},
			&ReadyForQuery{TxStatus: TxFailed},
		)
		if err != nil {
			serverErr <- err
			return
		}

		// 5. Terminate
		term, err := sr.ReadFrontend()
		if err != nil {
			serverErr <- err
			return
		}
		if _, ok := term.(*Terminate); !ok {
			serverErr <- errors.New("expected Terminate")
			return
		}
	}()

	cr := NewReader(clientConn)
	cw := NewWriter(clientConn)

	// 1. SSL negotiation
	if err := cw.WriteFrontend(&SSLRequest{}); err != nil {
		t.Fatalf("client SSLRequest: %v", err)
	}
	sslOK, err := ReadSSLResponse(clientConn)
	if err != nil || sslOK {
		t.Fatalf("ReadSSLResponse = (%v, %v), want (false, nil)", sslOK, err)
	}

	// 2. Startup + SASL
	if err := cw.WriteFrontend(&StartupMessage{Parameters: map[string]string{"user": "pgwire"}}); err != nil {
		t.Fatalf("client StartupMessage: %v", err)
	}
	m, err := cr.ReadBackend()
	if err != nil {
		t.Fatalf("client ReadBackend AuthSASL: %v", err)
	}
	if _, ok := m.(*AuthenticationSASL); !ok {
		t.Fatalf("got %T, want *AuthenticationSASL", m)
	}

	if err := cw.WriteFrontend(&SASLInitialResponse{Mechanism: "SCRAM-SHA-256", Data: []byte("client-first")}); err != nil {
		t.Fatalf("client SASLInitialResponse: %v", err)
	}
	m, err = cr.ReadBackend()
	if err != nil {
		t.Fatalf("client ReadBackend AuthSASLContinue: %v", err)
	}
	if _, ok := m.(*AuthenticationSASLContinue); !ok {
		t.Fatalf("got %T, want *AuthenticationSASLContinue", m)
	}

	if err := cw.WriteFrontend(&SASLResponse{Data: []byte("client-final")}); err != nil {
		t.Fatalf("client SASLResponse: %v", err)
	}
	for _, wantType := range []string{
		"*wire.AuthenticationSASLFinal",
		"*wire.AuthenticationOk",
		"*wire.ParameterStatus",
		"*wire.BackendKeyData",
		"*wire.ReadyForQuery",
	} {
		bm, err := cr.ReadBackend()
		if err != nil {
			t.Fatalf("ReadBackend(%s): %v", wantType, err)
		}
		if gotType := reflect.TypeOf(bm).String(); gotType != wantType {
			t.Fatalf("got %s, want %s", gotType, wantType)
		}
	}

	// 3. Extended query pipeline
	err = cw.WriteFrontend(
		&Parse{Query: "SELECT k, v FROM kv"},
		&Bind{},
		&Describe{ObjectType: ObjectPortal},
		&Execute{},
		&Sync{},
	)
	if err != nil {
		t.Fatalf("client pipeline write: %v", err)
	}
	var gotRow *DataRow
	for i := range 6 {
		bm, err := cr.ReadBackend()
		if err != nil {
			t.Fatalf("pipeline ReadBackend[%d]: %v", i, err)
		}
		if dr, ok := bm.(*DataRow); ok {
			gotRow = dr
		}
	}
	if gotRow == nil || gotRow.Values[0] != nil || gotRow.Values[1] == nil || len(gotRow.Values[1]) != 0 {
		t.Fatalf("gotRow = %#v, want [nil, []byte{}]", gotRow)
	}

	// 4. Error + Notice
	if err := cw.WriteFrontend(&Query{Query: "BAD SQL"}); err != nil {
		t.Fatalf("client Query: %v", err)
	}
	bm1, err := cr.ReadBackend()
	if err != nil {
		t.Fatalf("ReadBackend notice: %v", err)
	}
	if _, ok := bm1.(*NoticeResponse); !ok {
		t.Fatalf("got %T, want *NoticeResponse", bm1)
	}
	bm2, err := cr.ReadBackend()
	if err != nil {
		t.Fatalf("ReadBackend error: %v", err)
	}
	pgErr, ok := bm2.(*PGError)
	if !ok || pgErr.Code != "40001" {
		t.Fatalf("got %#v, want *PGError(40001)", bm2)
	}
	bm3, err := cr.ReadBackend()
	if err != nil {
		t.Fatalf("ReadBackend ready: %v", err)
	}
	if rfq, ok := bm3.(*ReadyForQuery); !ok || rfq.TxStatus != TxFailed {
		t.Fatalf("got %#v, want ReadyForQuery(TxFailed)", bm3)
	}

	// 5. Terminate
	if err := cw.WriteFrontend(&Terminate{}); err != nil {
		t.Fatalf("client Terminate: %v", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server error: %v", err)
	}
}

func TestConcurrentWritersAndFullDuplexRace(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	_ = c1.SetDeadline(time.Now().Add(5 * time.Second))
	_ = c2.SetDeadline(time.Now().Add(5 * time.Second))

	const numWorkers = 4
	const msgsPerWorker = 25
	total := numWorkers * msgsPerWorker

	w1 := NewWriter(c1)
	r1 := NewReader(c1)
	w2 := NewWriter(c2)
	r2 := NewReader(c2)

	var wg sync.WaitGroup
	errCh := make(chan error, 8)

	// Side 1: multiple goroutines concurrently writing CopyData frames using shared Writer w1,
	// plus concurrent MaxFrameSize reads.
	for g := range numWorkers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range msgsPerWorker {
				_ = w1.MaxFrameSize()
				if err := w1.WriteFrontend(&CopyData{Data: []byte{byte(id), byte(i)}}); err != nil {
					errCh <- err
					return
				}
			}
		}(g)
	}

	// Side 2: reader consumes all frontend CopyData frames while concurrently writing backend DataRows.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range total {
			_ = r2.MaxFrameSize()
			msg, err := r2.ReadFrontend()
			if err != nil {
				errCh <- err
				return
			}
			cd, ok := msg.(*CopyData)
			if !ok || len(cd.Data) != 2 {
				errCh <- errors.New("corrupt CopyData on concurrent write")
				return
			}
			if err := w2.WriteBackend(&DataRow{Values: [][]byte{cd.Data, nil, {}}}); err != nil {
				errCh <- err
				return
			}
		}
	}()

	// Side 1: reader consumes all echoed backend DataRows concurrently with Side 1 writers.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range total {
			msg, err := r1.ReadBackend()
			if err != nil {
				errCh <- err
				return
			}
			dr, ok := msg.(*DataRow)
			if !ok || len(dr.Values) != 3 || dr.Values[1] != nil || dr.Values[2] == nil || len(dr.Values[2]) != 0 {
				errCh <- errors.New("corrupt DataRow on concurrent echo")
				return
			}
		}
	}()

	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("concurrent net.Pipe error: %v", err)
		}
	}
}

func TestDocumentedCapsAndCapPlusOne(t *testing.T) {
	t.Run("default_max_frame_size_cap_and_cap_plus_one", func(t *testing.T) {
		// Exact DefaultMaxFrameSize tagged frame (1 tag + 4 length + (DefaultMaxFrameSize-4) payload).
		buf := make([]byte, 1+DefaultMaxFrameSize)
		buf[0] = TagCopyData
		binary.BigEndian.PutUint32(buf[1:5], uint32(DefaultMaxFrameSize))
		tag, payload, rest, err := DecodeFrame(buf, 0)
		if err != nil {
			t.Fatalf("DecodeFrame at exact DefaultMaxFrameSize failed: %v", err)
		}
		if tag != TagCopyData || len(payload) != DefaultMaxFrameSize-4 || len(rest) != 0 {
			t.Fatalf("unexpected DecodeFrame at cap: tag=%q len=%d rest=%d", tag, len(payload), len(rest))
		}

		// Cap + 1 header must reject with ErrFrameTooLarge.
		var overHdr [5]byte
		overHdr[0] = TagCopyData
		binary.BigEndian.PutUint32(overHdr[1:5], uint32(DefaultMaxFrameSize+1))
		if _, _, _, err := DecodeFrame(overHdr[:], 0); !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("DecodeFrame(cap+1) err = %v, want ErrFrameTooLarge", err)
		}
		if _, _, err := ReadFrame(&headerOnlyReader{hdr: overHdr[:]}, 0); !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("ReadFrame(cap+1) err = %v, want ErrFrameTooLarge", err)
		}

		// Exact DefaultMaxFrameSize startup frame (4 length + (DefaultMaxFrameSize-4) payload).
		startupBuf := buf[:DefaultMaxFrameSize]
		binary.BigEndian.PutUint32(startupBuf[0:4], uint32(DefaultMaxFrameSize))
		sPayload, sRest, err := DecodeStartupFrame(startupBuf, 0)
		if err != nil {
			t.Fatalf("DecodeStartupFrame at exact DefaultMaxFrameSize failed: %v", err)
		}
		if len(sPayload) != DefaultMaxFrameSize-4 || len(sRest) != 0 {
			t.Fatalf("unexpected DecodeStartupFrame at cap: len=%d rest=%d", len(sPayload), len(sRest))
		}

		var overStartup [4]byte
		binary.BigEndian.PutUint32(overStartup[:], uint32(DefaultMaxFrameSize+1))
		if _, _, err := DecodeStartupFrame(overStartup[:], 0); !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("DecodeStartupFrame(cap+1) err = %v, want ErrFrameTooLarge", err)
		}
		if _, err := ReadStartupFrame(&headerOnlyReader{hdr: overStartup[:]}, 0); !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("ReadStartupFrame(cap+1) err = %v, want ErrFrameTooLarge", err)
		}
	})

	t.Run("custom_frame_cap_and_cap_plus_one", func(t *testing.T) {
		const capLen = 64
		var dst bytes.Buffer
		w, err := NewWriterWithLimit(&dst, capLen)
		if err != nil {
			t.Fatalf("NewWriterWithLimit(%d) failed: %v", capLen, err)
		}
		// Tagged payload of capLen-4 => frame length == capLen (OK).
		if err := w.WriteFrame(TagCopyData, make([]byte, capLen-4)); err != nil {
			t.Fatalf("WriteFrame at cap failed: %v", err)
		}
		// Tagged payload of capLen-3 => frame length == capLen+1 (ErrFrameTooLarge).
		if err := w.WriteFrame(TagCopyData, make([]byte, capLen-3)); !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("WriteFrame at cap+1 err = %v, want ErrFrameTooLarge", err)
		}
		// Startup payload of capLen-4 => frame length == capLen (OK).
		if err := w.WriteStartupFrame(make([]byte, capLen-4)); err != nil {
			t.Fatalf("WriteStartupFrame at cap failed: %v", err)
		}
		// Startup payload of capLen-3 => frame length == capLen+1 (ErrFrameTooLarge).
		if err := w.WriteStartupFrame(make([]byte, capLen-3)); !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("WriteStartupFrame at cap+1 err = %v, want ErrFrameTooLarge", err)
		}
		// WriteFrontend / WriteBackend at cap vs cap+1.
		if err := w.WriteFrontend(&CopyData{Data: make([]byte, capLen-4)}); err != nil {
			t.Fatalf("WriteFrontend at cap failed: %v", err)
		}
		if err := w.WriteFrontend(&CopyData{Data: make([]byte, capLen-3)}); !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("WriteFrontend at cap+1 err = %v, want ErrFrameTooLarge", err)
		}
		if err := w.WriteBackend(&CopyData{Data: make([]byte, capLen-4)}); err != nil {
			t.Fatalf("WriteBackend at cap failed: %v", err)
		}
		if err := w.WriteBackend(&CopyData{Data: make([]byte, capLen-3)}); !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("WriteBackend at cap+1 err = %v, want ErrFrameTooLarge", err)
		}
	})

	t.Run("int16_count_caps_32767_vs_32768", func(t *testing.T) {
		const maxI16 = math.MaxInt16

		// Parse.ParameterOIDs: 32767 ok, 32768 and 70000 fail.
		oidsCap := make([]uint32, maxI16)
		oidsCap[0] = 23
		oidsCap[maxI16-1] = 25
		raw, err := (&Parse{Name: "s", Query: "SELECT 1", ParameterOIDs: oidsCap}).Encode()
		if err != nil {
			t.Fatalf("Parse at MaxInt16 encode failed: %v", err)
		}
		tag, payload, _, err := DecodeFrame(raw, 0)
		if err != nil {
			t.Fatalf("Parse at MaxInt16 frame decode failed: %v", err)
		}
		gotFe, err := DecodeFrontend(tag, payload)
		if err != nil {
			t.Fatalf("Parse at MaxInt16 decode failed: %v", err)
		}
		if len(gotFe.(*Parse).ParameterOIDs) != maxI16 {
			t.Fatalf("Parse decoded OID count = %d, want %d", len(gotFe.(*Parse).ParameterOIDs), maxI16)
		}
		if _, err := (&Parse{ParameterOIDs: make([]uint32, maxI16+1)}).Encode(); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("Parse(MaxInt16+1) err = %v, want ErrMalformedMessage", err)
		}
		if _, err := (&Parse{ParameterOIDs: make([]uint32, 70000)}).Encode(); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("Parse(70000) err = %v, want ErrMalformedMessage", err)
		}

		// Bind: 32767 ok, 32768 fail for format codes and parameters.
		fmtsCap := make([]int16, maxI16)
		paramsCap := make([][]byte, maxI16)
		paramsCap[0] = []byte("a")
		paramsCap[maxI16-1] = []byte{}
		bRaw, err := (&Bind{
			DestinationPortal:    "p",
			PreparedStatement:    "s",
			ParameterFormatCodes: fmtsCap,
			Parameters:           paramsCap,
			ResultFormatCodes:    fmtsCap,
		}).Encode()
		if err != nil {
			t.Fatalf("Bind at MaxInt16 encode failed: %v", err)
		}
		tag, payload, _, err = DecodeFrame(bRaw, 0)
		if err != nil {
			t.Fatalf("Bind at MaxInt16 frame decode failed: %v", err)
		}
		gotBind, err := DecodeFrontend(tag, payload)
		if err != nil {
			t.Fatalf("Bind at MaxInt16 decode failed: %v", err)
		}
		if len(gotBind.(*Bind).Parameters) != maxI16 || len(gotBind.(*Bind).ParameterFormatCodes) != maxI16 || len(gotBind.(*Bind).ResultFormatCodes) != maxI16 {
			t.Fatalf("Bind decoded counts mismatch")
		}
		if _, err := (&Bind{ParameterFormatCodes: make([]int16, maxI16+1)}).Encode(); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("Bind param formats (MaxInt16+1) err = %v, want ErrMalformedMessage", err)
		}
		if _, err := (&Bind{Parameters: make([][]byte, maxI16+1)}).Encode(); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("Bind params (MaxInt16+1) err = %v, want ErrMalformedMessage", err)
		}
		if _, err := (&Bind{ResultFormatCodes: make([]int16, maxI16+1)}).Encode(); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("Bind result formats (MaxInt16+1) err = %v, want ErrMalformedMessage", err)
		}

		// DataRow: 32767 ok, 32768 fail.
		drRaw, err := (&DataRow{Values: paramsCap}).Encode()
		if err != nil {
			t.Fatalf("DataRow at MaxInt16 encode failed: %v", err)
		}
		tag, payload, _, err = DecodeFrame(drRaw, 0)
		if err != nil {
			t.Fatalf("DataRow at MaxInt16 frame decode failed: %v", err)
		}
		gotDR, err := DecodeBackend(tag, payload)
		if err != nil {
			t.Fatalf("DataRow at MaxInt16 decode failed: %v", err)
		}
		if len(gotDR.(*DataRow).Values) != maxI16 {
			t.Fatalf("DataRow decoded count = %d, want %d", len(gotDR.(*DataRow).Values), maxI16)
		}
		if _, err := (&DataRow{Values: make([][]byte, maxI16+1)}).Encode(); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("DataRow(MaxInt16+1) err = %v, want ErrMalformedMessage", err)
		}

		// ParameterDescription: 32767 ok, 32768 fail.
		pdRaw, err := (&ParameterDescription{ParameterOIDs: oidsCap}).Encode()
		if err != nil {
			t.Fatalf("ParameterDescription at MaxInt16 encode failed: %v", err)
		}
		tag, payload, _, err = DecodeFrame(pdRaw, 0)
		if err != nil {
			t.Fatalf("ParameterDescription frame decode failed: %v", err)
		}
		gotPD, err := DecodeBackend(tag, payload)
		if err != nil {
			t.Fatalf("ParameterDescription decode failed: %v", err)
		}
		if len(gotPD.(*ParameterDescription).ParameterOIDs) != maxI16 {
			t.Fatalf("ParameterDescription count = %d, want %d", len(gotPD.(*ParameterDescription).ParameterOIDs), maxI16)
		}
		if _, err := (&ParameterDescription{ParameterOIDs: make([]uint32, maxI16+1)}).Encode(); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("ParameterDescription(MaxInt16+1) err = %v, want ErrMalformedMessage", err)
		}

		// RowDescription: 32767 ok, 32768 fail.
		fieldsCap := make([]FieldDescription, maxI16)
		fieldsCap[0] = FieldDescription{Name: "c0", TypeOID: 25, Format: FormatText}
		fieldsCap[maxI16-1] = FieldDescription{Name: "clast", TypeOID: 23, Format: FormatBinary}
		rdRaw, err := (&RowDescription{Fields: fieldsCap}).Encode()
		if err != nil {
			t.Fatalf("RowDescription at MaxInt16 encode failed: %v", err)
		}
		tag, payload, _, err = DecodeFrame(rdRaw, 0)
		if err != nil {
			t.Fatalf("RowDescription frame decode failed: %v", err)
		}
		gotRD, err := DecodeBackend(tag, payload)
		if err != nil {
			t.Fatalf("RowDescription decode failed: %v", err)
		}
		if len(gotRD.(*RowDescription).Fields) != maxI16 {
			t.Fatalf("RowDescription count = %d, want %d", len(gotRD.(*RowDescription).Fields), maxI16)
		}
		if _, err := (&RowDescription{Fields: make([]FieldDescription, maxI16+1)}).Encode(); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("RowDescription(MaxInt16+1) err = %v, want ErrMalformedMessage", err)
		}

		// Copy*Response: 32767 ok, 32768 fail.
		ciRaw, err := (&CopyInResponse{OverallFormat: 0, ColumnFormats: fmtsCap}).Encode()
		if err != nil {
			t.Fatalf("CopyInResponse at MaxInt16 encode failed: %v", err)
		}
		tag, payload, _, err = DecodeFrame(ciRaw, 0)
		if err != nil {
			t.Fatalf("CopyInResponse frame decode failed: %v", err)
		}
		gotCI, err := DecodeBackend(tag, payload)
		if err != nil {
			t.Fatalf("CopyInResponse decode failed: %v", err)
		}
		if len(gotCI.(*CopyInResponse).ColumnFormats) != maxI16 {
			t.Fatalf("CopyInResponse count = %d, want %d", len(gotCI.(*CopyInResponse).ColumnFormats), maxI16)
		}
		if _, err := (&CopyInResponse{ColumnFormats: make([]int16, maxI16+1)}).Encode(); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("CopyInResponse(MaxInt16+1) err = %v, want ErrMalformedMessage", err)
		}
		if _, err := (&CopyOutResponse{ColumnFormats: make([]int16, maxI16+1)}).Encode(); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("CopyOutResponse(MaxInt16+1) err = %v, want ErrMalformedMessage", err)
		}
		if _, err := (&CopyBothResponse{ColumnFormats: make([]int16, maxI16+1)}).Encode(); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("CopyBothResponse(MaxInt16+1) err = %v, want ErrMalformedMessage", err)
		}
	})
}

func TestUTF8Safety(t *testing.T) {
	t.Run("multibyte_utf8_roundtrip", func(t *testing.T) {
		feMsgs := []FrontendMessage{
			&StartupMessage{ProtocolVersion: ProtocolVersion3, Parameters: map[string]string{"user": "αβγ", "database": "日本語db"}},
			&Query{Query: "SELECT 'café 🚀'"},
			&Parse{Name: "stmt_λ", Query: "SELECT $1::text -- 日本語"},
			&Bind{DestinationPortal: "portal_π", PreparedStatement: "stmt_λ", Parameters: [][]byte{[]byte("raw\xff\x00bytes")}},
		}
		for _, m := range feMsgs {
			raw, err := EncodeFrontend(m)
			if err != nil {
				t.Fatalf("EncodeFrontend(%T) failed: %v", m, err)
			}
			var got FrontendMessage
			if m.MessageType() == 0 {
				p, _, err := DecodeStartupFrame(raw, 0)
				if err != nil {
					t.Fatalf("DecodeStartupFrame(%T) failed: %v", m, err)
				}
				got, err = DecodeStartup(p)
				if err != nil {
					t.Fatalf("DecodeStartup(%T) failed: %v", m, err)
				}
			} else {
				tag, p, _, err := DecodeFrame(raw, 0)
				if err != nil {
					t.Fatalf("DecodeFrame(%T) failed: %v", m, err)
				}
				got, err = DecodeFrontend(tag, p)
				if err != nil {
					t.Fatalf("DecodeFrontend(%T) failed: %v", m, err)
				}
			}
			if !reflect.DeepEqual(got, m) {
				t.Fatalf("UTF-8 round-trip mismatch for %T:\ngot:  %#v\nwant: %#v", m, got, m)
			}
		}

		beMsgs := []BackendMessage{
			&CommandComplete{CommandTag: "SELECT 日本語"},
			&ParameterStatus{Name: "application_name", Value: "catena-🚀"},
			&NotificationResponse{PID: 7, Channel: "chan_λ", Payload: "café"},
			&RowDescription{Fields: []FieldDescription{{Name: "col_日本語", TypeOID: 25}}},
			&PGError{Severity: "ERROR", Code: "42P01", Message: "テーブルが存在しません"},
			&NoticeResponse{Severity: "NOTICE", Message: "café notice"},
		}
		for _, m := range beMsgs {
			raw, err := EncodeBackend(m)
			if err != nil {
				t.Fatalf("EncodeBackend(%T) failed: %v", m, err)
			}
			tag, p, _, err := DecodeFrame(raw, 0)
			if err != nil {
				t.Fatalf("DecodeFrame(%T) failed: %v", m, err)
			}
			got, err := DecodeBackend(tag, p)
			if err != nil {
				t.Fatalf("DecodeBackend(%T) failed: %v", m, err)
			}
			if !reflect.DeepEqual(got, m) {
				t.Fatalf("UTF-8 round-trip mismatch for %T:\ngot:  %#v\nwant: %#v", m, got, m)
			}
		}
	})

	t.Run("invalid_utf8_rejected_on_encode_and_decode", func(t *testing.T) {
		badStr := "bad\xffutf8"
		if _, err := (&Query{Query: badStr}).Encode(); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("Query invalid UTF-8 encode err = %v, want ErrMalformedMessage", err)
		}
		if _, err := (&CommandComplete{CommandTag: badStr}).Encode(); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("CommandComplete invalid UTF-8 encode err = %v, want ErrMalformedMessage", err)
		}
		if _, err := (&PGError{Severity: "ERROR", Message: badStr}).Encode(); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("PGError invalid UTF-8 encode err = %v, want ErrMalformedMessage", err)
		}
		if _, err := (&NoticeResponse{Severity: "NOTICE", Message: badStr}).Encode(); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("NoticeResponse invalid UTF-8 encode err = %v, want ErrMalformedMessage", err)
		}

		// Invalid UTF-8 bytes in wire payloads must fail decode with ErrMalformedMessage.
		if _, err := DecodeFrontend(TagQuery, []byte{0xff, 0x00}); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("DecodeFrontend(Query, bad UTF-8) err = %v, want ErrMalformedMessage", err)
		}
		if _, err := DecodePasswordMessage([]byte{0xfe, 0x00}); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("DecodePasswordMessage(bad UTF-8) err = %v, want ErrMalformedMessage", err)
		}
		if _, err := DecodeBackend(TagCommandComplete, []byte{0xff, 0x00}); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("DecodeBackend(CommandComplete, bad UTF-8) err = %v, want ErrMalformedMessage", err)
		}
		if _, err := DecodeBackend(TagErrorResponse, []byte{'M', 0xff, 0x00, 0x00}); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("DecodeBackend(ErrorResponse, bad UTF-8) err = %v, want ErrMalformedMessage", err)
		}
		if _, err := DecodeBackend(TagNoticeResponse, []byte{'M', 0xff, 0x00, 0x00}); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("DecodeBackend(NoticeResponse, bad UTF-8) err = %v, want ErrMalformedMessage", err)
		}

		// PGError.Error() and NoticeResponse.String() must never panic on invalid UTF-8 and always produce valid UTF-8.
		errStr := (&PGError{Severity: "ERROR", Code: "XX000", Message: badStr}).Error()
		if !utf8.ValidString(errStr) || !strings.Contains(errStr, "ERROR:") || !strings.Contains(errStr, "XX000") {
			t.Fatalf("PGError.Error() on invalid UTF-8 = %q, want valid sanitized UTF-8", errStr)
		}
		notStr := (&NoticeResponse{Severity: "NOTICE", Message: badStr}).String()
		if !utf8.ValidString(notStr) || !strings.Contains(notStr, "NOTICE:") {
			t.Fatalf("NoticeResponse.String() on invalid UTF-8 = %q, want valid sanitized UTF-8", notStr)
		}
	})
}

func TestFariWireDirectVerification(t *testing.T) {
	if ok, err := fariwire.TryTestFrameCaps(); err != nil || !ok {
		t.Fatalf("fariwire.TryTestFrameCaps() = (%v, %v), want (true, nil)", ok, err)
	}
	if ok, err := fariwire.TryTestWireRoundtrips(); err != nil || !ok {
		t.Fatalf("fariwire.TryTestWireRoundtrips() = (%v, %v), want (true, nil)", ok, err)
	}
}

func TestLargeCStringAndSharedPrefixRoundTrips(t *testing.T) {
	const fourMiB = 4 << 20 // 4194304 (exact former F5-BOUND off-by-one boundary)

	t.Run("query_4mib_and_larger", func(t *testing.T) {
		for _, sz := range []int{4000000, fourMiB, fourMiB + 1, 5 << 20} {
			q := &Query{Query: strings.Repeat("a", sz)}
			raw, err := q.Encode()
			if err != nil {
				t.Fatalf("Query(len=%d).Encode(): %v", sz, err)
			}
			tag, payload, err := ReadFrame(bytes.NewReader(raw), 0)
			if err != nil {
				t.Fatalf("ReadFrame(len=%d): %v", sz, err)
			}
			got, err := DecodeFrontend(tag, payload)
			if err != nil {
				t.Fatalf("DecodeFrontend(len=%d): %v", sz, err)
			}
			gotQ, ok := got.(*Query)
			if !ok || len(gotQ.Query) != sz || gotQ.Query != q.Query {
				t.Fatalf("Query(len=%d) round-trip mismatch (got type=%T len=%d)", sz, got, len(gotQ.Query))
			}
		}
	})

	t.Run("unterminated_4mib_cstring_no_trap", func(t *testing.T) {
		for _, sz := range []int{4000000, fourMiB, fourMiB + 1} {
			payload := bytes.Repeat([]byte{'a'}, sz)
			_, err := DecodeFrontend(TagQuery, payload)
			if !errors.Is(err, ErrMalformedMessage) {
				t.Fatalf("DecodeFrontend(unterminated len=%d) err = %v, want ErrMalformedMessage", sz, err)
			}
			if strings.Contains(err.Error(), "F5-BOUND") || strings.Contains(err.Error(), "MaxIters") {
				t.Fatalf("DecodeFrontend(unterminated len=%d) hit Fari loop trap: %v", sz, err)
			}
		}
	})

	t.Run("other_messages_4mib_cstrings", func(t *testing.T) {
		big := strings.Repeat("x", fourMiB)

		feCases := []FrontendMessage{
			&Parse{Name: "p", Query: big},
			&Bind{DestinationPortal: big, PreparedStatement: "s"},
		}
		for _, m := range feCases {
			raw, err := EncodeFrontend(m)
			if err != nil {
				t.Fatalf("EncodeFrontend(%T): %v", m, err)
			}
			tag, payload, rest, err := DecodeFrame(raw, 0)
			if err != nil || len(rest) != 0 {
				t.Fatalf("DecodeFrame(%T): err=%v rest=%d", m, err, len(rest))
			}
			got, err := DecodeFrontend(tag, payload)
			if err != nil {
				t.Fatalf("DecodeFrontend(%T): %v", m, err)
			}
			if !reflect.DeepEqual(got, m) {
				t.Fatalf("4MiB round-trip mismatch for %T", m)
			}
		}

		beCases := []BackendMessage{
			&CommandComplete{CommandTag: big},
			&PGError{Severity: "ERROR", Code: "XX000", Message: big},
			&NoticeResponse{Severity: "NOTICE", Message: big},
			&RowDescription{Fields: []FieldDescription{{Name: big, TypeOID: 25, Format: FormatText}}},
			&ParameterStatus{Name: "p", Value: big},
			&NotificationResponse{PID: 7, Channel: "ch", Payload: big},
			&AuthenticationSASL{Mechanisms: []string{big}},
		}
		for _, m := range beCases {
			raw, err := EncodeBackend(m)
			if err != nil {
				t.Fatalf("EncodeBackend(%T): %v", m, err)
			}
			tag, payload, rest, err := DecodeFrame(raw, 0)
			if err != nil || len(rest) != 0 {
				t.Fatalf("DecodeFrame(%T): err=%v rest=%d", m, err, len(rest))
			}
			got, err := DecodeBackend(tag, payload)
			if err != nil {
				t.Fatalf("DecodeBackend(%T): %v", m, err)
			}
			if !reflect.DeepEqual(got, m) {
				t.Fatalf("4MiB round-trip mismatch for %T", m)
			}
		}
	})

	t.Run("startup_keys_with_4mib_shared_prefix", func(t *testing.T) {
		prefix := strings.Repeat("k", fourMiB)
		kA := prefix + "a"
		kB := prefix + "b"
		msg := &StartupMessage{
			ProtocolVersion: ProtocolVersion3,
			Parameters: map[string]string{
				kB: "vb",
				kA: "va",
			},
		}
		raw, err := msg.Encode()
		if err != nil {
			t.Fatalf("StartupMessage(4MiB shared prefix).Encode(): %v", err)
		}
		payload, rest, err := DecodeStartupFrame(raw, 0)
		if err != nil || len(rest) != 0 {
			t.Fatalf("DecodeStartupFrame: err=%v rest=%d", err, len(rest))
		}
		// Verify deterministic lexicographic sort placed kA before kB on the wire.
		idxA := bytes.Index(payload, []byte("a\x00va\x00"))
		idxB := bytes.Index(payload, []byte("b\x00vb\x00"))
		if idxA < 0 || idxB < 0 || idxA >= idxB {
			t.Fatalf("expected kA sorted before kB on wire (idxA=%d, idxB=%d)", idxA, idxB)
		}
		got, err := DecodeStartup(payload)
		if err != nil {
			t.Fatalf("DecodeStartup(4MiB shared prefix): %v", err)
		}
		gotSU, ok := got.(*StartupMessage)
		if !ok || gotSU.Parameters[kA] != "va" || gotSU.Parameters[kB] != "vb" || len(gotSU.Parameters) != 2 {
			t.Fatalf("DecodeStartup mismatch: got %T len=%d", got, len(gotSU.Parameters))
		}
	})
}

func TestStartupAndSASLCountCapsAndTrapMapping(t *testing.T) {
	t.Run("startup_params_cap_65536_vs_65537", func(t *testing.T) {
		const maxParams = 65536
		params := make(map[string]string, maxParams+1)
		for i := range maxParams {
			params["k"+strconv.Itoa(i)] = "v"
		}
		raw, err := (&StartupMessage{ProtocolVersion: ProtocolVersion3, Parameters: params}).Encode()
		if err != nil {
			t.Fatalf("StartupMessage(%d params).Encode() failed: %v", maxParams, err)
		}
		payload, rest, err := DecodeStartupFrame(raw, 0)
		if err != nil || len(rest) != 0 {
			t.Fatalf("DecodeStartupFrame(%d params): err=%v rest=%d", maxParams, err, len(rest))
		}
		got, err := DecodeStartup(payload)
		if err != nil {
			t.Fatalf("DecodeStartup(%d params) failed: %v", maxParams, err)
		}
		if len(got.(*StartupMessage).Parameters) != maxParams {
			t.Fatalf("decoded startup param count = %d, want %d", len(got.(*StartupMessage).Parameters), maxParams)
		}

		// Cap + 1 on encode must return ErrMalformedMessage (not ErrFrameTooLarge).
		params["k_overflow"] = "v"
		_, err = (&StartupMessage{ProtocolVersion: ProtocolVersion3, Parameters: params}).Encode()
		if !errors.Is(err, ErrMalformedMessage) || errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("StartupMessage(%d params).Encode() err = %v, want ErrMalformedMessage", maxParams+1, err)
		}

		// Cap + 1 on decode must also return ErrMalformedMessage.
		var overPayload bytes.Buffer
		overPayload.Write([]byte{0, 3, 0, 0})
		for i := range maxParams + 1 {
			overPayload.WriteString("k")
			overPayload.WriteString(strconv.Itoa(i))
			overPayload.WriteString("\x00v\x00")
		}
		overPayload.WriteByte(0)
		_, err = DecodeStartup(overPayload.Bytes())
		if !errors.Is(err, ErrMalformedMessage) || errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("DecodeStartup(%d params) err = %v, want ErrMalformedMessage", maxParams+1, err)
		}
	})

	t.Run("sasl_mechanisms_cap_16384_vs_16385", func(t *testing.T) {
		const maxMechs = 16384
		mechs := make([]string, maxMechs)
		for i := range maxMechs {
			mechs[i] = "M" + strconv.Itoa(i)
		}
		raw, err := (&AuthenticationSASL{Mechanisms: mechs}).Encode()
		if err != nil {
			t.Fatalf("AuthenticationSASL(%d mechs).Encode() failed: %v", maxMechs, err)
		}
		tag, payload, rest, err := DecodeFrame(raw, 0)
		if err != nil || len(rest) != 0 {
			t.Fatalf("DecodeFrame(%d mechs): err=%v rest=%d", maxMechs, err, len(rest))
		}
		got, err := DecodeBackend(tag, payload)
		if err != nil {
			t.Fatalf("DecodeBackend(%d mechs) failed: %v", maxMechs, err)
		}
		if len(got.(*AuthenticationSASL).Mechanisms) != maxMechs {
			t.Fatalf("decoded SASL mechanism count = %d, want %d", len(got.(*AuthenticationSASL).Mechanisms), maxMechs)
		}

		// Cap + 1 on encode must return ErrMalformedMessage (not ErrFrameTooLarge).
		overMechs := append(mechs, "M_OVER")
		_, err = (&AuthenticationSASL{Mechanisms: overMechs}).Encode()
		if !errors.Is(err, ErrMalformedMessage) || errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("AuthenticationSASL(%d mechs).Encode() err = %v, want ErrMalformedMessage", maxMechs+1, err)
		}

		// Cap + 1 on decode must also return ErrMalformedMessage.
		var overPayload bytes.Buffer
		overPayload.Write([]byte{0, 0, 0, 10})
		for i := range maxMechs + 1 {
			overPayload.WriteString("M")
			overPayload.WriteString(strconv.Itoa(i))
			overPayload.WriteByte(0)
		}
		overPayload.WriteByte(0)
		_, err = DecodeBackend(TagAuthentication, overPayload.Bytes())
		if !errors.Is(err, ErrMalformedMessage) || errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("DecodeBackend(SASL %d mechs) err = %v, want ErrMalformedMessage", maxMechs+1, err)
		}
	})

	t.Run("wrap_fari_trap_error_classification", func(t *testing.T) {
		cases := []struct {
			msg  string
			want error
		}{
			{msg: "F5-BOUND: invalid UTF-8 string", want: ErrMalformedMessage},
			{msg: "F5-BOUND: seq length 65537 exceeds max 65536", want: ErrMalformedMessage},
			{msg: "F5-BOUND: seq length 16385 exceeds max 16384", want: ErrMalformedMessage},
			{msg: "F5-BOUND: call depth 33 exceeds MaxCallDepth 32", want: ErrMalformedMessage},
			{msg: "F5-BOUND: bytes length 2 below min 4", want: ErrMalformedMessage},
			{msg: "F5-BOUND: repeat loop exceeded MaxIters without break", want: ErrMalformedMessage},
			{msg: "F5-BOUND: bytes length 536870913 exceeds max 536870912", want: ErrFrameTooLarge},
			{msg: "F5-BOUND: utf8 length 536870913 exceeds max 536870912", want: ErrFrameTooLarge},
			{msg: "F5-BOUND: bytes_concat capacity exceeded", want: ErrFrameTooLarge},
			{msg: "F5-BOUND: string concat capacity exceeded", want: ErrFrameTooLarge},
			{msg: "F5-BOUND: max_alloc_bytes exceeded", want: ErrFrameTooLarge},
		}
		for _, tc := range cases {
			err := wrapFariTrap(errors.New(tc.msg))
			if !errors.Is(err, tc.want) {
				t.Fatalf("wrapFariTrap(%q) = %v, want %v", tc.msg, err, tc.want)
			}
		}
	})
}
