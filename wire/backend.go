package wire

import (
	"fmt"
	"math"
)

// PostgreSQL Authentication* subtype codes inside tag 'R' messages.
const (
	AuthOK                int32 = 0
	AuthKerberosV5        int32 = 2
	AuthCleartextPassword int32 = 3
	AuthMD5Password       int32 = 5
	AuthSCMCredential     int32 = 6
	AuthGSS               int32 = 7
	AuthGSSContinue       int32 = 8
	AuthSSPI              int32 = 9
	AuthSASL              int32 = 10
	AuthSASLContinue      int32 = 11
	AuthSASLFinal         int32 = 12
)

// AuthenticationOk ('R', 0) signals successful client authentication.
type AuthenticationOk struct{}

func (*AuthenticationOk) isBackendMessage() {}
func (*AuthenticationOk) MessageType() byte { return TagAuthentication }
func (*AuthenticationOk) AuthType() int32   { return AuthOK }
func (m *AuthenticationOk) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *AuthenticationOk) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil AuthenticationOk", ErrMalformedMessage)
	}
	return appendAuthFrame(dst, AuthOK, nil)
}

// AuthenticationKerberosV5 ('R', 2) requests Kerberos V5 authentication.
type AuthenticationKerberosV5 struct{}

func (*AuthenticationKerberosV5) isBackendMessage() {}
func (*AuthenticationKerberosV5) MessageType() byte { return TagAuthentication }
func (*AuthenticationKerberosV5) AuthType() int32   { return AuthKerberosV5 }
func (m *AuthenticationKerberosV5) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *AuthenticationKerberosV5) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil AuthenticationKerberosV5", ErrMalformedMessage)
	}
	return appendAuthFrame(dst, AuthKerberosV5, nil)
}

// AuthenticationCleartextPassword ('R', 3) requests a cleartext password.
type AuthenticationCleartextPassword struct{}

func (*AuthenticationCleartextPassword) isBackendMessage() {}
func (*AuthenticationCleartextPassword) MessageType() byte { return TagAuthentication }
func (*AuthenticationCleartextPassword) AuthType() int32   { return AuthCleartextPassword }
func (m *AuthenticationCleartextPassword) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *AuthenticationCleartextPassword) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil AuthenticationCleartextPassword", ErrMalformedMessage)
	}
	return appendAuthFrame(dst, AuthCleartextPassword, nil)
}

// AuthenticationMD5Password ('R', 5) requests an MD5-hashed password using Salt.
type AuthenticationMD5Password struct {
	Salt [4]byte
}

func (*AuthenticationMD5Password) isBackendMessage() {}
func (*AuthenticationMD5Password) MessageType() byte { return TagAuthentication }
func (*AuthenticationMD5Password) AuthType() int32   { return AuthMD5Password }
func (m *AuthenticationMD5Password) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *AuthenticationMD5Password) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil AuthenticationMD5Password", ErrMalformedMessage)
	}
	return appendAuthFrame(dst, AuthMD5Password, func(b []byte) ([]byte, error) {
		return append(b, m.Salt[:]...), nil
	})
}

// AuthenticationSCMCredential ('R', 6) requests SCM credentials (legacy Unix sockets).
type AuthenticationSCMCredential struct{}

func (*AuthenticationSCMCredential) isBackendMessage() {}
func (*AuthenticationSCMCredential) MessageType() byte { return TagAuthentication }
func (*AuthenticationSCMCredential) AuthType() int32   { return AuthSCMCredential }
func (m *AuthenticationSCMCredential) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *AuthenticationSCMCredential) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil AuthenticationSCMCredential", ErrMalformedMessage)
	}
	return appendAuthFrame(dst, AuthSCMCredential, nil)
}

// AuthenticationGSS ('R', 7) requests GSSAPI authentication.
type AuthenticationGSS struct{}

func (*AuthenticationGSS) isBackendMessage() {}
func (*AuthenticationGSS) MessageType() byte { return TagAuthentication }
func (*AuthenticationGSS) AuthType() int32   { return AuthGSS }
func (m *AuthenticationGSS) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *AuthenticationGSS) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil AuthenticationGSS", ErrMalformedMessage)
	}
	return appendAuthFrame(dst, AuthGSS, nil)
}

// AuthenticationGSSContinue ('R', 8) carries GSSAPI/SSPI continuation data.
type AuthenticationGSSContinue struct {
	Data []byte
}

func (*AuthenticationGSSContinue) isBackendMessage() {}
func (*AuthenticationGSSContinue) MessageType() byte { return TagAuthentication }
func (*AuthenticationGSSContinue) AuthType() int32   { return AuthGSSContinue }
func (m *AuthenticationGSSContinue) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *AuthenticationGSSContinue) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil AuthenticationGSSContinue", ErrMalformedMessage)
	}
	return appendAuthFrame(dst, AuthGSSContinue, func(b []byte) ([]byte, error) {
		return append(b, m.Data...), nil
	})
}

// AuthenticationSSPI ('R', 9) requests SSPI authentication.
type AuthenticationSSPI struct{}

func (*AuthenticationSSPI) isBackendMessage() {}
func (*AuthenticationSSPI) MessageType() byte { return TagAuthentication }
func (*AuthenticationSSPI) AuthType() int32   { return AuthSSPI }
func (m *AuthenticationSSPI) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *AuthenticationSSPI) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil AuthenticationSSPI", ErrMalformedMessage)
	}
	return appendAuthFrame(dst, AuthSSPI, nil)
}

// AuthenticationSASL ('R', 10) lists the server's supported SASL mechanisms.
type AuthenticationSASL struct {
	Mechanisms []string
}

func (*AuthenticationSASL) isBackendMessage() {}
func (*AuthenticationSASL) MessageType() byte { return TagAuthentication }
func (*AuthenticationSASL) AuthType() int32   { return AuthSASL }
func (m *AuthenticationSASL) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *AuthenticationSASL) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil AuthenticationSASL", ErrMalformedMessage)
	}
	return appendAuthFrame(dst, AuthSASL, func(b []byte) ([]byte, error) {
		var err error
		for _, mech := range m.Mechanisms {
			if mech == "" {
				return nil, fmt.Errorf("%w: empty SASL mechanism name", ErrMalformedMessage)
			}
			b, err = appendCString(b, mech)
			if err != nil {
				return nil, err
			}
		}
		return append(b, 0), nil
	})
}

// AuthenticationSASLContinue ('R', 11) carries a SASL server challenge.
type AuthenticationSASLContinue struct {
	Data []byte
}

func (*AuthenticationSASLContinue) isBackendMessage() {}
func (*AuthenticationSASLContinue) MessageType() byte { return TagAuthentication }
func (*AuthenticationSASLContinue) AuthType() int32   { return AuthSASLContinue }
func (m *AuthenticationSASLContinue) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *AuthenticationSASLContinue) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil AuthenticationSASLContinue", ErrMalformedMessage)
	}
	return appendAuthFrame(dst, AuthSASLContinue, func(b []byte) ([]byte, error) {
		return append(b, m.Data...), nil
	})
}

// AuthenticationSASLFinal ('R', 12) carries the final SASL server verification data.
type AuthenticationSASLFinal struct {
	Data []byte
}

func (*AuthenticationSASLFinal) isBackendMessage() {}
func (*AuthenticationSASLFinal) MessageType() byte { return TagAuthentication }
func (*AuthenticationSASLFinal) AuthType() int32   { return AuthSASLFinal }
func (m *AuthenticationSASLFinal) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *AuthenticationSASLFinal) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil AuthenticationSASLFinal", ErrMalformedMessage)
	}
	return appendAuthFrame(dst, AuthSASLFinal, func(b []byte) ([]byte, error) {
		return append(b, m.Data...), nil
	})
}

// BackendKeyData ('K') provides cancellation credentials for the connection.
type BackendKeyData struct {
	PID       int32
	SecretKey int32
}

func (*BackendKeyData) isBackendMessage() {}
func (*BackendKeyData) MessageType() byte { return TagBackendKeyData }
func (m *BackendKeyData) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *BackendKeyData) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil BackendKeyData", ErrMalformedMessage)
	}
	return appendTaggedFrame(dst, TagBackendKeyData, func(b []byte) ([]byte, error) {
		b = appendInt32(b, m.PID)
		b = appendInt32(b, m.SecretKey)
		return b, nil
	})
}

// BindComplete ('2') indicates a Bind request succeeded.
type BindComplete struct{}

func (*BindComplete) isBackendMessage() {}
func (*BindComplete) MessageType() byte { return TagBindComplete }
func (m *BindComplete) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *BindComplete) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil BindComplete", ErrMalformedMessage)
	}
	return appendEmptyFrame(dst, TagBindComplete), nil
}

// CloseComplete ('3') indicates a Close request succeeded.
type CloseComplete struct{}

func (*CloseComplete) isBackendMessage() {}
func (*CloseComplete) MessageType() byte { return TagCloseComplete }
func (m *CloseComplete) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *CloseComplete) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil CloseComplete", ErrMalformedMessage)
	}
	return appendEmptyFrame(dst, TagCloseComplete), nil
}

// CommandComplete ('C') signals completion of a SQL command with its command tag.
type CommandComplete struct {
	CommandTag string
}

func (*CommandComplete) isBackendMessage() {}
func (*CommandComplete) MessageType() byte { return TagCommandComplete }
func (m *CommandComplete) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *CommandComplete) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil CommandComplete", ErrMalformedMessage)
	}
	return appendTaggedFrame(dst, TagCommandComplete, func(b []byte) ([]byte, error) {
		return appendCString(b, m.CommandTag)
	})
}

// CopyInResponse ('G') indicates the backend is ready to receive COPY IN data.
type CopyInResponse struct {
	OverallFormat int8
	ColumnFormats []int16
}

func (*CopyInResponse) isBackendMessage() {}
func (*CopyInResponse) MessageType() byte { return TagCopyInResponse }
func (m *CopyInResponse) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *CopyInResponse) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil CopyInResponse", ErrMalformedMessage)
	}
	return appendCopyResponseFrame(dst, TagCopyInResponse, m.OverallFormat, m.ColumnFormats)
}

// CopyOutResponse ('H') indicates the backend is starting to send COPY OUT data.
type CopyOutResponse struct {
	OverallFormat int8
	ColumnFormats []int16
}

func (*CopyOutResponse) isBackendMessage() {}
func (*CopyOutResponse) MessageType() byte { return TagCopyOutResponse }
func (m *CopyOutResponse) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *CopyOutResponse) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil CopyOutResponse", ErrMalformedMessage)
	}
	return appendCopyResponseFrame(dst, TagCopyOutResponse, m.OverallFormat, m.ColumnFormats)
}

// CopyBothResponse ('W') indicates bidirectional COPY BOTH mode (replication).
type CopyBothResponse struct {
	OverallFormat int8
	ColumnFormats []int16
}

func (*CopyBothResponse) isBackendMessage() {}
func (*CopyBothResponse) MessageType() byte { return TagCopyBothResponse }
func (m *CopyBothResponse) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *CopyBothResponse) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil CopyBothResponse", ErrMalformedMessage)
	}
	return appendCopyResponseFrame(dst, TagCopyBothResponse, m.OverallFormat, m.ColumnFormats)
}

// DataRow ('D') contains one row of query result column values.
// A nil element denotes SQL NULL (wire length -1); a non-nil zero-length slice
// []byte{} denotes an empty non-NULL value (wire length 0).
type DataRow struct {
	Values [][]byte
}

func (*DataRow) isBackendMessage() {}
func (*DataRow) MessageType() byte { return TagDataRow }
func (m *DataRow) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *DataRow) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil DataRow", ErrMalformedMessage)
	}
	if len(m.Values) > math.MaxInt16 {
		return nil, fmt.Errorf("%w: DataRow column count %d exceeds int16", ErrMalformedMessage, len(m.Values))
	}
	return appendTaggedFrame(dst, TagDataRow, func(b []byte) ([]byte, error) {
		b = appendInt16(b, int16(len(m.Values)))
		for _, val := range m.Values {
			if val == nil {
				b = appendInt32(b, -1)
				continue
			}
			if len(val) > math.MaxInt32 {
				return nil, fmt.Errorf("%w: DataRow column length %d overflows int32", ErrFrameTooLarge, len(val))
			}
			b = appendInt32(b, int32(len(val)))
			b = append(b, val...)
		}
		return b, nil
	})
}

// EmptyQueryResponse ('I') acknowledges an empty query string.
type EmptyQueryResponse struct{}

func (*EmptyQueryResponse) isBackendMessage() {}
func (*EmptyQueryResponse) MessageType() byte { return TagEmptyQueryResponse }
func (m *EmptyQueryResponse) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *EmptyQueryResponse) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil EmptyQueryResponse", ErrMalformedMessage)
	}
	return appendEmptyFrame(dst, TagEmptyQueryResponse), nil
}

// NoData ('n') indicates a Describe response for a statement/portal that returns no rows.
type NoData struct{}

func (*NoData) isBackendMessage() {}
func (*NoData) MessageType() byte { return TagNoData }
func (m *NoData) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *NoData) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil NoData", ErrMalformedMessage)
	}
	return appendEmptyFrame(dst, TagNoData), nil
}

// NotificationResponse ('A') delivers an asynchronous LISTEN/NOTIFY event.
type NotificationResponse struct {
	PID     int32
	Channel string
	Payload string
}

func (*NotificationResponse) isBackendMessage() {}
func (*NotificationResponse) MessageType() byte { return TagNotificationResponse }
func (m *NotificationResponse) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *NotificationResponse) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil NotificationResponse", ErrMalformedMessage)
	}
	return appendTaggedFrame(dst, TagNotificationResponse, func(b []byte) ([]byte, error) {
		var err error
		b = appendInt32(b, m.PID)
		b, err = appendCString(b, m.Channel)
		if err != nil {
			return nil, err
		}
		return appendCString(b, m.Payload)
	})
}

// ParameterDescription ('t') describes the inferred parameter OIDs for a prepared statement.
type ParameterDescription struct {
	ParameterOIDs []uint32
}

func (*ParameterDescription) isBackendMessage() {}
func (*ParameterDescription) MessageType() byte { return TagParameterDescription }
func (m *ParameterDescription) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *ParameterDescription) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil ParameterDescription", ErrMalformedMessage)
	}
	if len(m.ParameterOIDs) > math.MaxInt16 {
		return nil, fmt.Errorf("%w: ParameterDescription count %d exceeds int16", ErrMalformedMessage, len(m.ParameterOIDs))
	}
	return appendTaggedFrame(dst, TagParameterDescription, func(b []byte) ([]byte, error) {
		b = appendInt16(b, int16(len(m.ParameterOIDs)))
		for _, oid := range m.ParameterOIDs {
			b = appendUint32(b, oid)
		}
		return b, nil
	})
}

// ParameterStatus ('S') reports a server run-time parameter value.
type ParameterStatus struct {
	Name  string
	Value string
}

func (*ParameterStatus) isBackendMessage() {}
func (*ParameterStatus) MessageType() byte { return TagParameterStatus }
func (m *ParameterStatus) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *ParameterStatus) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil ParameterStatus", ErrMalformedMessage)
	}
	return appendTaggedFrame(dst, TagParameterStatus, func(b []byte) ([]byte, error) {
		var err error
		b, err = appendCString(b, m.Name)
		if err != nil {
			return nil, err
		}
		return appendCString(b, m.Value)
	})
}

// ParseComplete ('1') indicates a Parse request succeeded.
type ParseComplete struct{}

func (*ParseComplete) isBackendMessage() {}
func (*ParseComplete) MessageType() byte { return TagParseComplete }
func (m *ParseComplete) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *ParseComplete) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil ParseComplete", ErrMalformedMessage)
	}
	return appendEmptyFrame(dst, TagParseComplete), nil
}

// PortalSuspended ('s') indicates Execute hit MaxRows before exhausting the portal.
type PortalSuspended struct{}

func (*PortalSuspended) isBackendMessage() {}
func (*PortalSuspended) MessageType() byte { return TagPortalSuspended }
func (m *PortalSuspended) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *PortalSuspended) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil PortalSuspended", ErrMalformedMessage)
	}
	return appendEmptyFrame(dst, TagPortalSuspended), nil
}

// ReadyForQuery ('Z') signals the backend is ready for a new query cycle.
type ReadyForQuery struct {
	TxStatus byte
}

func (*ReadyForQuery) isBackendMessage() {}
func (*ReadyForQuery) MessageType() byte { return TagReadyForQuery }
func (m *ReadyForQuery) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *ReadyForQuery) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil ReadyForQuery", ErrMalformedMessage)
	}
	if err := validateTxStatus(m.TxStatus); err != nil {
		return nil, err
	}
	return appendTaggedFrame(dst, TagReadyForQuery, func(b []byte) ([]byte, error) {
		return append(b, m.TxStatus), nil
	})
}

// FieldDescription describes a single column in a RowDescription ('T') message.
type FieldDescription struct {
	Name         string
	TableOID     uint32
	ColumnAttr   int16
	TypeOID      uint32
	TypeSize     int16
	TypeModifier int32
	Format       int16
}

// RowDescription ('T') describes the columns returned by a query or portal.
type RowDescription struct {
	Fields []FieldDescription
}

func (*RowDescription) isBackendMessage() {}
func (*RowDescription) MessageType() byte { return TagRowDescription }
func (m *RowDescription) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *RowDescription) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil RowDescription", ErrMalformedMessage)
	}
	if len(m.Fields) > math.MaxInt16 {
		return nil, fmt.Errorf("%w: RowDescription field count %d exceeds int16", ErrMalformedMessage, len(m.Fields))
	}
	return appendTaggedFrame(dst, TagRowDescription, func(b []byte) ([]byte, error) {
		b = appendInt16(b, int16(len(m.Fields)))
		var err error
		for i := range m.Fields {
			f := &m.Fields[i]
			if err := validateFormatCode(f.Format); err != nil {
				return nil, err
			}
			b, err = appendCString(b, f.Name)
			if err != nil {
				return nil, err
			}
			b = appendUint32(b, f.TableOID)
			b = appendInt16(b, f.ColumnAttr)
			b = appendUint32(b, f.TypeOID)
			b = appendInt16(b, f.TypeSize)
			b = appendInt32(b, f.TypeModifier)
			b = appendInt16(b, f.Format)
		}
		return b, nil
	})
}

// DecodeBackend decodes a tagged PostgreSQL backend frame payload into the
// corresponding BackendMessage concrete type.
func DecodeBackend(tag byte, payload []byte) (BackendMessage, error) {
	switch tag {
	case TagAuthentication:
		return decodeAuthentication(payload)
	case TagBackendKeyData:
		if len(payload) != 8 {
			return nil, fmt.Errorf("%w: BackendKeyData length %d != 8", ErrMalformedMessage, len(payload))
		}
		pid, rem, _ := readInt32(payload)
		secret, _, _ := readInt32(rem)
		return &BackendKeyData{PID: pid, SecretKey: secret}, nil
	case TagBindComplete:
		return expectEmptyBackend(payload, "BindComplete", &BindComplete{})
	case TagCloseComplete:
		return expectEmptyBackend(payload, "CloseComplete", &CloseComplete{})
	case TagCommandComplete:
		cmdTag, rem, err := readCString(payload)
		if err != nil {
			return nil, err
		}
		if len(rem) != 0 {
			return nil, fmt.Errorf("%w: CommandComplete has %d trailing bytes", ErrMalformedMessage, len(rem))
		}
		return &CommandComplete{CommandTag: cmdTag}, nil
	case TagCopyInResponse:
		overall, cols, err := decodeCopyResponseFields(payload)
		if err != nil {
			return nil, err
		}
		return &CopyInResponse{OverallFormat: overall, ColumnFormats: cols}, nil
	case TagCopyOutResponse:
		overall, cols, err := decodeCopyResponseFields(payload)
		if err != nil {
			return nil, err
		}
		return &CopyOutResponse{OverallFormat: overall, ColumnFormats: cols}, nil
	case TagCopyBothResponse:
		overall, cols, err := decodeCopyResponseFields(payload)
		if err != nil {
			return nil, err
		}
		return &CopyBothResponse{OverallFormat: overall, ColumnFormats: cols}, nil
	case TagCopyData:
		data := cloneBytes(payload)
		if data == nil {
			data = []byte{}
		}
		return &CopyData{Data: data}, nil
	case TagCopyDone:
		return expectEmptyBackend(payload, "CopyDone", &CopyDone{})
	case TagDataRow:
		return decodeDataRow(payload)
	case TagEmptyQueryResponse:
		return expectEmptyBackend(payload, "EmptyQueryResponse", &EmptyQueryResponse{})
	case TagErrorResponse:
		return decodeDiagnosticFields(payload)
	case TagNoData:
		return expectEmptyBackend(payload, "NoData", &NoData{})
	case TagNoticeResponse:
		e, err := decodeDiagnosticFields(payload)
		if err != nil {
			return nil, err
		}
		return (*NoticeResponse)(e), nil
	case TagNotificationResponse:
		pid, rem, err := readInt32(payload)
		if err != nil {
			return nil, err
		}
		channel, rem, err := readCString(rem)
		if err != nil {
			return nil, err
		}
		notePayload, rem, err := readCString(rem)
		if err != nil {
			return nil, err
		}
		if len(rem) != 0 {
			return nil, fmt.Errorf("%w: NotificationResponse has %d trailing bytes", ErrMalformedMessage, len(rem))
		}
		return &NotificationResponse{PID: pid, Channel: channel, Payload: notePayload}, nil
	case TagParameterDescription:
		return decodeParameterDescription(payload)
	case TagParameterStatus:
		name, rem, err := readCString(payload)
		if err != nil {
			return nil, err
		}
		val, rem, err := readCString(rem)
		if err != nil {
			return nil, err
		}
		if len(rem) != 0 {
			return nil, fmt.Errorf("%w: ParameterStatus has %d trailing bytes", ErrMalformedMessage, len(rem))
		}
		return &ParameterStatus{Name: name, Value: val}, nil
	case TagParseComplete:
		return expectEmptyBackend(payload, "ParseComplete", &ParseComplete{})
	case TagPortalSuspended:
		return expectEmptyBackend(payload, "PortalSuspended", &PortalSuspended{})
	case TagReadyForQuery:
		if len(payload) != 1 {
			return nil, fmt.Errorf("%w: ReadyForQuery length %d != 1", ErrMalformedMessage, len(payload))
		}
		if err := validateTxStatus(payload[0]); err != nil {
			return nil, err
		}
		return &ReadyForQuery{TxStatus: payload[0]}, nil
	case TagRowDescription:
		return decodeRowDescription(payload)
	default:
		return nil, fmt.Errorf("%w: backend tag %q (0x%02x)", ErrUnknownMessageType, tag, tag)
	}
}

func appendAuthFrame(dst []byte, authType int32, build func([]byte) ([]byte, error)) ([]byte, error) {
	return appendTaggedFrame(dst, TagAuthentication, func(b []byte) ([]byte, error) {
		b = appendInt32(b, authType)
		if build != nil {
			return build(b)
		}
		return b, nil
	})
}

func decodeAuthentication(payload []byte) (BackendMessage, error) {
	authType, rem, err := readInt32(payload)
	if err != nil {
		return nil, err
	}
	switch authType {
	case AuthOK:
		return expectEmptyAuth(rem, "AuthenticationOk", &AuthenticationOk{})
	case AuthKerberosV5:
		return expectEmptyAuth(rem, "AuthenticationKerberosV5", &AuthenticationKerberosV5{})
	case AuthCleartextPassword:
		return expectEmptyAuth(rem, "AuthenticationCleartextPassword", &AuthenticationCleartextPassword{})
	case AuthMD5Password:
		if len(rem) != 4 {
			return nil, fmt.Errorf("%w: AuthenticationMD5Password salt length %d != 4", ErrMalformedMessage, len(rem))
		}
		var salt [4]byte
		copy(salt[:], rem)
		return &AuthenticationMD5Password{Salt: salt}, nil
	case AuthSCMCredential:
		return expectEmptyAuth(rem, "AuthenticationSCMCredential", &AuthenticationSCMCredential{})
	case AuthGSS:
		return expectEmptyAuth(rem, "AuthenticationGSS", &AuthenticationGSS{})
	case AuthGSSContinue:
		return &AuthenticationGSSContinue{Data: copyNonNil(rem)}, nil
	case AuthSSPI:
		return expectEmptyAuth(rem, "AuthenticationSSPI", &AuthenticationSSPI{})
	case AuthSASL:
		var mechs []string
		for {
			if len(rem) == 0 {
				return nil, fmt.Errorf("%w: AuthenticationSASL missing terminator", ErrMalformedMessage)
			}
			if rem[0] == 0 {
				rem = rem[1:]
				if len(rem) != 0 {
					return nil, fmt.Errorf("%w: AuthenticationSASL has %d trailing bytes", ErrMalformedMessage, len(rem))
				}
				return &AuthenticationSASL{Mechanisms: mechs}, nil
			}
			var mech string
			mech, rem, err = readCString(rem)
			if err != nil {
				return nil, err
			}
			mechs = append(mechs, mech)
		}
	case AuthSASLContinue:
		return &AuthenticationSASLContinue{Data: copyNonNil(rem)}, nil
	case AuthSASLFinal:
		return &AuthenticationSASLFinal{Data: copyNonNil(rem)}, nil
	default:
		return nil, fmt.Errorf("%w: auth type %d", ErrUnsupportedAuth, authType)
	}
}

func appendCopyResponseFrame(dst []byte, tag byte, overall int8, colFormats []int16) ([]byte, error) {
	if err := validateFormatCode(int16(overall)); err != nil {
		return nil, err
	}
	if len(colFormats) > math.MaxInt16 {
		return nil, fmt.Errorf("%w: CopyResponse column count %d exceeds int16", ErrMalformedMessage, len(colFormats))
	}
	return appendTaggedFrame(dst, tag, func(b []byte) ([]byte, error) {
		b = append(b, byte(overall))
		b = appendInt16(b, int16(len(colFormats)))
		for _, code := range colFormats {
			if err := validateFormatCode(code); err != nil {
				return nil, err
			}
			b = appendInt16(b, code)
		}
		return b, nil
	})
}

func decodeCopyResponseFields(payload []byte) (int8, []int16, error) {
	if len(payload) < 3 {
		return 0, nil, fmt.Errorf("%w: CopyResponse truncated", ErrMalformedMessage)
	}
	overall := int8(payload[0])
	if err := validateFormatCode(int16(overall)); err != nil {
		return 0, nil, err
	}
	colCount, rem, _ := readInt16(payload[1:])
	if colCount < 0 {
		return 0, nil, fmt.Errorf("%w: CopyResponse negative column count %d", ErrMalformedMessage, colCount)
	}
	if len(rem) != int(colCount)*2 {
		return 0, nil, fmt.Errorf("%w: CopyResponse expected %d format bytes, got %d", ErrMalformedMessage, int(colCount)*2, len(rem))
	}
	var cols []int16
	if colCount > 0 {
		cols = make([]int16, int(colCount))
		for i := range cols {
			code, rest, _ := readInt16(rem)
			rem = rest
			if err := validateFormatCode(code); err != nil {
				return 0, nil, err
			}
			cols[i] = code
		}
	}
	return overall, cols, nil
}

func decodeDataRow(payload []byte) (*DataRow, error) {
	colCount, rem, err := readInt16(payload)
	if err != nil {
		return nil, err
	}
	if colCount < 0 {
		return nil, fmt.Errorf("%w: DataRow negative column count %d", ErrMalformedMessage, colCount)
	}
	if int(colCount)*4 > len(rem) {
		return nil, fmt.Errorf("%w: DataRow column count %d exceeds remaining payload %d", ErrMalformedMessage, colCount, len(rem))
	}
	var values [][]byte
	if colCount > 0 {
		values = make([][]byte, int(colCount))
		for i := range values {
			var n int32
			n, rem, err = readInt32(rem)
			if err != nil {
				return nil, err
			}
			if n < -1 {
				return nil, fmt.Errorf("%w: DataRow column %d invalid length %d", ErrMalformedMessage, i, n)
			}
			if n == -1 {
				values[i] = nil
				continue
			}
			if int(n) > len(rem) {
				return nil, fmt.Errorf("%w: DataRow column %d length %d exceeds remaining %d", ErrMalformedMessage, i, n, len(rem))
			}
			val := make([]byte, int(n))
			copy(val, rem[:int(n)])
			values[i] = val
			rem = rem[int(n):]
		}
	}
	if len(rem) != 0 {
		return nil, fmt.Errorf("%w: DataRow has %d trailing bytes", ErrMalformedMessage, len(rem))
	}
	return &DataRow{Values: values}, nil
}

func decodeParameterDescription(payload []byte) (*ParameterDescription, error) {
	count, rem, err := readInt16(payload)
	if err != nil {
		return nil, err
	}
	if count < 0 {
		return nil, fmt.Errorf("%w: ParameterDescription negative count %d", ErrMalformedMessage, count)
	}
	if len(rem) != int(count)*4 {
		return nil, fmt.Errorf("%w: ParameterDescription expected %d OID bytes, got %d", ErrMalformedMessage, int(count)*4, len(rem))
	}
	var oids []uint32
	if count > 0 {
		oids = make([]uint32, int(count))
		for i := range oids {
			oids[i], rem, _ = readUint32(rem)
		}
	}
	return &ParameterDescription{ParameterOIDs: oids}, nil
}

func decodeRowDescription(payload []byte) (*RowDescription, error) {
	count, rem, err := readInt16(payload)
	if err != nil {
		return nil, err
	}
	if count < 0 {
		return nil, fmt.Errorf("%w: RowDescription negative field count %d", ErrMalformedMessage, count)
	}
	// Each field is at minimum 1 byte (empty C-string) + 18 bytes of fixed header fields.
	if int(count)*19 > len(rem) {
		return nil, fmt.Errorf("%w: RowDescription field count %d exceeds remaining payload %d", ErrMalformedMessage, count, len(rem))
	}
	var fields []FieldDescription
	if count > 0 {
		fields = make([]FieldDescription, int(count))
		for i := range fields {
			var f FieldDescription
			f.Name, rem, err = readCString(rem)
			if err != nil {
				return nil, err
			}
			if len(rem) < 18 {
				return nil, fmt.Errorf("%w: RowDescription field %d truncated", ErrMalformedMessage, i)
			}
			f.TableOID, rem, _ = readUint32(rem)
			f.ColumnAttr, rem, _ = readInt16(rem)
			f.TypeOID, rem, _ = readUint32(rem)
			f.TypeSize, rem, _ = readInt16(rem)
			f.TypeModifier, rem, _ = readInt32(rem)
			f.Format, rem, _ = readInt16(rem)
			if err := validateFormatCode(f.Format); err != nil {
				return nil, err
			}
			fields[i] = f
		}
	}
	if len(rem) != 0 {
		return nil, fmt.Errorf("%w: RowDescription has %d trailing bytes", ErrMalformedMessage, len(rem))
	}
	return &RowDescription{Fields: fields}, nil
}

func expectEmptyBackend(payload []byte, name string, msg BackendMessage) (BackendMessage, error) {
	if len(payload) != 0 {
		return nil, fmt.Errorf("%w: %s has %d trailing bytes", ErrMalformedMessage, name, len(payload))
	}
	return msg, nil
}

func expectEmptyAuth(rem []byte, name string, msg BackendMessage) (BackendMessage, error) {
	if len(rem) != 0 {
		return nil, fmt.Errorf("%w: %s has %d trailing bytes", ErrMalformedMessage, name, len(rem))
	}
	return msg, nil
}

func copyNonNil(b []byte) []byte {
	cp := make([]byte, len(b))
	copy(cp, b)
	return cp
}

func validateTxStatus(status byte) error {
	switch status {
	case TxIdle, TxInTransaction, TxFailed:
		return nil
	default:
		return fmt.Errorf("%w: invalid ReadyForQuery status %q (0x%02x)", ErrMalformedMessage, status, status)
	}
}
