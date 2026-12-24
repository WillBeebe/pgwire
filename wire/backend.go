package wire

import (
	"fmt"

	"github.com/WillBeebe/pgwire/wire/internal/fariwire"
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
	out, err := fariwire.TryEncodeAuthEmpty(AuthOK)
	return appendBytesOutcome(dst, out, err)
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
	out, err := fariwire.TryEncodeAuthEmpty(AuthKerberosV5)
	return appendBytesOutcome(dst, out, err)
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
	out, err := fariwire.TryEncodeAuthEmpty(AuthCleartextPassword)
	return appendBytesOutcome(dst, out, err)
}

// AuthenticationMD5Password ('R', 5) requests an MD5-salted password.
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
	out, err := fariwire.TryEncodeAuthMd5(m.Salt[:])
	return appendBytesOutcome(dst, out, err)
}

// AuthenticationSCMCredential ('R', 6) requests SCM credentials.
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
	out, err := fariwire.TryEncodeAuthEmpty(AuthSCMCredential)
	return appendBytesOutcome(dst, out, err)
}

// AuthenticationGSS ('R', 7) initiates GSSAPI authentication.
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
	out, err := fariwire.TryEncodeAuthEmpty(AuthGSS)
	return appendBytesOutcome(dst, out, err)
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
	if err := checkPayloadInt32Len(len(m.Data), "AuthenticationGSSContinue"); err != nil {
		return nil, err
	}
	out, err := fariwire.TryEncodeAuthData(AuthGSSContinue, nonNilBytes(m.Data))
	return appendBytesOutcome(dst, out, err)
}

// AuthenticationSSPI ('R', 9) initiates SSPI authentication.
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
	out, err := fariwire.TryEncodeAuthEmpty(AuthSSPI)
	return appendBytesOutcome(dst, out, err)
}

// AuthenticationSASL ('R', 10) lists supported SASL mechanisms (e.g., SCRAM-SHA-256).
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
	if err := checkMaxCount(len(m.Mechanisms), fariwire.MaxSaslMechanisms(), "too many SASL mechanisms"); err != nil {
		return nil, err
	}
	mechs := m.Mechanisms
	if mechs == nil {
		mechs = []string{}
	}
	out, err := fariwire.TryEncodeAuthSasl(mechs)
	return appendBytesOutcome(dst, out, err)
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
	if err := checkPayloadInt32Len(len(m.Data), "AuthenticationSASLContinue"); err != nil {
		return nil, err
	}
	out, err := fariwire.TryEncodeAuthData(AuthSASLContinue, nonNilBytes(m.Data))
	return appendBytesOutcome(dst, out, err)
}

// AuthenticationSASLFinal ('R', 12) carries final SASL verification data.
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
	if err := checkPayloadInt32Len(len(m.Data), "AuthenticationSASLFinal"); err != nil {
		return nil, err
	}
	out, err := fariwire.TryEncodeAuthData(AuthSASLFinal, nonNilBytes(m.Data))
	return appendBytesOutcome(dst, out, err)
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
	out, err := fariwire.TryEncodeBackendKeyData(m.PID, m.SecretKey)
	return appendBytesOutcome(dst, out, err)
}

// BindComplete ('2') confirms completion of a Bind message.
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
	raw, err := fariwire.TryEncodeEmptyFrame(TagBindComplete)
	if err != nil {
		return nil, wrapFariTrap(err)
	}
	return append(dst, raw...), nil
}

// CloseComplete ('3') confirms completion of a Close message.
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
	raw, err := fariwire.TryEncodeEmptyFrame(TagCloseComplete)
	if err != nil {
		return nil, wrapFariTrap(err)
	}
	return append(dst, raw...), nil
}

// CommandComplete ('C') marks completion of a SQL command with its command tag.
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
	out, err := fariwire.TryEncodeCommandComplete(m.CommandTag)
	return appendBytesOutcome(dst, out, err)
}

// CopyInResponse ('G') transitions the connection into COPY FROM STDIN mode.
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
	if err := checkInt16Count(len(m.ColumnFormats), "CopyResponse column"); err != nil {
		return nil, err
	}
	cf := m.ColumnFormats
	if cf == nil {
		cf = []int16{}
	}
	out, err := fariwire.TryEncodeCopyResponse(TagCopyInResponse, m.OverallFormat, cf)
	return appendBytesOutcome(dst, out, err)
}

// CopyOutResponse ('H') transitions the connection into COPY TO STDOUT mode.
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
	if err := checkInt16Count(len(m.ColumnFormats), "CopyResponse column"); err != nil {
		return nil, err
	}
	cf := m.ColumnFormats
	if cf == nil {
		cf = []int16{}
	}
	out, err := fariwire.TryEncodeCopyResponse(TagCopyOutResponse, m.OverallFormat, cf)
	return appendBytesOutcome(dst, out, err)
}

// CopyBothResponse ('W') transitions the connection into bidirectional COPY mode.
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
	if err := checkInt16Count(len(m.ColumnFormats), "CopyResponse column"); err != nil {
		return nil, err
	}
	cf := m.ColumnFormats
	if cf == nil {
		cf = []int16{}
	}
	out, err := fariwire.TryEncodeCopyResponse(TagCopyBothResponse, m.OverallFormat, cf)
	return appendBytesOutcome(dst, out, err)
}

// DataRow ('D') carries one result row. Each column is nil for SQL NULL, or
// non-nil (including []byte{}) for a concrete value.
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
	if err := checkInt16Count(len(m.Values), "DataRow column"); err != nil {
		return nil, err
	}
	out, err := fariwire.TryEncodeDataRow(toFariOptBytesSlice(m.Values))
	return appendBytesOutcome(dst, out, err)
}

// EmptyQueryResponse ('I') responds to an empty query string.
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
	raw, err := fariwire.TryEncodeEmptyFrame(TagEmptyQueryResponse)
	if err != nil {
		return nil, wrapFariTrap(err)
	}
	return append(dst, raw...), nil
}

// NoData ('n') indicates a described statement or portal returns no rows.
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
	raw, err := fariwire.TryEncodeEmptyFrame(TagNoData)
	if err != nil {
		return nil, wrapFariTrap(err)
	}
	return append(dst, raw...), nil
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
	out, err := fariwire.TryEncodeNotificationResponse(m.PID, m.Channel, m.Payload)
	return appendBytesOutcome(dst, out, err)
}

// ParameterDescription ('t') lists expected parameter type OIDs for a statement.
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
	if err := checkInt16Count(len(m.ParameterOIDs), "ParameterDescription"); err != nil {
		return nil, err
	}
	oids := m.ParameterOIDs
	if oids == nil {
		oids = []uint32{}
	}
	out, err := fariwire.TryEncodeParameterDescription(oids)
	return appendBytesOutcome(dst, out, err)
}

// ParameterStatus ('S') reports a run-time session parameter value.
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
	out, err := fariwire.TryEncodeParameterStatus(m.Name, m.Value)
	return appendBytesOutcome(dst, out, err)
}

// ParseComplete ('1') confirms completion of a Parse message.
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
	raw, err := fariwire.TryEncodeEmptyFrame(TagParseComplete)
	if err != nil {
		return nil, wrapFariTrap(err)
	}
	return append(dst, raw...), nil
}

// PortalSuspended ('s') indicates Execute reached its row limit before completion.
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
	raw, err := fariwire.TryEncodeEmptyFrame(TagPortalSuspended)
	if err != nil {
		return nil, wrapFariTrap(err)
	}
	return append(dst, raw...), nil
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
	out, err := fariwire.TryEncodeReadyForQuery(m.TxStatus)
	return appendBytesOutcome(dst, out, err)
}

// FieldDescription describes a single column in a RowDescription message.
type FieldDescription struct {
	Name         string
	TableOID     uint32
	ColumnAttr   int16
	TypeOID      uint32
	TypeSize     int16
	TypeModifier int32
	Format       int16
}

// RowDescription ('T') describes the columns of subsequent DataRow messages.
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
	if err := checkInt16Count(len(m.Fields), "RowDescription field"); err != nil {
		return nil, err
	}
	fields := make([]fariwire.RowFieldIn, len(m.Fields))
	for i, f := range m.Fields {
		fields[i] = fariwire.RowFieldIn{
			Name:         f.Name,
			TableOid:     f.TableOID,
			ColumnAttr:   f.ColumnAttr,
			TypeOid:      f.TypeOID,
			TypeSize:     f.TypeSize,
			TypeModifier: f.TypeModifier,
			Format:       f.Format,
		}
	}
	out, err := fariwire.TryEncodeRowDescription(fields)
	return appendBytesOutcome(dst, out, err)
}

// DecodeBackend decodes a tagged backend frame into its corresponding BackendMessage.
func DecodeBackend(tag byte, payload []byte) (BackendMessage, error) {
	out, err := fariwire.TryDecodeBackend(tag, nonNilBytes(payload))
	if err != nil {
		return nil, wrapFariTrap(err)
	}
	if !out.Ok {
		return nil, mapFariError(out.ErrCode, out.ErrMsg)
	}
	switch out.Msg.Tag {
	case "BeAuthOk":
		return &AuthenticationOk{}, nil
	case "BeAuthKerberosV5":
		return &AuthenticationKerberosV5{}, nil
	case "BeAuthCleartext":
		return &AuthenticationCleartextPassword{}, nil
	case "BeAuthMD5":
		var salt [4]byte
		copy(salt[:], out.Msg.BeAuthMD5.Salt)
		return &AuthenticationMD5Password{Salt: salt}, nil
	case "BeAuthSCM":
		return &AuthenticationSCMCredential{}, nil
	case "BeAuthGSS":
		return &AuthenticationGSS{}, nil
	case "BeAuthGSSContinue":
		return &AuthenticationGSSContinue{Data: nonNilBytes(out.Msg.BeAuthGSSContinue.Data)}, nil
	case "BeAuthSSPI":
		return &AuthenticationSSPI{}, nil
	case "BeAuthSASL":
		return &AuthenticationSASL{Mechanisms: nilIfEmpty(out.Msg.BeAuthSASL.Mechanisms)}, nil
	case "BeAuthSASLContinue":
		return &AuthenticationSASLContinue{Data: nonNilBytes(out.Msg.BeAuthSASLContinue.Data)}, nil
	case "BeAuthSASLFinal":
		return &AuthenticationSASLFinal{Data: nonNilBytes(out.Msg.BeAuthSASLFinal.Data)}, nil
	case "BeBackendKeyData":
		return &BackendKeyData{
			PID:       out.Msg.BeBackendKeyData.Pid,
			SecretKey: out.Msg.BeBackendKeyData.SecretKey,
		}, nil
	case "BeBindComplete":
		return &BindComplete{}, nil
	case "BeCloseComplete":
		return &CloseComplete{}, nil
	case "BeCommandComplete":
		return &CommandComplete{CommandTag: out.Msg.BeCommandComplete.CommandTag}, nil
	case "BeCopyInResponse":
		return &CopyInResponse{
			OverallFormat: out.Msg.BeCopyInResponse.OverallFormat,
			ColumnFormats: nilIfEmpty(out.Msg.BeCopyInResponse.ColumnFormats),
		}, nil
	case "BeCopyOutResponse":
		return &CopyOutResponse{
			OverallFormat: out.Msg.BeCopyOutResponse.OverallFormat,
			ColumnFormats: nilIfEmpty(out.Msg.BeCopyOutResponse.ColumnFormats),
		}, nil
	case "BeCopyBothResponse":
		return &CopyBothResponse{
			OverallFormat: out.Msg.BeCopyBothResponse.OverallFormat,
			ColumnFormats: nilIfEmpty(out.Msg.BeCopyBothResponse.ColumnFormats),
		}, nil
	case "BeCopyData":
		return &CopyData{Data: nonNilBytes(out.Msg.BeCopyData.Data)}, nil
	case "BeCopyDone":
		return &CopyDone{}, nil
	case "BeDataRow":
		return &DataRow{Values: fromFariOptBytesSlice(out.Msg.BeDataRow.Values)}, nil
	case "BeEmptyQueryResponse":
		return &EmptyQueryResponse{}, nil
	case "BeErrorResponse":
		return fariToPGError(out.Msg.BeErrorResponse.Diag), nil
	case "BeNoData":
		return &NoData{}, nil
	case "BeNoticeResponse":
		return (*NoticeResponse)(fariToPGError(out.Msg.BeNoticeResponse.Diag)), nil
	case "BeNotificationResponse":
		return &NotificationResponse{
			PID:     out.Msg.BeNotificationResponse.Pid,
			Channel: out.Msg.BeNotificationResponse.Channel,
			Payload: out.Msg.BeNotificationResponse.Payload,
		}, nil
	case "BeParameterDescription":
		return &ParameterDescription{ParameterOIDs: nilIfEmpty(out.Msg.BeParameterDescription.ParamOids)}, nil
	case "BeParameterStatus":
		return &ParameterStatus{
			Name:  out.Msg.BeParameterStatus.Name,
			Value: out.Msg.BeParameterStatus.Value,
		}, nil
	case "BeParseComplete":
		return &ParseComplete{}, nil
	case "BePortalSuspended":
		return &PortalSuspended{}, nil
	case "BeReadyForQuery":
		return &ReadyForQuery{TxStatus: out.Msg.BeReadyForQuery.TxStatus}, nil
	case "BeRowDescription":
		var fields []FieldDescription
		if len(out.Msg.BeRowDescription.Fields) > 0 {
			fields = make([]FieldDescription, len(out.Msg.BeRowDescription.Fields))
			for i, f := range out.Msg.BeRowDescription.Fields {
				fields[i] = FieldDescription{
					Name:         f.Name,
					TableOID:     f.TableOid,
					ColumnAttr:   f.ColumnAttr,
					TypeOID:      f.TypeOid,
					TypeSize:     f.TypeSize,
					TypeModifier: f.TypeModifier,
					Format:       f.Format,
				}
			}
		}
		return &RowDescription{Fields: fields}, nil
	default:
		return nil, fmt.Errorf("%w: unexpected decoded backend variant %q", ErrMalformedMessage, out.Msg.Tag)
	}
}
