package wire

import (
	"fmt"

	"github.com/WillBeebe/pgwire/wire/internal/fariwire"
)

// StartupMessage is the untagged frontend packet sent to open a new connection.
type StartupMessage struct {
	ProtocolVersion int32
	Parameters      map[string]string
}

func (*StartupMessage) isFrontendMessage() {}

// MessageType returns 0 because StartupMessage is an untagged startup packet.
func (*StartupMessage) MessageType() byte { return 0 }

func (m *StartupMessage) Encode() ([]byte, error) { return m.AppendEncode(nil) }

func (m *StartupMessage) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil StartupMessage", ErrMalformedMessage)
	}
	if err := checkMaxCount(len(m.Parameters), fariwire.MaxStartupParams(), "too many startup parameters"); err != nil {
		return nil, err
	}
	params := make([]fariwire.KVParam, 0, len(m.Parameters))
	for k, v := range m.Parameters {
		params = append(params, fariwire.KVParam{Key: k, Val: v})
	}
	out, err := fariwire.TryEncodeStartupMessage(m.ProtocolVersion, params)
	return appendBytesOutcome(dst, out, err)
}

// SSLRequest is the untagged frontend packet requesting TLS negotiation.
type SSLRequest struct{}

func (*SSLRequest) isFrontendMessage() {}
func (*SSLRequest) MessageType() byte  { return 0 }
func (m *SSLRequest) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *SSLRequest) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil SSLRequest", ErrMalformedMessage)
	}
	raw, err := fariwire.TryEncodeSslRequest()
	if err != nil {
		return nil, wrapFariTrap(err)
	}
	return append(dst, raw...), nil
}

// CancelRequest is the untagged frontend packet requesting cancellation of a
// running query on another backend connection.
type CancelRequest struct {
	PID       int32
	SecretKey int32
}

func (*CancelRequest) isFrontendMessage() {}
func (*CancelRequest) MessageType() byte  { return 0 }
func (m *CancelRequest) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *CancelRequest) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil CancelRequest", ErrMalformedMessage)
	}
	raw, err := fariwire.TryEncodeCancelRequest(m.PID, m.SecretKey)
	if err != nil {
		return nil, wrapFariTrap(err)
	}
	return append(dst, raw...), nil
}

// PasswordMessage ('p') carries cleartext or MD5 password credentials.
type PasswordMessage struct {
	Password string
}

func (*PasswordMessage) isFrontendMessage() {}
func (*PasswordMessage) MessageType() byte  { return TagPasswordMessage }
func (m *PasswordMessage) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *PasswordMessage) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil PasswordMessage", ErrMalformedMessage)
	}
	out, err := fariwire.TryEncodePasswordMessage(m.Password)
	return appendBytesOutcome(dst, out, err)
}

// SASLInitialResponse ('p') carries the client's chosen SASL mechanism and
// optional initial client response. Data == nil encodes length -1 (omitted);
// non-nil empty Data encodes length 0.
type SASLInitialResponse struct {
	Mechanism string
	Data      []byte
}

func (*SASLInitialResponse) isFrontendMessage() {}
func (*SASLInitialResponse) MessageType() byte  { return TagPasswordMessage }
func (m *SASLInitialResponse) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *SASLInitialResponse) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil SASLInitialResponse", ErrMalformedMessage)
	}
	var opt fariwire.F5Option[[]byte]
	if m.Data != nil {
		if err := checkPayloadInt32Len(len(m.Data), "SASLInitialResponse"); err != nil {
			return nil, err
		}
		opt = fariwire.F5Option[[]byte]{Some: true, Val: m.Data}
	}
	out, err := fariwire.TryEncodeSaslInitialResponse(m.Mechanism, opt)
	return appendBytesOutcome(dst, out, err)
}

// SASLResponse ('p') carries subsequent SASL challenge response bytes.
type SASLResponse struct {
	Data []byte
}

func (*SASLResponse) isFrontendMessage() {}
func (*SASLResponse) MessageType() byte  { return TagPasswordMessage }
func (m *SASLResponse) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *SASLResponse) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil SASLResponse", ErrMalformedMessage)
	}
	if err := checkPayloadInt32Len(len(m.Data), "SASLResponse"); err != nil {
		return nil, err
	}
	out, err := fariwire.TryEncodeSaslResponse(nonNilBytes(m.Data))
	return appendBytesOutcome(dst, out, err)
}

// Query ('Q') executes a simple query string.
type Query struct {
	Query string
}

func (*Query) isFrontendMessage() {}
func (*Query) MessageType() byte  { return TagQuery }
func (m *Query) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *Query) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil Query", ErrMalformedMessage)
	}
	out, err := fariwire.TryEncodeQuery(m.Query)
	return appendBytesOutcome(dst, out, err)
}

// Parse ('P') creates a prepared statement with optional parameter type OIDs.
type Parse struct {
	Name          string
	Query         string
	ParameterOIDs []uint32
}

func (*Parse) isFrontendMessage() {}
func (*Parse) MessageType() byte  { return TagParse }
func (m *Parse) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *Parse) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil Parse", ErrMalformedMessage)
	}
	if err := checkInt16Count(len(m.ParameterOIDs), "Parse parameter"); err != nil {
		return nil, err
	}
	oids := m.ParameterOIDs
	if oids == nil {
		oids = []uint32{}
	}
	out, err := fariwire.TryEncodeParse(m.Name, m.Query, oids)
	return appendBytesOutcome(dst, out, err)
}

// Bind ('B') binds parameter values and format codes to a destination portal.
// Each element of Parameters is nil for SQL NULL, or non-nil (including []byte{})
// for a concrete value.
type Bind struct {
	DestinationPortal    string
	PreparedStatement    string
	ParameterFormatCodes []int16
	Parameters           [][]byte
	ResultFormatCodes    []int16
}

func (*Bind) isFrontendMessage() {}
func (*Bind) MessageType() byte  { return TagBind }
func (m *Bind) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *Bind) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil Bind", ErrMalformedMessage)
	}
	if err := checkInt16Count(len(m.ParameterFormatCodes), "Bind parameter format"); err != nil {
		return nil, err
	}
	if err := checkInt16Count(len(m.Parameters), "Bind parameter"); err != nil {
		return nil, err
	}
	if err := checkInt16Count(len(m.ResultFormatCodes), "Bind result format"); err != nil {
		return nil, err
	}
	pf := m.ParameterFormatCodes
	if pf == nil {
		pf = []int16{}
	}
	rf := m.ResultFormatCodes
	if rf == nil {
		rf = []int16{}
	}
	out, err := fariwire.TryEncodeBind(
		m.DestinationPortal,
		m.PreparedStatement,
		pf,
		toFariOptBytesSlice(m.Parameters),
		rf,
	)
	return appendBytesOutcome(dst, out, err)
}

// Execute ('E') executes a bound portal up to MaxRows (0 = unlimited).
type Execute struct {
	Portal  string
	MaxRows int32
}

func (*Execute) isFrontendMessage() {}
func (*Execute) MessageType() byte  { return TagExecute }
func (m *Execute) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *Execute) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil Execute", ErrMalformedMessage)
	}
	out, err := fariwire.TryEncodeExecute(m.Portal, m.MaxRows)
	return appendBytesOutcome(dst, out, err)
}

// Describe ('D') requests metadata for a prepared statement ('S') or portal ('P').
type Describe struct {
	ObjectType byte
	Name       string
}

func (*Describe) isFrontendMessage() {}
func (*Describe) MessageType() byte  { return TagDescribe }
func (m *Describe) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *Describe) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil Describe", ErrMalformedMessage)
	}
	out, err := fariwire.TryEncodeObjectTarget(TagDescribe, m.ObjectType, m.Name)
	return appendBytesOutcome(dst, out, err)
}

// Close ('C') closes a prepared statement ('S') or portal ('P').
type Close struct {
	ObjectType byte
	Name       string
}

func (*Close) isFrontendMessage() {}
func (*Close) MessageType() byte  { return TagClose }
func (m *Close) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *Close) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil Close", ErrMalformedMessage)
	}
	out, err := fariwire.TryEncodeObjectTarget(TagClose, m.ObjectType, m.Name)
	return appendBytesOutcome(dst, out, err)
}

// Flush ('H') instructs the backend to flush buffered output without ending a cycle.
type Flush struct{}

func (*Flush) isFrontendMessage() {}
func (*Flush) MessageType() byte  { return TagFlush }
func (m *Flush) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *Flush) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil Flush", ErrMalformedMessage)
	}
	raw, err := fariwire.TryEncodeEmptyFrame(TagFlush)
	if err != nil {
		return nil, wrapFariTrap(err)
	}
	return append(dst, raw...), nil
}

// Sync ('S') closes the current extended query cycle and requests ReadyForQuery.
type Sync struct{}

func (*Sync) isFrontendMessage() {}
func (*Sync) MessageType() byte  { return TagSync }
func (m *Sync) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *Sync) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil Sync", ErrMalformedMessage)
	}
	raw, err := fariwire.TryEncodeEmptyFrame(TagSync)
	if err != nil {
		return nil, wrapFariTrap(err)
	}
	return append(dst, raw...), nil
}

// Terminate ('X') cleanly closes the client session.
type Terminate struct{}

func (*Terminate) isFrontendMessage() {}
func (*Terminate) MessageType() byte  { return TagTerminate }
func (m *Terminate) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *Terminate) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil Terminate", ErrMalformedMessage)
	}
	raw, err := fariwire.TryEncodeEmptyFrame(TagTerminate)
	if err != nil {
		return nil, wrapFariTrap(err)
	}
	return append(dst, raw...), nil
}

// CopyData ('d') carries COPY stream data in either direction (frontend or backend).
type CopyData struct {
	Data []byte
}

func (*CopyData) isFrontendMessage() {}
func (*CopyData) isBackendMessage()  {}
func (*CopyData) MessageType() byte  { return TagCopyData }
func (m *CopyData) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *CopyData) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil CopyData", ErrMalformedMessage)
	}
	if err := checkPayloadInt32Len(len(m.Data), "CopyData"); err != nil {
		return nil, err
	}
	out, err := fariwire.TryEncodeCopyData(nonNilBytes(m.Data))
	return appendBytesOutcome(dst, out, err)
}

// CopyDone ('c') marks normal completion of a COPY stream in either direction.
type CopyDone struct{}

func (*CopyDone) isFrontendMessage() {}
func (*CopyDone) isBackendMessage()  {}
func (*CopyDone) MessageType() byte  { return TagCopyDone }
func (m *CopyDone) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *CopyDone) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil CopyDone", ErrMalformedMessage)
	}
	raw, err := fariwire.TryEncodeEmptyFrame(TagCopyDone)
	if err != nil {
		return nil, wrapFariTrap(err)
	}
	return append(dst, raw...), nil
}

// CopyFail ('f') signals client-side abortion of a COPY IN operation.
type CopyFail struct {
	Message string
}

func (*CopyFail) isFrontendMessage() {}
func (*CopyFail) MessageType() byte  { return TagCopyFail }
func (m *CopyFail) Encode() ([]byte, error) {
	return m.AppendEncode(nil)
}
func (m *CopyFail) AppendEncode(dst []byte) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil CopyFail", ErrMalformedMessage)
	}
	out, err := fariwire.TryEncodeCopyFail(m.Message)
	return appendBytesOutcome(dst, out, err)
}

// DecodeStartup decodes the payload of an untagged startup-phase packet
// (*StartupMessage, *SSLRequest, or *CancelRequest).
func DecodeStartup(payload []byte) (FrontendMessage, error) {
	out, err := fariwire.TryDecodeStartup(nonNilBytes(payload))
	if err != nil {
		return nil, wrapFariTrap(err)
	}
	if !out.Ok {
		return nil, mapFariError(out.ErrCode, out.ErrMsg)
	}
	switch out.Msg.Tag {
	case "SSLReq":
		return &SSLRequest{}, nil
	case "CancelReq":
		return &CancelRequest{
			PID:       out.Msg.CancelReq.Pid,
			SecretKey: out.Msg.CancelReq.SecretKey,
		}, nil
	case "StartupMsg":
		params := make(map[string]string, len(out.Msg.StartupMsg.Params))
		for _, kv := range out.Msg.StartupMsg.Params {
			params[kv.Key] = kv.Val
		}
		return &StartupMessage{
			ProtocolVersion: out.Msg.StartupMsg.ProtocolVersion,
			Parameters:      params,
		}, nil
	default:
		return nil, fmt.Errorf("%w: unexpected decoded startup variant %q", ErrMalformedMessage, out.Msg.Tag)
	}
}

func convertFrontendDecoded(out fariwire.FrontendDecodeOut, err error) (FrontendMessage, error) {
	if err != nil {
		return nil, wrapFariTrap(err)
	}
	if !out.Ok {
		return nil, mapFariError(out.ErrCode, out.ErrMsg)
	}
	switch out.Msg.Tag {
	case "FePassword":
		return &PasswordMessage{Password: out.Msg.FePassword.Password}, nil
	case "FeSASLInitial":
		var data []byte
		if out.Msg.FeSASLInitial.Data.Some {
			data = nonNilBytes(out.Msg.FeSASLInitial.Data.Val)
		}
		return &SASLInitialResponse{
			Mechanism: out.Msg.FeSASLInitial.Mechanism,
			Data:      data,
		}, nil
	case "FeSASL":
		return &SASLResponse{Data: nonNilBytes(out.Msg.FeSASL.Data)}, nil
	case "FeQuery":
		return &Query{Query: out.Msg.FeQuery.Query}, nil
	case "FeParse":
		return &Parse{
			Name:          out.Msg.FeParse.Name,
			Query:         out.Msg.FeParse.Query,
			ParameterOIDs: nilIfEmpty(out.Msg.FeParse.ParamOids),
		}, nil
	case "FeBind":
		return &Bind{
			DestinationPortal:    out.Msg.FeBind.DestinationPortal,
			PreparedStatement:    out.Msg.FeBind.PreparedStatement,
			ParameterFormatCodes: nilIfEmpty(out.Msg.FeBind.ParamFormatCodes),
			Parameters:           fromFariOptBytesSlice(out.Msg.FeBind.Parameters),
			ResultFormatCodes:    nilIfEmpty(out.Msg.FeBind.ResultFormatCodes),
		}, nil
	case "FeExecute":
		return &Execute{
			Portal:  out.Msg.FeExecute.Portal,
			MaxRows: out.Msg.FeExecute.MaxRows,
		}, nil
	case "FeDescribe":
		return &Describe{
			ObjectType: out.Msg.FeDescribe.ObjectType,
			Name:       out.Msg.FeDescribe.Name,
		}, nil
	case "FeClose":
		return &Close{
			ObjectType: out.Msg.FeClose.ObjectType,
			Name:       out.Msg.FeClose.Name,
		}, nil
	case "FeFlush":
		return &Flush{}, nil
	case "FeSync":
		return &Sync{}, nil
	case "FeTerminate":
		return &Terminate{}, nil
	case "FeCopyData":
		return &CopyData{Data: nonNilBytes(out.Msg.FeCopyData.Data)}, nil
	case "FeCopyDone":
		return &CopyDone{}, nil
	case "FeCopyFail":
		return &CopyFail{Message: out.Msg.FeCopyFail.Message}, nil
	default:
		return nil, fmt.Errorf("%w: unexpected decoded frontend variant %q", ErrMalformedMessage, out.Msg.Tag)
	}
}

// DecodeFrontend decodes a tagged frontend frame assuming AuthModePassword for 'p'.
func DecodeFrontend(tag byte, payload []byte) (FrontendMessage, error) {
	return DecodeFrontendAuth(tag, payload, AuthModePassword)
}

// DecodeFrontendAuth decodes a tagged frontend frame using mode to disambiguate
// tag 'p' (PasswordMessage vs SASLInitialResponse vs SASLResponse).
func DecodeFrontendAuth(tag byte, payload []byte, mode AuthMode) (FrontendMessage, error) {
	out, err := fariwire.TryDecodeFrontendAuth(tag, nonNilBytes(payload), int32(mode))
	return convertFrontendDecoded(out, err)
}

// DecodePasswordMessage decodes a 'p' payload as a PasswordMessage.
func DecodePasswordMessage(payload []byte) (*PasswordMessage, error) {
	msg, err := convertFrontendDecoded(fariwire.TryDecodePasswordMessage(nonNilBytes(payload)))
	if err != nil {
		return nil, err
	}
	return msg.(*PasswordMessage), nil
}

// DecodeSASLInitialResponse decodes a 'p' payload as a SASLInitialResponse.
func DecodeSASLInitialResponse(payload []byte) (*SASLInitialResponse, error) {
	msg, err := convertFrontendDecoded(fariwire.TryDecodeSaslInitialResponse(nonNilBytes(payload)))
	if err != nil {
		return nil, err
	}
	return msg.(*SASLInitialResponse), nil
}

// DecodeSASLResponse decodes a 'p' payload as a SASLResponse.
func DecodeSASLResponse(payload []byte) (*SASLResponse, error) {
	msg, err := convertFrontendDecoded(fariwire.TryDecodeSaslResponse(nonNilBytes(payload)))
	if err != nil {
		return nil, err
	}
	return msg.(*SASLResponse), nil
}
