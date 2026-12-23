package wire

import (
	"fmt"
	"math"
	"slices"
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
	ver := m.ProtocolVersion
	if ver == 0 {
		ver = ProtocolVersion3
	}
	return appendStartupFrame(dst, ver, func(b []byte) ([]byte, error) {
		if len(m.Parameters) > 0 {
			keys := make([]string, 0, len(m.Parameters))
			for k := range m.Parameters {
				if k == "" {
					return nil, fmt.Errorf("%w: startup parameter key cannot be empty", ErrMalformedMessage)
				}
				keys = append(keys, k)
			}
			slices.Sort(keys)
			var err error
			for _, k := range keys {
				b, err = appendCString(b, k)
				if err != nil {
					return nil, err
				}
				b, err = appendCString(b, m.Parameters[k])
				if err != nil {
					return nil, err
				}
			}
		}
		return append(b, 0), nil
	})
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
	return appendStartupFrame(dst, SSLRequestCode, nil)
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
	return appendStartupFrame(dst, CancelRequestCode, func(b []byte) ([]byte, error) {
		b = appendInt32(b, m.PID)
		b = appendInt32(b, m.SecretKey)
		return b, nil
	})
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
	return appendTaggedFrame(dst, TagPasswordMessage, func(b []byte) ([]byte, error) {
		return appendCString(b, m.Password)
	})
}

// SASLInitialResponse ('p') initiates SASL authentication with a mechanism name
// and optional initial client response (nil encodes length -1; []byte{} encodes 0).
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
	if len(m.Data) > math.MaxInt32 {
		return nil, fmt.Errorf("%w: SASL initial response length %d overflows int32", ErrFrameTooLarge, len(m.Data))
	}
	return appendTaggedFrame(dst, TagPasswordMessage, func(b []byte) ([]byte, error) {
		var err error
		b, err = appendCString(b, m.Mechanism)
		if err != nil {
			return nil, err
		}
		if m.Data == nil {
			return appendInt32(b, -1), nil
		}
		b = appendInt32(b, int32(len(m.Data)))
		return append(b, m.Data...), nil
	})
}

// SASLResponse ('p') sends a subsequent SASL challenge response payload.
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
	return appendTaggedFrame(dst, TagPasswordMessage, func(b []byte) ([]byte, error) {
		return append(b, m.Data...), nil
	})
}

// Query ('Q') executes a simple SQL query string.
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
	return appendTaggedFrame(dst, TagQuery, func(b []byte) ([]byte, error) {
		return appendCString(b, m.Query)
	})
}

// Parse ('P') prepares a named or unnamed SQL statement.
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
	if len(m.ParameterOIDs) > math.MaxInt16 {
		return nil, fmt.Errorf("%w: Parse parameter OID count %d exceeds int16", ErrMalformedMessage, len(m.ParameterOIDs))
	}
	return appendTaggedFrame(dst, TagParse, func(b []byte) ([]byte, error) {
		var err error
		b, err = appendCString(b, m.Name)
		if err != nil {
			return nil, err
		}
		b, err = appendCString(b, m.Query)
		if err != nil {
			return nil, err
		}
		b = appendInt16(b, int16(len(m.ParameterOIDs)))
		for _, oid := range m.ParameterOIDs {
			b = appendUint32(b, oid)
		}
		return b, nil
	})
}

// Bind ('B') binds parameter values and format codes to a prepared statement,
// creating a portal. In Parameters, nil denotes SQL NULL (wire length -1) while
// non-nil empty []byte{} denotes a zero-length non-NULL value (wire length 0).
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
	if len(m.ParameterFormatCodes) > math.MaxInt16 {
		return nil, fmt.Errorf("%w: Bind parameter format code count %d exceeds int16", ErrMalformedMessage, len(m.ParameterFormatCodes))
	}
	if len(m.Parameters) > math.MaxInt16 {
		return nil, fmt.Errorf("%w: Bind parameter count %d exceeds int16", ErrMalformedMessage, len(m.Parameters))
	}
	if len(m.ResultFormatCodes) > math.MaxInt16 {
		return nil, fmt.Errorf("%w: Bind result format code count %d exceeds int16", ErrMalformedMessage, len(m.ResultFormatCodes))
	}
	return appendTaggedFrame(dst, TagBind, func(b []byte) ([]byte, error) {
		var err error
		b, err = appendCString(b, m.DestinationPortal)
		if err != nil {
			return nil, err
		}
		b, err = appendCString(b, m.PreparedStatement)
		if err != nil {
			return nil, err
		}
		b = appendInt16(b, int16(len(m.ParameterFormatCodes)))
		for _, code := range m.ParameterFormatCodes {
			if err := validateFormatCode(code); err != nil {
				return nil, err
			}
			b = appendInt16(b, code)
		}
		b = appendInt16(b, int16(len(m.Parameters)))
		for _, p := range m.Parameters {
			if p == nil {
				b = appendInt32(b, -1)
				continue
			}
			if len(p) > math.MaxInt32 {
				return nil, fmt.Errorf("%w: Bind parameter length %d overflows int32", ErrFrameTooLarge, len(p))
			}
			b = appendInt32(b, int32(len(p)))
			b = append(b, p...)
		}
		b = appendInt16(b, int16(len(m.ResultFormatCodes)))
		for _, code := range m.ResultFormatCodes {
			if err := validateFormatCode(code); err != nil {
				return nil, err
			}
			b = appendInt16(b, code)
		}
		return b, nil
	})
}

// Execute ('E') executes a bound portal up to MaxRows (0 means no limit).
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
	return appendTaggedFrame(dst, TagExecute, func(b []byte) ([]byte, error) {
		var err error
		b, err = appendCString(b, m.Portal)
		if err != nil {
			return nil, err
		}
		return appendInt32(b, m.MaxRows), nil
	})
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
	if err := validateObjectType(m.ObjectType); err != nil {
		return nil, err
	}
	return appendTaggedFrame(dst, TagDescribe, func(b []byte) ([]byte, error) {
		b = append(b, m.ObjectType)
		return appendCString(b, m.Name)
	})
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
	if err := validateObjectType(m.ObjectType); err != nil {
		return nil, err
	}
	return appendTaggedFrame(dst, TagClose, func(b []byte) ([]byte, error) {
		b = append(b, m.ObjectType)
		return appendCString(b, m.Name)
	})
}

// Flush ('H') instructs the backend to flush any pending output.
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
	return appendEmptyFrame(dst, TagFlush), nil
}

// Sync ('S') marks the synchronization boundary of an extended-query batch.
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
	return appendEmptyFrame(dst, TagSync), nil
}

// Terminate ('X') cleanly closes the PostgreSQL connection.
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
	return appendEmptyFrame(dst, TagTerminate), nil
}

// CopyData ('d') carries COPY stream data in either frontend or backend direction.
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
	return appendTaggedFrame(dst, TagCopyData, func(b []byte) ([]byte, error) {
		return append(b, m.Data...), nil
	})
}

// CopyDone ('c') signals completion of a COPY stream in either direction.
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
	return appendEmptyFrame(dst, TagCopyDone), nil
}

// CopyFail ('f') aborts a frontend COPY IN operation with an error message.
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
	return appendTaggedFrame(dst, TagCopyFail, func(b []byte) ([]byte, error) {
		return appendCString(b, m.Message)
	})
}

// DecodeStartup decodes an untagged startup-phase payload (the bytes after the
// 4-byte inclusive frame length) into *StartupMessage, *SSLRequest, or *CancelRequest.
func DecodeStartup(payload []byte) (FrontendMessage, error) {
	code, rem, err := readInt32(payload)
	if err != nil {
		return nil, err
	}
	switch code {
	case SSLRequestCode:
		if len(rem) != 0 {
			return nil, fmt.Errorf("%w: SSLRequest has %d trailing bytes", ErrMalformedMessage, len(rem))
		}
		return &SSLRequest{}, nil
	case CancelRequestCode:
		if len(rem) != 8 {
			return nil, fmt.Errorf("%w: CancelRequest payload length %d != 12", ErrMalformedMessage, len(payload))
		}
		pid, rem, _ := readInt32(rem)
		secret, _, _ := readInt32(rem)
		return &CancelRequest{PID: pid, SecretKey: secret}, nil
	case ProtocolVersion3:
		params := make(map[string]string)
		for {
			if len(rem) == 0 {
				return nil, fmt.Errorf("%w: StartupMessage missing terminator", ErrMalformedMessage)
			}
			if rem[0] == 0 {
				rem = rem[1:]
				if len(rem) != 0 {
					return nil, fmt.Errorf("%w: StartupMessage has %d trailing bytes", ErrMalformedMessage, len(rem))
				}
				return &StartupMessage{
					ProtocolVersion: code,
					Parameters:      params,
				}, nil
			}
			var key, val string
			key, rem, err = readCString(rem)
			if err != nil {
				return nil, err
			}
			val, rem, err = readCString(rem)
			if err != nil {
				return nil, err
			}
			params[key] = val
		}
	default:
		return nil, fmt.Errorf("%w: code %d (0x%08x)", ErrUnsupportedProtocol, code, uint32(code))
	}
}

// DecodeFrontend decodes a tagged frontend frame assuming AuthModePassword for 'p'.
func DecodeFrontend(tag byte, payload []byte) (FrontendMessage, error) {
	return DecodeFrontendAuth(tag, payload, AuthModePassword)
}

// DecodeFrontendAuth decodes a tagged frontend frame using mode to disambiguate
// tag 'p' (PasswordMessage vs SASLInitialResponse vs SASLResponse).
func DecodeFrontendAuth(tag byte, payload []byte, mode AuthMode) (FrontendMessage, error) {
	switch tag {
	case TagPasswordMessage:
		switch mode {
		case AuthModePassword:
			return DecodePasswordMessage(payload)
		case AuthModeSASLInitial:
			return DecodeSASLInitialResponse(payload)
		case AuthModeSASL:
			return DecodeSASLResponse(payload)
		default:
			return nil, fmt.Errorf("%w: invalid auth mode %d", ErrMalformedMessage, mode)
		}
	case TagQuery:
		q, rem, err := readCString(payload)
		if err != nil {
			return nil, err
		}
		if len(rem) != 0 {
			return nil, fmt.Errorf("%w: Query has %d trailing bytes", ErrMalformedMessage, len(rem))
		}
		return &Query{Query: q}, nil
	case TagParse:
		return decodeParse(payload)
	case TagBind:
		return decodeBind(payload)
	case TagExecute:
		portal, rem, err := readCString(payload)
		if err != nil {
			return nil, err
		}
		maxRows, rem, err := readInt32(rem)
		if err != nil {
			return nil, err
		}
		if len(rem) != 0 {
			return nil, fmt.Errorf("%w: Execute has %d trailing bytes", ErrMalformedMessage, len(rem))
		}
		return &Execute{Portal: portal, MaxRows: maxRows}, nil
	case TagDescribe:
		objType, name, err := decodeObjectTarget("Describe", payload)
		if err != nil {
			return nil, err
		}
		return &Describe{ObjectType: objType, Name: name}, nil
	case TagClose:
		objType, name, err := decodeObjectTarget("Close", payload)
		if err != nil {
			return nil, err
		}
		return &Close{ObjectType: objType, Name: name}, nil
	case TagFlush:
		if len(payload) != 0 {
			return nil, fmt.Errorf("%w: Flush has %d trailing bytes", ErrMalformedMessage, len(payload))
		}
		return &Flush{}, nil
	case TagSync:
		if len(payload) != 0 {
			return nil, fmt.Errorf("%w: Sync has %d trailing bytes", ErrMalformedMessage, len(payload))
		}
		return &Sync{}, nil
	case TagTerminate:
		if len(payload) != 0 {
			return nil, fmt.Errorf("%w: Terminate has %d trailing bytes", ErrMalformedMessage, len(payload))
		}
		return &Terminate{}, nil
	case TagCopyData:
		data := cloneBytes(payload)
		if data == nil {
			data = []byte{}
		}
		return &CopyData{Data: data}, nil
	case TagCopyDone:
		if len(payload) != 0 {
			return nil, fmt.Errorf("%w: CopyDone has %d trailing bytes", ErrMalformedMessage, len(payload))
		}
		return &CopyDone{}, nil
	case TagCopyFail:
		msg, rem, err := readCString(payload)
		if err != nil {
			return nil, err
		}
		if len(rem) != 0 {
			return nil, fmt.Errorf("%w: CopyFail has %d trailing bytes", ErrMalformedMessage, len(rem))
		}
		return &CopyFail{Message: msg}, nil
	default:
		return nil, fmt.Errorf("%w: frontend tag %q (0x%02x)", ErrUnknownMessageType, tag, tag)
	}
}

// DecodePasswordMessage decodes the payload of a 'p' frame as PasswordMessage.
func DecodePasswordMessage(payload []byte) (*PasswordMessage, error) {
	pw, rem, err := readCString(payload)
	if err != nil {
		return nil, err
	}
	if len(rem) != 0 {
		return nil, fmt.Errorf("%w: PasswordMessage has %d trailing bytes", ErrMalformedMessage, len(rem))
	}
	return &PasswordMessage{Password: pw}, nil
}

// DecodeSASLInitialResponse decodes the payload of a 'p' frame as SASLInitialResponse.
func DecodeSASLInitialResponse(payload []byte) (*SASLInitialResponse, error) {
	mech, rem, err := readCString(payload)
	if err != nil {
		return nil, err
	}
	dataLen, rem, err := readInt32(rem)
	if err != nil {
		return nil, err
	}
	if dataLen < -1 {
		return nil, fmt.Errorf("%w: SASLInitialResponse negative length %d", ErrMalformedMessage, dataLen)
	}
	if dataLen == -1 {
		if len(rem) != 0 {
			return nil, fmt.Errorf("%w: SASLInitialResponse has %d trailing bytes", ErrMalformedMessage, len(rem))
		}
		return &SASLInitialResponse{Mechanism: mech, Data: nil}, nil
	}
	if len(rem) != int(dataLen) {
		return nil, fmt.Errorf("%w: SASLInitialResponse data length %d != remaining %d", ErrMalformedMessage, dataLen, len(rem))
	}
	data := make([]byte, int(dataLen))
	copy(data, rem)
	return &SASLInitialResponse{Mechanism: mech, Data: data}, nil
}

// DecodeSASLResponse decodes the payload of a 'p' frame as SASLResponse.
func DecodeSASLResponse(payload []byte) (*SASLResponse, error) {
	data := make([]byte, len(payload))
	copy(data, payload)
	return &SASLResponse{Data: data}, nil
}

func decodeParse(payload []byte) (*Parse, error) {
	name, rem, err := readCString(payload)
	if err != nil {
		return nil, err
	}
	query, rem, err := readCString(rem)
	if err != nil {
		return nil, err
	}
	count, rem, err := readInt16(rem)
	if err != nil {
		return nil, err
	}
	if count < 0 {
		return nil, fmt.Errorf("%w: Parse negative parameter count %d", ErrMalformedMessage, count)
	}
	if len(rem) != int(count)*4 {
		return nil, fmt.Errorf("%w: Parse expected %d parameter OID bytes, got %d", ErrMalformedMessage, int(count)*4, len(rem))
	}
	var oids []uint32
	if count > 0 {
		oids = make([]uint32, int(count))
		for i := range oids {
			oids[i], rem, _ = readUint32(rem)
		}
	}
	return &Parse{
		Name:          name,
		Query:         query,
		ParameterOIDs: oids,
	}, nil
}

func decodeBind(payload []byte) (*Bind, error) {
	portal, rem, err := readCString(payload)
	if err != nil {
		return nil, err
	}
	stmt, rem, err := readCString(rem)
	if err != nil {
		return nil, err
	}
	paramFormats, rem, err := readFormatCodes(rem, "Bind parameter")
	if err != nil {
		return nil, err
	}
	paramCount, rem, err := readInt16(rem)
	if err != nil {
		return nil, err
	}
	if paramCount < 0 {
		return nil, fmt.Errorf("%w: Bind negative parameter count %d", ErrMalformedMessage, paramCount)
	}
	if int(paramCount)*4 > len(rem) {
		return nil, fmt.Errorf("%w: Bind parameter count %d exceeds remaining payload %d", ErrMalformedMessage, paramCount, len(rem))
	}
	var params [][]byte
	if paramCount > 0 {
		params = make([][]byte, int(paramCount))
		for i := range params {
			var n int32
			n, rem, err = readInt32(rem)
			if err != nil {
				return nil, err
			}
			if n < -1 {
				return nil, fmt.Errorf("%w: Bind parameter %d invalid length %d", ErrMalformedMessage, i, n)
			}
			if n == -1 {
				params[i] = nil
				continue
			}
			if int(n) > len(rem) {
				return nil, fmt.Errorf("%w: Bind parameter %d length %d exceeds remaining %d", ErrMalformedMessage, i, n, len(rem))
			}
			val := make([]byte, int(n))
			copy(val, rem[:int(n)])
			params[i] = val
			rem = rem[int(n):]
		}
	}
	resultFormats, rem, err := readFormatCodes(rem, "Bind result")
	if err != nil {
		return nil, err
	}
	if len(rem) != 0 {
		return nil, fmt.Errorf("%w: Bind has %d trailing bytes", ErrMalformedMessage, len(rem))
	}
	return &Bind{
		DestinationPortal:    portal,
		PreparedStatement:    stmt,
		ParameterFormatCodes: paramFormats,
		Parameters:           params,
		ResultFormatCodes:    resultFormats,
	}, nil
}

func readFormatCodes(rem []byte, label string) ([]int16, []byte, error) {
	count, rem, err := readInt16(rem)
	if err != nil {
		return nil, nil, err
	}
	if count < 0 {
		return nil, nil, fmt.Errorf("%w: %s negative format count %d", ErrMalformedMessage, label, count)
	}
	if int(count)*2 > len(rem) {
		return nil, nil, fmt.Errorf("%w: %s format count %d exceeds remaining payload %d", ErrMalformedMessage, label, count, len(rem))
	}
	if count == 0 {
		return nil, rem, nil
	}
	codes := make([]int16, int(count))
	for i := range codes {
		var code int16
		code, rem, _ = readInt16(rem)
		if err := validateFormatCode(code); err != nil {
			return nil, nil, err
		}
		codes[i] = code
	}
	return codes, rem, nil
}

func decodeObjectTarget(msgName string, payload []byte) (byte, string, error) {
	if len(payload) < 2 {
		return 0, "", fmt.Errorf("%w: %s payload truncated", ErrMalformedMessage, msgName)
	}
	objType := payload[0]
	if err := validateObjectType(objType); err != nil {
		return 0, "", err
	}
	name, rem, err := readCString(payload[1:])
	if err != nil {
		return 0, "", err
	}
	if len(rem) != 0 {
		return 0, "", fmt.Errorf("%w: %s has %d trailing bytes", ErrMalformedMessage, msgName, len(rem))
	}
	return objType, name, nil
}

func validateFormatCode(code int16) error {
	if code != FormatText && code != FormatBinary {
		return fmt.Errorf("%w: invalid format code %d", ErrMalformedMessage, code)
	}
	return nil
}

func validateObjectType(objType byte) error {
	if objType != ObjectStatement && objType != ObjectPortal {
		return fmt.Errorf("%w: invalid object type %q", ErrMalformedMessage, objType)
	}
	return nil
}
