package driver

import (
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"reflect"

	"github.com/WillBeebe/pgwire/wire"
)

var (
	_ driver.Rows                           = (*pgRows)(nil)
	_ driver.RowsColumnTypeDatabaseTypeName = (*pgRows)(nil)
	_ driver.RowsColumnTypeScanType         = (*pgRows)(nil)
	_ driver.RowsColumnTypeLength           = (*pgRows)(nil)
	_ driver.RowsColumnTypeNullable         = (*pgRows)(nil)
	_ driver.RowsColumnTypePrecisionScale   = (*pgRows)(nil)
	_ driver.RowsNextResultSet              = (*pgRows)(nil)
)

// pgRows implements database/sql/driver.Rows and all RowsColumnType* / RowsNextResultSet interfaces.
type pgRows struct {
	conn       *conn
	fields     []wire.FieldDescription
	pendingRow *wire.DataRow
	ctx        context.Context
	guard      *ctxGuard
	simple     bool

	drained    bool
	rsDone     bool
	nextFields []wire.FieldDescription
	hasNextRS  bool
	nextErr    error
}

func (r *pgRows) Columns() []string {
	cols := make([]string, len(r.fields))
	for i, f := range r.fields {
		cols[i] = f.Name
	}
	return cols
}

func (r *pgRows) ColumnTypeDatabaseTypeName(index int) string {
	if index < 0 || index >= len(r.fields) {
		return ""
	}
	return columnDatabaseTypeName(r.fields[index])
}

func (r *pgRows) ColumnTypeScanType(index int) reflect.Type {
	if index < 0 || index >= len(r.fields) {
		return reflect.TypeOf(new(any)).Elem()
	}
	return columnScanType(r.fields[index])
}

func (r *pgRows) ColumnTypeLength(index int) (int64, bool) {
	if index < 0 || index >= len(r.fields) {
		return 0, false
	}
	return columnTypeLength(r.fields[index])
}

func (r *pgRows) ColumnTypeNullable(index int) (bool, bool) {
	return false, false
}

func (r *pgRows) ColumnTypePrecisionScale(index int) (int64, int64, bool) {
	if index < 0 || index >= len(r.fields) {
		return 0, 0, false
	}
	return columnPrecisionScale(r.fields[index])
}

func (r *pgRows) HasNextResultSet() bool {
	return r.hasNextRS
}

func (r *pgRows) NextResultSet() error {
	if r.drained {
		return io.EOF
	}
	if !r.rsDone {
		r.pendingRow = nil
		if err := r.skipCurrentResultSet(); err != nil {
			return err
		}
	}
	if !r.hasNextRS {
		if r.nextErr != nil {
			err := r.nextErr
			r.nextErr = nil
			return err
		}
		return io.EOF
	}
	r.fields = r.nextFields
	r.nextFields = nil
	r.hasNextRS = false
	r.rsDone = false
	return nil
}

func (r *pgRows) skipCurrentResultSet() error {
	for {
		msg, err := r.conn.reader.ReadBackend()
		if err != nil {
			r.finishStream(true)
			if r.ctx != nil && r.ctx.Err() != nil {
				return r.ctx.Err()
			}
			return wrapUnexpectedEOF(err)
		}

		switch m := msg.(type) {
		case *wire.DataRow, *wire.NoticeResponse, *wire.NotificationResponse:
		case *wire.ParameterStatus:
			r.conn.setParam(m.Name, m.Value)
		case *wire.CommandComplete, *wire.EmptyQueryResponse, *wire.PortalSuspended:
			r.rsDone = true
			err := r.advanceAfterResultSet()
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		case *wire.PGError:
			r.drainAfterError()
			return m
		case *wire.ReadyForQuery:
			r.conn.txStatus.Store(int32(m.TxStatus))
			r.finishStream(false)
			return nil
		default:
			r.finishStream(true)
			return fmt.Errorf("pgwire: unexpected message %T skipping result set", msg)
		}
	}
}

func (r *pgRows) Next(dest []driver.Value) error {
	if r.drained || r.rsDone {
		return io.EOF
	}

	if r.pendingRow != nil {
		row := r.pendingRow
		r.pendingRow = nil
		return r.populateDest(dest, row)
	}

	for {
		msg, err := r.conn.reader.ReadBackend()
		if err != nil {
			r.finishStream(true)
			if r.ctx != nil && r.ctx.Err() != nil {
				return r.ctx.Err()
			}
			return wrapUnexpectedEOF(err)
		}

		switch m := msg.(type) {
		case *wire.DataRow:
			return r.populateDest(dest, m)

		case *wire.CommandComplete, *wire.EmptyQueryResponse:
			r.rsDone = true
			return r.advanceAfterResultSet()

		case *wire.PortalSuspended:
			r.rsDone = true
			return r.advanceAfterResultSet()

		case *wire.ParameterStatus:
			r.conn.setParam(m.Name, m.Value)

		case *wire.NoticeResponse, *wire.NotificationResponse:

		case *wire.PGError:
			r.drainAfterError()
			return m

		case *wire.ReadyForQuery:
			r.conn.txStatus.Store(int32(m.TxStatus))
			r.finishStream(false)
			return io.EOF

		default:
			r.finishStream(true)
			return fmt.Errorf("pgwire: unexpected message %T during row scan", msg)
		}
	}
}

func (r *pgRows) populateDest(dest []driver.Value, row *wire.DataRow) error {
	if len(row.Values) != len(r.fields) {
		return fmt.Errorf("pgwire: row column count %d != RowDescription count %d", len(row.Values), len(r.fields))
	}
	if len(dest) != len(r.fields) {
		return fmt.Errorf("pgwire: scan destination count %d != column count %d", len(dest), len(r.fields))
	}
	for i, f := range r.fields {
		val, err := decodeFieldValue(f, row.Values[i])
		if err != nil {
			return err
		}
		dest[i] = val
	}
	return nil
}

func (r *pgRows) advanceAfterResultSet() error {
	for {
		msg, err := r.conn.reader.ReadBackend()
		if err != nil {
			r.finishStream(true)
			if r.ctx != nil && r.ctx.Err() != nil {
				return r.ctx.Err()
			}
			return wrapUnexpectedEOF(err)
		}

		switch m := msg.(type) {
		case *wire.ReadyForQuery:
			r.conn.txStatus.Store(int32(m.TxStatus))
			r.finishStream(false)
			return io.EOF

		case *wire.RowDescription:
			if r.simple {
				r.nextFields = m.Fields
				r.hasNextRS = true
				return io.EOF
			}

		case *wire.CommandComplete,
			*wire.EmptyQueryResponse,
			*wire.NoData,
			*wire.NoticeResponse,
			*wire.NotificationResponse:

		case *wire.ParameterStatus:
			r.conn.setParam(m.Name, m.Value)

		case *wire.PGError:
			r.drainAfterError()
			return m

		default:
			r.finishStream(true)
			return fmt.Errorf("pgwire: unexpected message %T after result set", msg)
		}
	}
}

func (r *pgRows) drainAfterError() {
	for {
		msg, err := r.conn.reader.ReadBackend()
		if err != nil {
			r.finishStream(true)
			return
		}
		switch m := msg.(type) {
		case *wire.ReadyForQuery:
			r.conn.txStatus.Store(int32(m.TxStatus))
			r.finishStream(false)
			return
		case *wire.ParameterStatus:
			r.conn.setParam(m.Name, m.Value)
		}
	}
}

func (r *pgRows) finishStream(broken bool) {
	if r.drained {
		return
	}
	r.drained = true
	r.pendingRow = nil
	if r.conn != nil {
		r.conn.inQuery.Store(false)
	}
	if r.guard != nil {
		r.guard.end()
		r.guard = nil
	}
	if broken && r.conn != nil {
		r.conn.markBad()
	}
}

func (r *pgRows) Close() error {
	if r.drained {
		return nil
	}
	r.pendingRow = nil
	if r.conn == nil || r.conn.isBroken() {
		r.finishStream(false)
		return nil
	}

	var firstErr error
	for {
		msg, err := r.conn.reader.ReadBackend()
		if err != nil {
			r.finishStream(true)
			if r.ctx != nil && r.ctx.Err() != nil {
				return r.ctx.Err()
			}
			return wrapUnexpectedEOF(err)
		}
		switch m := msg.(type) {
		case *wire.ReadyForQuery:
			r.conn.txStatus.Store(int32(m.TxStatus))
			r.finishStream(false)
			return firstErr
		case *wire.ParameterStatus:
			r.conn.setParam(m.Name, m.Value)
		case *wire.PGError:
			if firstErr == nil {
				firstErr = m
			}
		}
	}
}
