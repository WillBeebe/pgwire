package driver

import (
	"database/sql"
	"database/sql/driver"
	"math"
	"testing"
	"unicode"

	"github.com/WillBeebe/pgwire/driver/internal/faridriver"
)

func TestParseCommandTag(t *testing.T) {
	cases := []struct {
		tag  string
		want int64
		ok   bool
	}{
		{"INSERT 0 3", 3, true},
		{"UPDATE 1", 1, true},
		{"DELETE 0", 0, true},
		{"SELECT 12", 12, true},
		{"MERGE 2", 2, true},
		{"MOVE 2", 2, true},
		{"FETCH 2", 2, true},
		{"COPY 9223372036854775807", math.MaxInt64, true},
		{"COPY -9223372036854775808", math.MinInt64, true},
		{"COPY +7", 7, true},
		{"  UPDATE\t\n5  ", 5, true},
		{"UPDATE\u00a05", 5, true},
		{"UPDATE\u30005\u2003", 5, true},
		{"COPY 9223372036854775808", 0, false},
		{"COPY -9223372036854775809", 0, false},
		{"UPDATE 1_000", 0, false},
		{"UPDATE +", 0, false},
		{"UPDATE x", 0, false},
		{"INSERT 3", 0, false},
		{"UPDATE 0 3", 0, false},
		{"INSERT 0 3 4", 0, false},
		{"update 1", 0, false},
		{"BEGIN", 0, false},
		{"", 0, false},
	}
	for _, tc := range cases {
		got, ok := parseCommandTag(tc.tag)
		if got != tc.want || ok != tc.ok {
			t.Errorf("parseCommandTag(%q) = %d, %v; want %d, %v", tc.tag, got, ok, tc.want, tc.ok)
		}
	}
}

// Exactly the characters Go treats as whitespace separate fields.
func TestParseCommandTagSeparators(t *testing.T) {
	for r := rune(0); r <= 0xffff; r++ {
		tag := "UPDATE" + string(r) + "5"
		if _, ok := parseCommandTag(tag); ok != unicode.IsSpace(r) {
			t.Errorf("parseCommandTag(%q) ok = %v, want %v", tag, ok, !ok)
		}
	}
	for b := 0x80; b <= 0xff; b++ {
		tag := "UPDATE" + string([]byte{byte(b)}) + "5"
		if _, ok := parseCommandTag(tag); ok {
			t.Errorf("parseCommandTag(%q) accepted an invalid separator", tag)
		}
	}
}

func TestBuildBeginSQL(t *testing.T) {
	levels := map[sql.IsolationLevel]string{
		sql.LevelDefault:         "BEGIN",
		sql.LevelReadUncommitted: "BEGIN ISOLATION LEVEL READ UNCOMMITTED",
		sql.LevelReadCommitted:   "BEGIN ISOLATION LEVEL READ COMMITTED",
		sql.LevelRepeatableRead:  "BEGIN ISOLATION LEVEL REPEATABLE READ",
		sql.LevelSnapshot:        "BEGIN ISOLATION LEVEL REPEATABLE READ",
		sql.LevelSerializable:    "BEGIN ISOLATION LEVEL SERIALIZABLE",
		sql.LevelLinearizable:    "BEGIN ISOLATION LEVEL SERIALIZABLE",
	}
	for level := sql.IsolationLevel(-2); level <= sql.LevelLinearizable+2; level++ {
		for _, readOnly := range []bool{false, true} {
			got, err := buildBeginSQL(driver.TxOptions{Isolation: driver.IsolationLevel(level), ReadOnly: readOnly})
			want, supported := levels[level]
			if supported && readOnly {
				want += " READ ONLY"
			}
			if got != want || (err == nil) != supported {
				t.Errorf("buildBeginSQL(%d, %v) = %q, %v; want %q, supported %v", level, readOnly, got, err, want, supported)
			}
		}
	}
}

// The same checks run under "faric test" from faridriver_spec.fari.
func TestFariSpecChecks(t *testing.T) {
	for name, check := range map[string]func() (bool, error){
		"command tags":       faridriver.TrySpecCommandTags,
		"command tag spaces": faridriver.TrySpecCommandTagSpaces,
		"begin sql":          faridriver.TrySpecBeginSql,
	} {
		if ok, err := check(); err != nil || !ok {
			t.Errorf("%s = %v, %v; want true, nil", name, ok, err)
		}
	}
}
