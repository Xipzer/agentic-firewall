package journal

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func readLines(t *testing.T, path string) (good, bad int) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		if len(s.Bytes()) == 0 {
			continue // a blank line is not a record
		}
		var m map[string]any
		if json.Unmarshal(s.Bytes(), &m) == nil {
			good++
		} else {
			bad++
		}
	}
	return good, bad
}

// A power cut can leave the last record cut short. Records written after
// the restart must each still be a line of their own.
func TestTruncatedRecordDoesNotSwallowTheNextOne(t *testing.T) {
	path := filepath.Join(t.TempDir(), "afw.jsonl")
	j, err := Open(path, 50, 2)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		j.Write(map[string]any{"n": i, "pad": strings.Repeat("x", 40)})
	}
	j.Close()
	st, _ := os.Stat(path)
	if err := os.Truncate(path, st.Size()-20); err != nil { // mid-record
		t.Fatal(err)
	}
	j, err = Open(path, 50, 2)
	if err != nil {
		t.Fatal(err)
	}
	j.Write(map[string]any{"n": 3})
	j.Write(map[string]any{"n": 4})
	j.Close()
	if good, bad := readLines(t, path); good != 4 || bad != 1 {
		t.Fatalf("%d good and %d bad lines, want 4 and 1 (only the cut record lost)", good, bad)
	}
}

type fullDisk struct{}

func (fullDisk) Write(p []byte) (int, error) { return 0, errors.New("no space left on device") }

// A full disk loses what could not be written, and nothing more: once there
// is space again the journal carries on, starting on a fresh line.
func TestFullDiskIsSurvived(t *testing.T) {
	path := filepath.Join(t.TempDir(), "afw.jsonl")
	j, err := Open(path, 50, 2)
	if err != nil {
		t.Fatal(err)
	}
	j.Write(map[string]any{"n": 0})
	j.Flush()
	j.w = bufio.NewWriterSize(fullDisk{}, 64<<10)
	j.Write(map[string]any{"n": 1})
	j.Flush() // the disk is full now
	if j.Dropped == 0 {
		t.Fatal("a failed write was not counted")
	}
	for i := 2; i < 5; i++ {
		j.Write(map[string]any{"n": i})
	}
	j.Close()
	if good, bad := readLines(t, path); good != 4 || bad != 0 {
		t.Fatalf("%d good and %d bad lines after the disk filled, want 4 and 0", good, bad)
	}
}
