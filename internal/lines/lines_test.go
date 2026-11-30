package lines

import (
	"bufio"
	"bytes"
	"strings"
	"testing"
)

func collect(t *testing.T, in string) ([]string, int) {
	t.Helper()
	var got []string
	n, err := Each(strings.NewReader(in), func(b []byte) { got = append(got, string(b)) })
	if err != nil {
		t.Fatal(err)
	}
	return got, n
}

func TestOneHugeLineDoesNotEndTheRead(t *testing.T) {
	huge := strings.Repeat("x", Max+10)
	got, skipped := collect(t, "a\n"+huge+"\nb\n"+strings.Repeat("y", Max)+"\nc")
	if skipped != 1 || len(got) != 4 || got[0] != "a" || got[1] != "b" || len(got[2]) != Max || got[3] != "c" {
		t.Fatalf("skipped %d, got %d lines: first %q", skipped, len(got), got[0])
	}
	// A huge unterminated tail (a crash mid-write) is skipped too.
	if got, skipped := collect(t, "a\n"+huge); skipped != 1 || len(got) != 1 {
		t.Fatalf("tail: skipped %d, got %v", skipped, len(got))
	}
}

// For ordinary input it reads exactly what bufio.Scanner reads.
func FuzzEachMatchesScanner(f *testing.F) {
	f.Add([]byte("a\nb\r\n\n\nc"))
	f.Add([]byte(""))
	f.Add([]byte("\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		var want, got [][]byte
		s := bufio.NewScanner(bytes.NewReader(b))
		for s.Scan() {
			want = append(want, append([]byte(nil), s.Bytes()...))
		}
		if _, err := Each(bytes.NewReader(b), func(l []byte) { got = append(got, append([]byte(nil), l...)) }); err != nil {
			t.Fatal(err)
		}
		if len(got) != len(want) {
			t.Fatalf("%d lines, scanner %d", len(got), len(want))
		}
		for i := range got {
			if !bytes.Equal(got[i], want[i]) {
				t.Fatalf("line %d: %q, scanner %q", i, got[i], want[i])
			}
		}
	})
}
