package afp

import (
	"encoding/json"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func addExamples(f *testing.F) {
	files, _ := filepath.Glob(filepath.Join(specDir, "examples", "*.json"))
	for _, p := range files {
		if b, err := os.ReadFile(p); err == nil {
			f.Add(b)
		}
	}
}

// Anything Decode accepts must be well-formed by its own rules, encode to
// something Decode accepts again, and stay the same through that trip.
func FuzzDecode(f *testing.F) {
	addExamples(f)
	f.Add([]byte(`{"afp":"0.1","type":"verdict","id":"v","ts":"2026-11-18T09:20:00Z","source":{"tier":"peer","agent":"a"},"subject":{"kind":"prefix","value":"::ffff:1.2.3.4/8"},"action":"drop","confidence":1,"ttl":"10m","reason":"r"}`))
	f.Add([]byte(`{"afp":"0.1","type":"verdict","id":"v","ts":"2026-11-18T09:20:00Z","source":{"tier":"peer","agent":"a"},"subject":{"kind":"host","value":"1.2.3.4"},"action":"drop","confidence":1,"ttl":"NaNd","reason":"r"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		msg, err := Decode(b)
		if err != nil {
			return
		}
		if v, ok := msg.(*Verdict); ok {
			checkVerdict(t, v)
		}
		if e, ok := msg.(*Escalation); ok {
			if p, err := e.Subject.Prefix(); err == nil && !p.IsValid() {
				t.Fatalf("escalation subject %q accepted as an invalid prefix", e.Subject.Value)
			}
		}
		again, err := json.Marshal(msg)
		if err != nil {
			t.Fatalf("accepted message does not encode: %v", err)
		}
		msg2, err := Decode(again)
		if err != nil {
			t.Fatalf("re-encoded message is rejected: %v\n%s", err, again)
		}
		again2, _ := json.Marshal(msg2)
		if string(again) != string(again2) {
			t.Fatalf("round trip is not stable:\n%s\n%s", again, again2)
		}
	})
}

func checkVerdict(t *testing.T, v *Verdict) {
	t.Helper()
	if v.Subject.Kind != SubjectFlow {
		p, err := v.Subject.Prefix()
		if err != nil || !p.IsValid() || p != p.Masked() || p.Addr().Is4In6() || p.Addr().Zone() != "" {
			t.Fatalf("valid verdict has a subject %q that is not a usable prefix: %v %v", v.Subject.Value, p, err)
		}
	}
	if v.Action != ActionAllow {
		d, err := ParseTTL(v.TTL)
		if err != nil || d <= 0 {
			t.Fatalf("valid non-allow verdict has ttl %q = %v (%v)", v.TTL, d, err)
		}
	}
	if v.Hops < 0 || v.Confidence < 0 || v.Confidence > 1 {
		t.Fatalf("out of range fields accepted: %+v", v)
	}
}

// A TTL is always positive and finite, and FormatTTL's output reads back
// as the same duration.
func FuzzParseTTL(f *testing.F) {
	for _, s := range []string{"10m", "24h", "7d", "0.5d", "NaNd", "Infd", "1e10d", "-1d", "1e300d", "9223372036s", "1.5h", "0x10d"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		d, err := ParseTTL(s)
		if err != nil {
			return
		}
		if d <= 0 {
			t.Fatalf("ParseTTL(%q) = %v, want > 0", s, d)
		}
		if strings.HasSuffix(s, "d") && d > time.Duration(math.MaxInt64)-24*time.Hour {
			t.Fatalf("ParseTTL(%q) = %v saturates", s, d)
		}
		if d < time.Second {
			return
		}
		r := d.Round(time.Second)
		if r < 0 { // rounding the very top of the range overflows
			return
		}
		back, err := ParseTTL(FormatTTL(d))
		if err != nil || back != r {
			t.Fatalf("FormatTTL(%v) = %q reads back as %v (%v)", d, FormatTTL(d), back, err)
		}
	})
}

// A subject's prefix covers exactly the addresses its text names: never
// more (a wider block than the evidence) and never an invalid prefix that
// would slip past the width and protection checks.
func FuzzSubjectPrefix(f *testing.F) {
	for _, s := range []string{"1.2.3.4", "1.2.3.0/24", "::ffff:1.2.3.4/8", "::ffff:1.2.3.4/120", "::ffff:0.0.0.0/96", "fe80::1%eth0", "2001:db8::/32", "0.0.0.0/0", "::/0", "1.2.3.4/33"} {
		f.Add(uint8(0), s)
		f.Add(uint8(1), s)
	}
	f.Fuzz(func(t *testing.T, kind uint8, s string) {
		k := SubjectHost
		if kind%2 == 1 {
			k = SubjectPrefix
		}
		p, err := Subject{k, s}.Prefix()
		if err != nil {
			return
		}
		if !p.IsValid() || p != p.Masked() || p.Addr().Is4In6() {
			t.Fatalf("Prefix(%s %q) = %v: not a valid, masked, unmapped prefix", k, s, p)
		}
		if k == SubjectHost && p.Bits() != p.Addr().BitLen() {
			t.Fatalf("host %q became %v", s, p)
		}
		if k == SubjectPrefix {
			in := netip.MustParsePrefix(s)
			claimed := in.Bits()
			if in.Addr().Is4In6() {
				claimed -= 96
			}
			if p.Bits() != claimed || !p.Contains(in.Addr().Unmap()) {
				t.Fatalf("Prefix(%q) = %v, want the same range /%d", s, p, claimed)
			}
		}
	})
}
