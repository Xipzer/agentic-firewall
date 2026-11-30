package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Under systemd or sudo the daemon's own environment has no SSH variables,
// so the person administering the machine is found from the SSH sessions
// logged in right now. A connection that has not logged in (someone still
// guessing passwords) and a session whose connection has gone are not.
func TestAdminIsFoundFromLiveSSHSessions(t *testing.T) {
	proc := t.TempDir()
	write := func(name, body string) {
		p := filepath.Join(proc, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const head = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	write("net/tcp", head+
		// 192.168.1.2:22 <- 192.168.1.10:50000, established: a logged-in admin
		"   0: 0201A8C0:0016 0A01A8C0:C350 01 00000000:00000000 00:00000000 00000000     0        0 1 1 0000000000000000 20 4 30 10 -1\n"+
		// 192.168.1.2:22 <- 103.77.1.9:40000, established but never logged in
		"   1: 0201A8C0:0016 09014D67:9C40 01 00000000:00000000 00:00000000 00000000     0        0 2 1 0000000000000000 20 4 30 10 -1\n"+
		// 192.168.1.2:22 <- 192.168.1.11:50001, closing (TIME_WAIT)
		"   2: 0201A8C0:0016 0B01A8C0:C351 06 00000000:00000000 00:00000000 00000000     0        0 3 1 0000000000000000 20 4 30 10 -1\n")
	write("net/tcp6", head+
		// [2001:db8::2]:22 <- [2001:db8::10]:50002, established
		"   0: B80D0120000000000000000002000000:0016 B80D0120000000000000000010000000:C352 01 00000000:00000000 00:00000000 00000000     0        0 4 1 0000000000000000 20 4 30 10 -1\n"+
		// IPv4 client on a dual-stack socket: [::ffff:192.168.1.2]:22 <- [::ffff:192.168.1.12]:50003
		"   1: 0000000000000000FFFF00000201A8C0:0016 0000000000000000FFFF00000C01A8C0:C353 01 00000000:00000000 00:00000000 00000000     0        0 5 1 0000000000000000 20 4 30 10 -1\n")
	env := func(pid, conn string) {
		write(pid+"/environ", "HOME=/root\x00SSH_CONNECTION="+conn+"\x00TERM=xterm\x00")
	}
	env("100", "192.168.1.10 50000 192.168.1.2 22")
	env("101", "192.168.1.10 50000 192.168.1.2 22") // a second process in the same session
	env("102", "192.168.1.11 50001 192.168.1.2 22") // its connection is closing
	env("103", "192.168.1.13 50009 192.168.1.2 22") // left behind in tmux after the connection went
	env("104", "2001:db8::10 50002 2001:db8::2 22")
	env("105", "192.168.1.12 50003 192.168.1.2 22")
	write("106/environ", "HOME=/root\x00")
	write("self/environ", "SSH_CONNECTION=10.9.9.9 1 192.168.1.2 22\x00") // not a pid directory

	got := sshAdmins(proc)
	var s []string
	for _, p := range got {
		s = append(s, p.String())
	}
	slices.Sort(s)
	want := []string{"192.168.1.10/32", "192.168.1.12/32", "2001:db8::10/128"}
	if !slices.Equal(s, want) {
		t.Fatalf("admins %v, want %v", s, want)
	}
	if a := sshAdmins(filepath.Join(proc, "missing")); len(a) != 0 {
		t.Fatalf("no /proc must find nobody: %v", a)
	}
	for _, p := range got {
		if p.Addr() == netip.MustParseAddr("103.77.1.9") {
			t.Fatal("a connection that never logged in was protected")
		}
	}
}
