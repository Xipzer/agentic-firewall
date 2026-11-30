package config

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }

// Discovered lists subjects that must never be blocked, found on this machine:
// its own addresses, default gateways, DNS resolvers and everyone logged in
// over SSH (so an operator cannot lock themselves out).
type Discovered struct {
	Self      []netip.Prefix
	Gateways  []netip.Prefix
	Resolvers []netip.Prefix
	Admin     []netip.Prefix
	OnLink    []netip.Prefix
}

func (d Discovered) All() []netip.Prefix {
	var out []netip.Prefix
	for _, l := range [][]netip.Prefix{d.Self, d.Gateways, d.Resolvers, d.Admin} {
		out = append(out, l...)
	}
	return out
}

func host(a netip.Addr) netip.Prefix { a = a.Unmap(); return netip.PrefixFrom(a, a.BitLen()) }

func Discover() Discovered {
	var d Discovered
	ifaces, _ := net.Interfaces()
	for _, ifc := range ifaces {
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipn.IP)
			if !ok {
				continue
			}
			ones, _ := ipn.Mask.Size()
			d.Self = append(d.Self, host(ip))
			if !ip.IsLoopback() {
				d.OnLink = append(d.OnLink, netip.PrefixFrom(ip.Unmap(), ones).Masked())
			}
		}
	}
	d.Gateways = append(readRoute4("/proc/net/route"), readRoute6("/proc/net/ipv6_route")...)
	for _, f := range []string{"/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"} {
		d.Resolvers = append(d.Resolvers, readResolvers(f)...)
	}
	d.Admin = sshAdmins("/proc")
	return d
}

// sshAdmins finds the addresses of everyone logged in over SSH right now.
// The daemon's own environment has no SSH variables under systemd, and sudo
// drops them, so every process's environment is read instead. Only a session
// that has logged in carries SSH_CONNECTION, so someone still guessing
// passwords is never protected, and a session counts only while its
// connection is still established (a tmux left behind keeps the variable).
func sshAdmins(proc string) []netip.Prefix {
	live := map[[2]netip.AddrPort]bool{}
	for _, f := range []string{"net/tcp", "net/tcp6"} {
		b, err := os.ReadFile(filepath.Join(proc, f))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			fs := strings.Fields(line)
			if len(fs) < 4 || fs[3] != "01" { // 01 is ESTABLISHED
				continue
			}
			l, ok1 := procAddr(fs[1])
			r, ok2 := procAddr(fs[2])
			if ok1 && ok2 {
				live[[2]netip.AddrPort{l, r}] = true
			}
		}
	}
	var out []netip.Prefix
	seen := map[netip.Addr]bool{}
	ents, _ := os.ReadDir(proc)
	for _, e := range ents {
		if strings.Trim(e.Name(), "0123456789") != "" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(proc, e.Name(), "environ"))
		if err != nil {
			continue
		}
		for _, kv := range strings.Split(string(b), "\x00") {
			v, ok := strings.CutPrefix(kv, "SSH_CONNECTION=")
			f := strings.Fields(v)
			if !ok || len(f) != 4 {
				continue
			}
			c, err1 := netip.ParseAddrPort(net.JoinHostPort(f[0], f[1]))
			sv, err2 := netip.ParseAddrPort(net.JoinHostPort(f[2], f[3]))
			if err1 != nil || err2 != nil {
				continue
			}
			c, sv = netip.AddrPortFrom(c.Addr().Unmap(), c.Port()), netip.AddrPortFrom(sv.Addr().Unmap(), sv.Port())
			if live[[2]netip.AddrPort{sv, c}] && !seen[c.Addr()] {
				seen[c.Addr()] = true
				out = append(out, host(c.Addr()))
			}
		}
	}
	return out
}

// procAddr parses an address from /proc/net/tcp{,6}: hex 32-bit words in
// the host's (little-endian) byte order, then a colon and a hex port.
func procAddr(s string) (netip.AddrPort, bool) {
	h, p, ok := strings.Cut(s, ":")
	b, err := hex.DecodeString(h)
	if !ok || err != nil || len(b) != 4 && len(b) != 16 || len(p) != 4 {
		return netip.AddrPort{}, false
	}
	for i := 0; i < len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	port, err := hex.DecodeString(p)
	if err != nil {
		return netip.AddrPort{}, false
	}
	a, _ := netip.AddrFromSlice(b)
	return netip.AddrPortFrom(a.Unmap(), uint16(port[0])<<8|uint16(port[1])), true
}

func readRoute4(path string) []netip.Prefix {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []netip.Prefix
	s := bufio.NewScanner(f)
	for s.Scan() {
		fs := strings.Fields(s.Text())
		if len(fs) < 3 || fs[1] != "00000000" || fs[2] == "00000000" {
			continue
		}
		b, err := hex.DecodeString(fs[2])
		if err != nil || len(b) != 4 {
			continue
		}
		out = append(out, host(netip.AddrFrom4([4]byte{b[3], b[2], b[1], b[0]})))
	}
	return out
}

func readRoute6(path string) []netip.Prefix {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []netip.Prefix
	s := bufio.NewScanner(f)
	for s.Scan() {
		fs := strings.Fields(s.Text())
		if len(fs) < 5 || fs[1] != "00" || strings.Trim(fs[4], "0") == "" {
			continue
		}
		b, err := hex.DecodeString(fs[4])
		if err != nil || len(b) != 16 {
			continue
		}
		out = append(out, host(netip.AddrFrom16([16]byte(b))))
	}
	return out
}

func readResolvers(path string) []netip.Prefix {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, line := range strings.Split(string(b), "\n") {
		fs := strings.Fields(line)
		if len(fs) >= 2 && fs[0] == "nameserver" {
			if a, err := netip.ParseAddr(strings.SplitN(fs[1], "%", 2)[0]); err == nil {
				out = append(out, host(a))
			}
		}
	}
	return out
}
