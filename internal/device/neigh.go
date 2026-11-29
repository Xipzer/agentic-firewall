package device

import (
	"bufio"
	"bytes"
	"context"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"
)

// ReadNeighbours reads the kernel's neighbour table: IPv4 from /proc, IPv6
// from `ip` when it is installed. It only reads; it never probes the network.
// Missing sources give a shorter list, never an error: without hardware
// addresses afw still flags devices, it just cannot hold them.
func ReadNeighbours() []Neighbour {
	var out []Neighbour
	if b, err := os.ReadFile("/proc/net/arp"); err == nil {
		out = append(out, parseARP(b)...)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if b, err := exec.CommandContext(ctx, "ip", "-6", "neigh", "show").Output(); err == nil {
		out = append(out, parseIPNeigh(b)...)
	}
	return out
}

func parseARP(b []byte) []Neighbour {
	var out []Neighbour
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 4 {
			continue
		}
		a, err := netip.ParseAddr(f[0])
		if err != nil || f[2] == "0x0" {
			continue
		}
		out = append(out, Neighbour{Addr: a, MAC: f[3]})
	}
	return out
}

func parseIPNeigh(b []byte) []Neighbour {
	var out []Neighbour
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 4 || f[len(f)-1] == "FAILED" || f[len(f)-1] == "INCOMPLETE" {
			continue
		}
		a, err := netip.ParseAddr(f[0])
		if err != nil {
			continue
		}
		for i := 1; i+1 < len(f); i++ {
			if f[i] == "lladdr" {
				out = append(out, Neighbour{Addr: a, MAC: f[i+1]})
				break
			}
		}
	}
	return out
}
