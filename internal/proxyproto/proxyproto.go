// Package proxyproto reads the PROXY protocol v1 header that load
// balancers such as HAProxy prepend, so a trap behind one records the
// real visitor instead of the balancer.
package proxyproto

import (
	"bufio"
	"errors"
	"net/netip"
	"strconv"
	"strings"
)

// ErrNoHeader means the connection did not start with a PROXY line.
var ErrNoHeader = errors.New("no PROXY header")

// Read consumes a "PROXY TCP4 src dst sport dport\r\n" line from r and
// returns the source address and port. It peeks first, so a connection
// without a header loses no bytes.
func Read(r *bufio.Reader) (netip.AddrPort, error) {
	head, err := r.Peek(6)
	if err != nil || string(head) != "PROXY " {
		return netip.AddrPort{}, ErrNoHeader
	}
	line, err := readLine(r, 107) // the v1 maximum
	if err != nil {
		return netip.AddrPort{}, err
	}
	f := strings.Fields(line)
	if len(f) == 2 && f[1] == "UNKNOWN" {
		return netip.AddrPort{}, ErrNoHeader
	}
	if len(f) != 6 || (f[1] != "TCP4" && f[1] != "TCP6") {
		return netip.AddrPort{}, errors.New("malformed PROXY header")
	}
	src, err := netip.ParseAddr(f[2])
	if err != nil {
		return netip.AddrPort{}, err
	}
	if (f[1] == "TCP4") != src.Is4() {
		return netip.AddrPort{}, errors.New("PROXY family does not match the address")
	}
	port, err := strconv.ParseUint(f[4], 10, 16)
	if err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(src, uint16(port)), nil
}

func readLine(r *bufio.Reader, max int) (string, error) {
	var sb strings.Builder
	for sb.Len() < max {
		b, err := r.ReadByte()
		if err != nil {
			return "", err
		}
		if b == '\n' {
			return strings.TrimRight(sb.String(), "\r"), nil
		}
		sb.WriteByte(b)
	}
	return "", errors.New("PROXY header too long")
}
