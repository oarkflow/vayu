package ipfilter

import (
	"fmt"
	"net/netip"
	"strings"
)

// matcher matches a client IP against exact addresses, CIDR prefixes and
// whole-octet dotted prefixes ("10." or "192.168."). It never does raw
// substring/prefix matching, so "10.0.0.1" does not match "10.0.0.100".
type matcher struct {
	addrs    map[netip.Addr]struct{}
	prefixes []netip.Prefix
	dotted   []string
}

func newMatcher(entries []string) (*matcher, error) {
	m := &matcher{addrs: map[netip.Addr]struct{}{}}
	for _, e := range entries {
		e = strings.TrimSpace(e)
		switch {
		case e == "":
			continue
		case strings.Contains(e, "/"):
			p, err := netip.ParsePrefix(e)
			if err != nil {
				return nil, fmt.Errorf("ipfilter: invalid CIDR %q: %w", e, err)
			}
			m.prefixes = append(m.prefixes, netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-bitsAdjust(p)).Masked())
		case strings.HasSuffix(e, "."):
			// Whole-octet prefix such as "10." or "192.168.".
			for _, part := range strings.Split(strings.TrimSuffix(e, "."), ".") {
				if part == "" || len(part) > 3 || strings.Trim(part, "0123456789") != "" {
					return nil, fmt.Errorf("ipfilter: invalid prefix %q", e)
				}
			}
			m.dotted = append(m.dotted, e)
		default:
			a, err := netip.ParseAddr(e)
			if err != nil {
				return nil, fmt.Errorf("ipfilter: invalid address %q: %w", e, err)
			}
			m.addrs[a.Unmap()] = struct{}{}
		}
	}
	return m, nil
}

// bitsAdjust converts the prefix length of an IPv4-mapped IPv6 CIDR
// (::ffff:a.b.c.d/N) into an IPv4 length once the address is unmapped.
func bitsAdjust(p netip.Prefix) int {
	if p.Addr().Is4In6() {
		return 96
	}
	return 0
}

func (m *matcher) match(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false // unparseable client address never matches
	}
	a = a.Unmap().WithZone("")
	if _, ok := m.addrs[a]; ok {
		return true
	}
	for _, p := range m.prefixes {
		if p.Contains(a) {
			return true
		}
	}
	if a.Is4() {
		s := a.String() + "."
		for _, d := range m.dotted {
			if strings.HasPrefix(s, d) {
				return true
			}
		}
	}
	return false
}

func mustMatcher(entries []string) *matcher {
	m, err := newMatcher(entries)
	if err != nil {
		panic(err)
	}
	return m
}
