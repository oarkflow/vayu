package ipfilter

import "testing"

func TestMatcher(t *testing.T) {
	cases := []struct {
		entries []string
		ip      string
		want    bool
	}{
		{[]string{"10.0.0.1"}, "10.0.0.1", true},
		{[]string{"10.0.0.1"}, "10.0.0.100", false}, // old prefix bug
		{[]string{"10.0.0.1"}, "10.0.0.12", false},
		{[]string{"1.2.3.4"}, "1.2.3.45", false},
		{[]string{"10.0.0.0/24"}, "10.0.0.200", true},
		{[]string{"10.0.0.0/24"}, "10.0.1.1", false},
		{[]string{"10."}, "10.9.9.9", true},
		{[]string{"10."}, "100.1.1.1", false}, // whole octets only
		{[]string{"192.168."}, "192.168.5.5", true},
		{[]string{"192.168."}, "192.1680.5.5", false},
		{[]string{"::1"}, "::1", true},
		{[]string{"::1"}, "::2", false},
		{[]string{"127.0.0.1"}, "::ffff:127.0.0.1", true}, // mapped v6
		{[]string{"fe80::/10"}, "fe80::1", true},
		{[]string{"2001:db8::/32"}, "2001:db9::1", false},
		{[]string{"10.0.0.1"}, "", false},
		{[]string{"10.0.0.1"}, "not-an-ip", false},
		{nil, "10.0.0.1", false},
	}
	for _, tc := range cases {
		m, err := newMatcher(tc.entries)
		if err != nil {
			t.Fatalf("%v: %v", tc.entries, err)
		}
		if got := m.match(tc.ip); got != tc.want {
			t.Errorf("match(%v, %q) = %v, want %v", tc.entries, tc.ip, got, tc.want)
		}
	}
}

func TestMatcherRejectsBadEntries(t *testing.T) {
	for _, e := range []string{"10.0.0.256", "10.0.0.0/33", "abc", "10..", ".", "1.2.x."} {
		if _, err := newMatcher([]string{e}); err == nil {
			t.Errorf("entry %q should be rejected", e)
		}
	}
}
