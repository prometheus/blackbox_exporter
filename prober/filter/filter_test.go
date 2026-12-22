// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package filter

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"regexp"
	"testing"
)

func prefixes(ss ...string) []netip.Prefix {
	ps := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		ps = append(ps, netip.MustParsePrefix(s))
	}
	return ps
}

func TestRulesDial(t *testing.T) {
	tests := []struct {
		name    string
		filter  Rules
		addr    string
		allowed bool
	}{
		{name: "no lists", filter: Rules{}, addr: "127.0.0.1", allowed: true},
		{name: "no lists, unspecified", filter: Rules{}, addr: "0.0.0.0", allowed: true},
		{name: "host lists only", filter: Rules{DenyHosts: patterns(`.*`)}, addr: "0.0.0.0", allowed: true},
		{name: "deny match", filter: Rules{DenyCIDRs: prefixes("127.0.0.0/8")}, addr: "127.0.0.1", allowed: false},
		{name: "deny no match", filter: Rules{DenyCIDRs: prefixes("127.0.0.0/8")}, addr: "192.0.2.1", allowed: true},
		{name: "second deny entry", filter: Rules{DenyCIDRs: prefixes("10.0.0.0/8", "127.0.0.0/8")}, addr: "127.0.0.1", allowed: false},
		{name: "allow match", filter: Rules{AllowCIDRs: prefixes("192.0.2.0/24")}, addr: "192.0.2.1", allowed: true},
		{name: "allow no match", filter: Rules{AllowCIDRs: prefixes("192.0.2.0/24")}, addr: "198.51.100.1", allowed: false},
		{name: "second allow entry", filter: Rules{AllowCIDRs: prefixes("192.0.2.0/24", "198.51.100.0/24")}, addr: "198.51.100.1", allowed: true},
		{name: "allow range, deny host", filter: Rules{AllowCIDRs: prefixes("10.0.0.0/8"), DenyCIDRs: prefixes("10.0.0.5/32")}, addr: "10.0.0.5", allowed: false},
		{name: "allow range, other host", filter: Rules{AllowCIDRs: prefixes("10.0.0.0/8"), DenyCIDRs: prefixes("10.0.0.5/32")}, addr: "10.0.0.6", allowed: true},
		{name: "deny wins over equal allow", filter: Rules{AllowCIDRs: prefixes("10.0.0.0/8"), DenyCIDRs: prefixes("10.0.0.0/8")}, addr: "10.1.1.1", allowed: false},
		{name: "allow inside deny stays denied", filter: Rules{AllowCIDRs: prefixes("10.1.2.0/24"), DenyCIDRs: prefixes("10.0.0.0/8")}, addr: "10.1.2.3", allowed: false},
		{name: "ipv6 deny", filter: Rules{DenyCIDRs: prefixes("::1/128")}, addr: "::1", allowed: false},
		{name: "ipv6 allow no match", filter: Rules{AllowCIDRs: prefixes("2001:db8::/32")}, addr: "2001:db9::1", allowed: false},
		{name: "ipv4-mapped ipv6 matches ipv4 deny", filter: Rules{DenyCIDRs: prefixes("127.0.0.0/8")}, addr: "::ffff:127.0.0.1", allowed: false},
		{name: "ipv4-mapped ipv6 matches ipv4 allow", filter: Rules{AllowCIDRs: prefixes("192.0.2.0/24")}, addr: "::ffff:192.0.2.1", allowed: true},
		{name: "zoned ipv6 matches deny", filter: Rules{DenyCIDRs: prefixes("::1/128")}, addr: "::1%lo0", allowed: false},
		{name: "zoned link-local matches deny", filter: Rules{DenyCIDRs: prefixes("fe80::/10")}, addr: "fe80::1%en0", allowed: false},
		{name: "zoned ipv6 matches allow", filter: Rules{AllowCIDRs: prefixes("fe80::/10")}, addr: "fe80::1%en0", allowed: true},
		{name: "ipv4-mapped deny matches ipv4", filter: Rules{DenyCIDRs: prefixes("::ffff:127.0.0.0/104")}, addr: "127.0.0.1", allowed: false},
		{name: "ipv4-mapped deny matches ipv4-mapped", filter: Rules{DenyCIDRs: prefixes("::ffff:127.0.0.0/104")}, addr: "::ffff:127.0.0.1", allowed: false},
		{name: "ipv4-mapped allow matches ipv4", filter: Rules{AllowCIDRs: prefixes("::ffff:192.0.2.0/120")}, addr: "192.0.2.1", allowed: true},
		{name: "ipv4-mapped allow no match", filter: Rules{AllowCIDRs: prefixes("::ffff:192.0.2.0/120")}, addr: "198.51.100.1", allowed: false},
		{name: "unspecified ipv4 with deny only", filter: Rules{DenyCIDRs: prefixes("127.0.0.0/8")}, addr: "0.0.0.0", allowed: false},
		{name: "unspecified ipv4 inside allow", filter: Rules{AllowCIDRs: prefixes("0.0.0.0/0")}, addr: "0.0.0.0", allowed: false},
		{name: "unspecified ipv6 inside allow", filter: Rules{AllowCIDRs: prefixes("::/0")}, addr: "::", allowed: false},
		{name: "unspecified ipv4-mapped", filter: Rules{DenyCIDRs: prefixes("::1/128")}, addr: "::ffff:0.0.0.0", allowed: false},
		{name: "invalid deny prefix", filter: Rules{DenyCIDRs: []netip.Prefix{{}}}, addr: "192.0.2.1", allowed: false},
		{name: "invalid allow prefix", filter: Rules{AllowCIDRs: []netip.Prefix{{}}}, addr: "192.0.2.1", allowed: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.filter.Dial(context.Background(), netip.AddrPortFrom(netip.MustParseAddr(tc.addr), 80))
			if tc.allowed && err != nil {
				t.Fatalf("expected %s to be allowed, got %v", tc.addr, err)
			}
			if !tc.allowed && err == nil {
				t.Fatalf("expected %s to be rejected", tc.addr)
			}
		})
	}
}

func TestRulesDialInvalidAddr(t *testing.T) {
	if err := (Rules{DenyCIDRs: prefixes("10.0.0.0/8")}).Dial(context.Background(), netip.AddrPort{}); err == nil {
		t.Fatal("expected an invalid address to be rejected")
	}
}

func patterns(ss ...string) []*regexp.Regexp {
	rs := make([]*regexp.Regexp, 0, len(ss))
	for _, s := range ss {
		rs = append(rs, regexp.MustCompile("^(?i:"+s+")$"))
	}
	return rs
}

func TestRulesTarget(t *testing.T) {
	tests := []struct {
		name    string
		filter  Rules
		host    string
		allowed bool
	}{
		{name: "no lists", filter: Rules{}, host: "example.com", allowed: true},
		{name: "cidr lists only", filter: Rules{DenyCIDRs: prefixes("0.0.0.0/0")}, host: "example.com", allowed: true},
		{name: "deny match", filter: Rules{DenyHosts: patterns(`example\.com`)}, host: "example.com", allowed: false},
		{name: "deny case", filter: Rules{DenyHosts: patterns(`example\.com`)}, host: "EXAMPLE.com", allowed: false},
		{name: "deny trailing dot", filter: Rules{DenyHosts: patterns(`example\.com`)}, host: "example.com.", allowed: false},
		{name: "deny no match", filter: Rules{DenyHosts: patterns(`example\.com`)}, host: "example.net", allowed: true},
		{name: "deny regexp", filter: Rules{DenyHosts: patterns(`.*\.internal`)}, host: "db.internal", allowed: false},
		{name: "second deny entry", filter: Rules{DenyHosts: patterns(`example\.net`, `example\.com`)}, host: "example.com", allowed: false},
		{name: "allow match", filter: Rules{AllowHosts: patterns(`.*\.example\.com`)}, host: "a.example.com", allowed: true},
		{name: "allow suffix only", filter: Rules{AllowHosts: patterns(`example\.com`)}, host: "example.com.evil.net", allowed: false},
		{name: "allow no match", filter: Rules{AllowHosts: patterns(`example\.com`)}, host: "example.net", allowed: false},
		{name: "second allow entry", filter: Rules{AllowHosts: patterns(`example\.net`, `example\.com`)}, host: "example.com", allowed: true},
		{name: "allow empty host", filter: Rules{AllowHosts: patterns(`example\.com`)}, host: "", allowed: false},
		{name: "deny wins", filter: Rules{AllowHosts: patterns(`.*`), DenyHosts: patterns(`example\.com`)}, host: "example.com", allowed: false},
		{name: "ip literal", filter: Rules{DenyHosts: patterns(`127\.0\.0\.1`)}, host: "127.0.0.1", allowed: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.filter.Target(context.Background(), tc.host)
			if tc.allowed && err != nil {
				t.Fatalf("expected %q to be allowed, got %v", tc.host, err)
			}
			if !tc.allowed && err == nil {
				t.Fatalf("expected %q to be rejected", tc.host)
			}
		})
	}
}

type ctxKey struct{}

var errDenied = errors.New("denied")

// ctxFilter records whether Dial got the probe context, and rejects every dial.
type ctxFilter struct{ got *bool }

func (ctxFilter) Target(context.Context, string) error { return nil }

func (f ctxFilter) Dial(ctx context.Context, _ netip.AddrPort) error {
	*f.got = ctx.Value(ctxKey{}) != nil
	return errDenied
}

func TestDialer(t *testing.T) {
	// Without a filter the dialer must match the plain net.Dialer the probers used before.
	if Dialer(context.Background(), nil).ControlContext != nil {
		t.Fatal("Dialer added a dial hook for a nil filter")
	}
	var got bool
	probeCtx := context.WithValue(context.Background(), ctxKey{}, true)
	// OAuth2 token fetches dial with a context.Background, which has no probe values.
	_, err := Dialer(probeCtx, ctxFilter{got: &got}).DialContext(context.Background(), "tcp", "127.0.0.1:1")
	if _, ok := errors.AsType[*net.OpError](err); !ok {
		t.Fatalf("dial error = %v, want a *net.OpError from the filter", err)
	}
	// A refused connect is also a *net.OpError, so check that the filter error caused it.
	if !errors.Is(err, errDenied) {
		t.Fatalf("dial error = %v, want the filter error", err)
	}
	if !got {
		t.Fatal("Dial did not get the probe context")
	}

	got = false
	if err := Dialer(probeCtx, ctxFilter{got: &got}).ControlContext(probeCtx, "tcp", "not-an-address", nil); err == nil {
		t.Fatal("dial hook accepted an address it cannot parse")
	}
	if got {
		t.Fatal("dial hook ran the filter on an address it cannot parse")
	}
}
