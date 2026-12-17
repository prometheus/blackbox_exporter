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

// Package filter defines checks that reject a probe target, or a connection
// a probe opens, before the prober uses it.
package filter

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"syscall"
)

// Filter rejects a probe target or a connection before the probe uses it.
// A method returns nil to allow, and an error to reject.
// Only Dial sees resolved addresses, so rely on it for security.
type Filter interface {
	// Target gets the host name or IP address the prober resolves.
	Target(ctx context.Context, host string) error
	// Dial gets the resolved address of each connection. ICMP addresses have port 0.
	Dial(ctx context.Context, addr netip.AddrPort) error
}

// Rules rejects a host or address that matches a deny list, or misses a non-empty allow list.
// IPv4-mapped addresses match IPv4 prefixes. NAT64 and 6to4 addresses do not.
// With a CIDR list set, 0.0.0.0 and :: are rejected.
// Host patterns must be anchored, because Target uses MatchString. Host lists are not a security boundary.
type Rules struct {
	AllowCIDRs []netip.Prefix
	DenyCIDRs  []netip.Prefix
	AllowHosts []*regexp.Regexp
	DenyHosts  []*regexp.Regexp
}

// Target implements Filter.
func (r Rules) Target(_ context.Context, host string) error {
	if len(r.DenyHosts) == 0 && len(r.AllowHosts) == 0 {
		return nil
	}

	// example.com. resolves like example.com, so drop the dot to avoid a deny bypass.
	host = strings.TrimSuffix(host, ".")
	for _, re := range r.DenyHosts {
		if re.MatchString(host) {
			return fmt.Errorf("host %q matches denied pattern %q", host, re)
		}
	}
	if len(r.AllowHosts) == 0 {
		return nil
	}

	for _, re := range r.AllowHosts {
		if re.MatchString(host) {
			return nil
		}
	}
	return fmt.Errorf("host %q matches no allowed pattern", host)
}

// Dial implements Filter.
func (r Rules) Dial(_ context.Context, addrPort netip.AddrPort) error {
	if len(r.AllowCIDRs) == 0 && len(r.DenyCIDRs) == 0 {
		return nil
	}
	// Prefix.Contains never matches a zoned address, so drop the zone to avoid a deny bypass.
	addr := addrPort.Addr().Unmap().WithZone("")
	if !addr.IsValid() {
		return errors.New("invalid address")
	}
	// A connect to 0.0.0.0 or :: reaches the local host, which a loopback deny does not match.
	if addr.IsUnspecified() {
		return fmt.Errorf("address %s is unspecified", addr)
	}
	for _, p := range r.DenyCIDRs {
		// An invalid prefix matches nothing, so fail closed instead of skipping a deny.
		if !p.IsValid() {
			return errors.New("invalid denied range")
		}
		if contains(p, addr) {
			return fmt.Errorf("address %s is in denied range %s", addr, p)
		}
	}
	if len(r.AllowCIDRs) == 0 {
		return nil
	}
	for _, p := range r.AllowCIDRs {
		if contains(p, addr) {
			return nil
		}
	}
	return fmt.Errorf("address %s is not in an allowed range", addr)
}

// contains matches IPv4-mapped prefixes as IPv4, because addr is already unmapped.
func contains(p netip.Prefix, addr netip.Addr) bool {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Contains(addr)
}

// Dialer returns a plain dialer for a nil f, so probes without a filter dial as before.
// Otherwise each connect runs f.Dial with ctx, the probe context, and fails on a rejection.
func Dialer(ctx context.Context, f Filter) *net.Dialer {
	d := &net.Dialer{}
	if f == nil {
		return d
	}
	// OAuth2 token fetches dial with context.Background, so f gets the probe context.
	d.ControlContext = func(_ context.Context, _, address string, _ syscall.RawConn) error {
		addr, err := netip.ParseAddrPort(address)
		if err != nil {
			return fmt.Errorf("parse dial address: %w", err)
		}
		if err := f.Dial(ctx, addr); err != nil {
			return fmt.Errorf("rejected by filter: %w", err)
		}
		return nil
	}
	return d
}
