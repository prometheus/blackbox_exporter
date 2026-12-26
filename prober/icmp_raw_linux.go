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

package prober

import (
	"context"
	"errors"
	"fmt"
	"net"
)

var (
	errNoTarget      = errors.New("no target address")
	errNotPacketConn = errors.New("not a packet connection")
)

// dialRawICMP opens a raw ICMP socket bound to src and connected to dst.
// Linux still accepts an explicit destination on such a socket, which the
// packages ipv4 and ipv6 use to send with control messages.
func dialRawICMP(ctx context.Context, network string, src net.IP, dst *net.IPAddr) (net.PacketConn, error) {
	if dst == nil {
		return nil, errNoTarget
	}
	d := net.Dialer{LocalAddr: &net.IPAddr{IP: src}}
	c, err := d.DialContext(ctx, network, dst.String())
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", network, err)
	}
	pc, ok := c.(net.PacketConn)
	if !ok {
		return nil, errors.Join(fmt.Errorf("dial %s: %T: %w", network, c, errNotPacketConn), c.Close())
	}
	return pc, nil
}
