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
	"log/slog"
	"net"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// icmpPacketConn is the part of icmp.PacketConn that the prober uses.
type icmpPacketConn interface {
	IPv4PacketConn() *ipv4.PacketConn
	IPv6PacketConn() *ipv6.PacketConn
	WriteTo(b []byte, dst net.Addr) (int, error)
	SetReadDeadline(t time.Time) error
	Close() error
}

// rawICMPConn is a raw ICMP socket. It is what icmp.ListenPacket returns for
// "ip4:icmp" and "ip6:ipv6-icmp", but gives access to the socket so that it
// can be connected to the target.
type rawICMPConn struct {
	net.PacketConn
	p4 *ipv4.PacketConn
	p6 *ipv6.PacketConn
}

func (c *rawICMPConn) IPv4PacketConn() *ipv4.PacketConn { return c.p4 }
func (c *rawICMPConn) IPv6PacketConn() *ipv6.PacketConn { return c.p6 }

// listenRawICMP opens a raw ICMP socket for a probe of dst.
func listenRawICMP(network, address string, dst *net.IPAddr, logger *slog.Logger) (*rawICMPConn, error) {
	c, err := net.ListenPacket(network, address)
	if err != nil {
		return nil, err
	}
	connectRawICMP(c, dst, logger)
	if dst.IP.To4() != nil {
		return &rawICMPConn{PacketConn: c, p4: ipv4.NewPacketConn(c)}, nil
	}
	return &rawICMPConn{PacketConn: c, p6: ipv6.NewPacketConn(c)}, nil
}

// connectRawICMP connects a raw ICMP socket to dst where that is supported.
//
// The kernel gives a copy of every ICMP packet to every raw ICMP socket that
// is not connected. With one socket per probe, each probe then reads and
// drops the replies to all other probes, and the cost grows with the square
// of the number of probes in flight. A connected socket only gets packets
// from its target. The prober drops packets from any other address anyway,
// so the result of a probe does not change.
//
// A failure is not an error for the probe: the socket works as before.
func connectRawICMP(c net.PacketConn, dst *net.IPAddr, logger *slog.Logger) {
	if err := connectRaw(c, dst); err != nil {
		logger.Debug("Unable to connect raw socket to the target, it will receive all ICMP packets", "err", err)
	}
}
