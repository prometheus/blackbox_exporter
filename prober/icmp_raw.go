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
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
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
// "ip4:icmp" and "ip6:ipv6-icmp", but the socket can be connected to the
// target.
type rawICMPConn struct {
	net.PacketConn

	// connected is the socket as a writer, if it is connected to the target.
	connected io.Writer
	p4        *ipv4.PacketConn
	p6        *ipv6.PacketConn
}

func (c *rawICMPConn) IPv4PacketConn() *ipv4.PacketConn { return c.p4 }
func (c *rawICMPConn) IPv6PacketConn() *ipv6.PacketConn { return c.p6 }

// WriteTo sends b to dst. On a connected socket dst is the address the socket
// is connected to, and the net package does not accept an address there.
func (c *rawICMPConn) WriteTo(b []byte, dst net.Addr) (int, error) {
	if c.connected != nil {
		return c.connected.Write(b)
	}
	return c.PacketConn.WriteTo(b, dst)
}

// listenRawICMP opens a raw ICMP socket for a probe of dst. The network is
// "ip4:icmp" or "ip6:ipv6-icmp".
func listenRawICMP(ctx context.Context, network string, src net.IP, dst *net.IPAddr, logger *slog.Logger) (*rawICMPConn, error) {
	c, connected, err := openRawICMP(ctx, network, src, dst, logger)
	if err != nil {
		return nil, err
	}
	conn := &rawICMPConn{PacketConn: c}
	if connected {
		conn.connected, _ = c.(io.Writer)
	}
	if strings.HasPrefix(network, "ip4") {
		conn.p4 = ipv4.NewPacketConn(c)
	} else {
		conn.p6 = ipv6.NewPacketConn(c)
	}
	return conn, nil
}

// openRawICMP opens a raw ICMP socket bound to src, connected to dst where
// that is supported. It reports whether the socket is connected.
//
// The kernel gives a copy of every ICMP packet to every raw ICMP socket that
// is not connected. With one socket per probe, each probe then reads and
// drops the replies to all other probes, and the cost grows with the square
// of the number of probes in flight. A connected socket only gets packets
// from its target. The prober drops packets from any other address anyway,
// so the result of a probe does not change. A connected socket also gets the
// ICMP errors about requests to its target, such as destination unreachable,
// as read errors, or as a write error (see writeRawIPv4). The prober logs
// those and keeps waiting for the reply.
//
// If the socket cannot be connected, for example because there is no route
// to dst, it is opened as before.
func openRawICMP(ctx context.Context, network string, src net.IP, dst *net.IPAddr, logger *slog.Logger) (net.PacketConn, bool, error) {
	c, err := dialRawICMP(ctx, network, src, dst)
	if err == nil {
		return c, true, nil
	}
	logger.Debug("Unable to connect raw socket to the target, it will receive all ICMP packets", "err", err)

	var lc net.ListenConfig
	c, err = lc.ListenPacket(ctx, network, src.String())
	if err != nil {
		return nil, false, fmt.Errorf("listen %s: %w", network, err)
	}
	return c, false, nil
}

// writeRawIPv4 sends one packet with the IPv4 header h and the payload b.
//
// On a connected socket the kernel may refuse to send, and return an ICMP
// error that arrived since the socket was opened. That error is about the
// request of another probe of the same target, as this one has not been sent
// yet. Returning it clears it, so writeRawIPv4 tries once more, and returns it
// as icmpErr if the packet is then sent. Only sockets that take the IP header
// from the caller are affected.
func writeRawIPv4(c *ipv4.RawConn, h *ipv4.Header, b []byte, connected bool) (icmpErr, err error) {
	err = c.WriteTo(h, b, nil)
	if err == nil || !connected {
		return nil, err
	}
	icmpErr = err
	if err = c.WriteTo(h, b, nil); err != nil {
		return nil, err
	}
	return icmpErr, nil
}
