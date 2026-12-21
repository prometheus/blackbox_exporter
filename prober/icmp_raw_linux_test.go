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
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/promslog"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"github.com/prometheus/blackbox_exporter/config"
)

// IP protocol numbers, for icmp.ParseMessage.
const (
	protocolICMP   = 1
	protocolICMPv6 = 58
)

// An address that no socket can be connected to without SO_BROADCAST.
const unconnectable = "255.255.255.255"

// rawICMPOrSkip skips the test where raw sockets are not allowed. To run it
// without root: unshare -Urn sh -c 'ip link set lo up && go test ./prober/ -run RawICMP'
func rawICMPOrSkip(tb testing.TB) {
	tb.Helper()
	var lc net.ListenConfig
	c, err := lc.ListenPacket(context.Background(), "ip4:icmp", "127.0.0.1")
	if errors.Is(err, os.ErrPermission) {
		tb.Skip("raw sockets are not permitted")
	}
	if err != nil {
		tb.Fatal(err)
	}
	c.Close()
}

// icmpFamily is what differs between the two IP versions in these tests.
type icmpFamily struct {
	network  string
	any      net.IP
	protocol int
	request  icmp.Type
	reply    icmp.Type
}

var (
	familyV4 = icmpFamily{"ip4:icmp", net.IPv4zero, protocolICMP, ipv4.ICMPTypeEcho, ipv4.ICMPTypeEchoReply}
	familyV6 = icmpFamily{"ip6:ipv6-icmp", net.IPv6unspecified, protocolICMPv6, ipv6.ICMPTypeEchoRequest, ipv6.ICMPTypeEchoReply}
)

func (f icmpFamily) echo(tb testing.TB, id int) []byte {
	tb.Helper()
	b, err := (&icmp.Message{Type: f.request, Body: &icmp.Echo{ID: id, Seq: 1}}).Marshal(nil)
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

// readFrom reads one packet from a socket of this family.
func (f icmpFamily) readFrom(c icmpPacketConn, b []byte) (int, net.Addr, error) {
	if p := c.IPv4PacketConn(); p != nil {
		n, _, peer, err := p.ReadFrom(b)
		return n, peer, err
	}
	n, _, peer, err := c.IPv6PacketConn().ReadFrom(b)
	return n, peer, err
}

func ipAddr(s string) *net.IPAddr {
	if s == "" {
		return nil
	}
	return &net.IPAddr{IP: net.ParseIP(s)}
}

func TestListenRawICMP(t *testing.T) {
	rawICMPOrSkip(t)
	logger := promslog.NewNopLogger()

	tests := []struct {
		description       string
		family            icmpFamily
		network           string // empty: that of the family
		dst               string
		cancelled         bool
		expectedConnected bool
		expectedErr       bool
	}{
		{description: "positive: IPv4 target", family: familyV4, dst: "127.0.0.2", expectedConnected: true},
		{description: "positive: IPv6 target", family: familyV6, dst: "::1", expectedConnected: true},
		{description: "boundary: IPv4 target that cannot be connected to, socket opened as before", family: familyV4, dst: unconnectable},
		{description: "corner: no target address, socket opened as before", family: familyV4, dst: ""},
		{description: "corner: IPv6 target on an IPv4 socket, socket opened as before", family: familyV4, dst: "::1"},
		{description: "corner: context cancelled, socket opened as before", family: familyV4, dst: "127.0.0.2", cancelled: true},
		{description: "negative: unknown protocol", family: familyV4, network: "ip4:no-such-protocol", dst: "127.0.0.2", expectedErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.cancelled {
				cancel()
			}
			network := tc.network
			if network == "" {
				network = tc.family.network
			}
			c, err := listenRawICMP(ctx, network, tc.family.any, ipAddr(tc.dst), logger)
			if (err != nil) != tc.expectedErr {
				t.Fatalf("error = %v, expected an error: %v", err, tc.expectedErr)
			}
			if tc.expectedErr {
				return
			}
			defer c.Close()
			if got := c.connected != nil; got != tc.expectedConnected {
				t.Errorf("connected = %v, expected %v", got, tc.expectedConnected)
			}
			if (c.IPv4PacketConn() != nil) != (tc.family.network == familyV4.network) || (c.IPv6PacketConn() != nil) != (tc.family.network == familyV6.network) {
				t.Errorf("wrong packet connection for %s", tc.family.network)
			}
			// A socket that is connected must still send through WriteTo.
			if tc.expectedConnected {
				if _, err := c.WriteTo(tc.family.echo(t, 0x4141), ipAddr(tc.dst)); err != nil {
					t.Errorf("WriteTo: %v", err)
				}
			}
		})
	}
}

// TestRawICMPDelivery checks which echo replies the kernel gives to a raw
// socket: all of them, or only those from the connected address.
//
// There is no IPv6 row for a reply from another address: the loopback
// interface has one IPv6 address only.
func TestRawICMPDelivery(t *testing.T) {
	rawICMPOrSkip(t)
	logger := promslog.NewNopLogger()

	const notConnected = ""
	tests := []struct {
		description string
		family      icmpFamily
		connectTo   string // notConnected: socket as icmp.ListenPacket makes it
		replyFrom   string
		expected    bool // the reply reaches the socket
	}{
		{description: "positive: IPv4, connected, reply from the target", family: familyV4, connectTo: "127.0.0.2", replyFrom: "127.0.0.2", expected: true},
		{description: "positive: IPv6, connected, reply from the target", family: familyV6, connectTo: "::1", replyFrom: "::1", expected: true},
		{description: "negative: IPv4, connected, reply from another address", family: familyV4, connectTo: "127.0.0.2", replyFrom: "127.0.0.3", expected: false},
		{description: "boundary: IPv4, connected, reply from the address before", family: familyV4, connectTo: "127.0.0.2", replyFrom: "127.0.0.1", expected: false},
		{description: "boundary: IPv4, connect failed, reply from any address", family: familyV4, connectTo: unconnectable, replyFrom: "127.0.0.3", expected: true},
		{description: "corner: IPv4, not connected, reply from any address", family: familyV4, connectTo: notConnected, replyFrom: "127.0.0.3", expected: true},
		{description: "corner: IPv6, not connected, reply from any address", family: familyV6, connectTo: notConnected, replyFrom: "::1", expected: true},
	}
	for i, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			var listener icmpPacketConn
			if tc.connectTo == notConnected {
				c, err := icmp.ListenPacket(tc.family.network, tc.family.any.String())
				if err != nil {
					t.Fatal(err)
				}
				listener = c
			} else {
				c, err := listenRawICMP(context.Background(), tc.family.network, tc.family.any, ipAddr(tc.connectTo), logger)
				if err != nil {
					t.Fatal(err)
				}
				listener = c
			}
			defer listener.Close()

			sender, err := icmp.ListenPacket(tc.family.network, tc.family.any.String())
			if err != nil {
				t.Fatal(err)
			}
			defer sender.Close()

			id := 0x4242 + i
			if _, err := sender.WriteTo(tc.family.echo(t, id), ipAddr(tc.replyFrom)); err != nil {
				t.Fatal(err)
			}
			if err := listener.SetReadDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			got := false
			buf := make([]byte, 1500)
			for !got {
				n, peer, err := tc.family.readFrom(listener, buf)
				if err != nil {
					break // deadline: nothing more for this socket
				}
				m, err := icmp.ParseMessage(tc.family.protocol, buf[:n])
				if err != nil || m.Type != tc.family.reply {
					continue
				}
				e, ok := m.Body.(*icmp.Echo)
				got = ok && e.ID == id && peer.String() == tc.replyFrom
			}
			if got != tc.expected {
				t.Errorf("reply delivered = %v, expected %v", got, tc.expected)
			}
		})
	}
}

// TestProbeICMPRawSocket runs whole probes of the loopback addresses. Where
// unprivileged ICMP sockets are allowed, only the dont_fragment rows use a raw
// socket.
func TestProbeICMPRawSocket(t *testing.T) {
	rawICMPOrSkip(t)

	tests := []struct {
		description string
		target      string
		icmp        config.ICMPProbe
		expected    bool
	}{
		{description: "positive: IPv4", target: "127.0.0.1", icmp: config.ICMPProbe{IPProtocol: "ip4"}, expected: true},
		{description: "positive: IPv4, another loopback address", target: "127.0.0.2", icmp: config.ICMPProbe{IPProtocol: "ip4"}, expected: true},
		{description: "positive: IPv4 with dont_fragment", target: "127.0.0.1", icmp: config.ICMPProbe{IPProtocol: "ip4", DontFragment: true}, expected: true},
		{description: "positive: IPv4 with a TTL", target: "127.0.0.1", icmp: config.ICMPProbe{IPProtocol: "ip4", TTL: 5}, expected: true},
		{description: "positive: IPv6", target: "::1", icmp: config.ICMPProbe{IPProtocol: "ip6"}, expected: true},
		{description: "positive: IPv6 with a hop limit", target: "::1", icmp: config.ICMPProbe{IPProtocol: "ip6", TTL: 5}, expected: true},
		{description: "boundary: IPv4 with the largest payload of the loopback MTU", target: "127.0.0.1", icmp: config.ICMPProbe{IPProtocol: "ip4", PayloadSize: 65507}, expected: true},
		{description: "negative: IPv4 target that cannot be connected to and does not answer", target: unconnectable, icmp: config.ICMPProbe{IPProtocol: "ip4"}, expected: false},
		{description: "negative: IPv4 with dont_fragment, target that cannot be connected to", target: unconnectable, icmp: config.ICMPProbe{IPProtocol: "ip4", DontFragment: true}, expected: false},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer cancel()
			got := ProbeICMP(ctx, tc.target, config.Module{ICMP: tc.icmp}, prometheus.NewRegistry(), promslog.NewNopLogger())
			if got != tc.expected {
				t.Errorf("ProbeICMP = %v, expected %v", got, tc.expected)
			}
		})
	}
}

// BenchmarkRawICMPEcho measures one echo round trip on the loopback interface
// while other raw ICMP sockets are open, as the sockets of other probes in
// flight are. Each of those is connected to another address, or not connected.
//
//	unshare -Urn sh -c 'ip link set lo up && go test ./prober/ -run xxx -bench RawICMPEcho'
func BenchmarkRawICMPEcho(b *testing.B) {
	rawICMPOrSkip(b)
	logger := promslog.NewNopLogger()
	ctx := context.Background()
	target, other := ipAddr("127.0.0.2"), ipAddr("127.0.0.9")

	// openOthers opens the sockets of the other probes.
	openOthers := func(b *testing.B, n int, connected bool) {
		b.Helper()
		for range n {
			var c icmpPacketConn
			var err error
			if connected {
				c, err = listenRawICMP(ctx, familyV4.network, familyV4.any, other, logger)
			} else {
				c, err = icmp.ListenPacket(familyV4.network, familyV4.any.String())
			}
			if errors.Is(err, syscall.EMFILE) {
				b.Skipf("the file descriptor limit is below %d", n)
			}
			if err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() { c.Close() })
		}
	}

	for _, open := range []int{0, 100, 1000, 10000} {
		for _, connected := range []bool{false, true} {
			b.Run(fmt.Sprintf("open=%d/connected=%v", open, connected), func(b *testing.B) {
				openOthers(b, open, connected)
				probe, err := listenRawICMP(ctx, familyV4.network, familyV4.any, target, logger)
				if err != nil {
					b.Fatal(err)
				}
				defer probe.Close()
				req := familyV4.echo(b, 0x4343)
				buf := make([]byte, 1500)
				for b.Loop() {
					if _, err := probe.WriteTo(req, target); err != nil {
						b.Fatal(err)
					}
					if _, _, err := familyV4.readFrom(probe, buf); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
