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
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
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

// A socket bound to the loopback address cannot be connected to an address
// that is not on the loopback interface. The connect fails with EINVAL where a
// route leads out of another interface, and with ENETUNREACH where there is no
// route. The broadcast address is not such a target: net.Dialer sets
// SO_BROADCAST, so the connect works wherever there is a default route.
const (
	unconnectableSrc = "127.0.0.1"
	unconnectable    = "192.0.2.1" // TEST-NET-1
)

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
		src               string // empty: any address
		dst               string
		cancelled         bool
		expectedConnected bool
		expectedErr       bool
	}{
		{description: "positive: IPv4 target", family: familyV4, dst: "127.0.0.2", expectedConnected: true},
		{description: "positive: IPv6 target", family: familyV6, dst: "::1", expectedConnected: true},
		{description: "boundary: IPv4 target that cannot be connected to, socket opened as before", family: familyV4, src: unconnectableSrc, dst: unconnectable},
		{description: "boundary: IPv6 link-local target without a zone, socket opened as before", family: familyV6, dst: "fe80::1"},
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
			src := tc.family.any
			if tc.src != "" {
				src = net.ParseIP(tc.src)
			}
			c, err := listenRawICMP(ctx, network, src, ipAddr(tc.dst), logger)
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
		src         string // empty: any address
		connectTo   string // notConnected: socket as icmp.ListenPacket makes it
		replyFrom   string
		expected    bool // the reply reaches the socket
	}{
		{description: "positive: IPv4, connected, reply from the target", family: familyV4, connectTo: "127.0.0.2", replyFrom: "127.0.0.2", expected: true},
		{description: "positive: IPv6, connected, reply from the target", family: familyV6, connectTo: "::1", replyFrom: "::1", expected: true},
		{description: "negative: IPv4, connected, reply from another address", family: familyV4, connectTo: "127.0.0.2", replyFrom: "127.0.0.3", expected: false},
		{description: "boundary: IPv4, connected, reply from the address before", family: familyV4, connectTo: "127.0.0.2", replyFrom: "127.0.0.1", expected: false},
		{description: "boundary: IPv4, connect failed, reply from any address", family: familyV4, src: unconnectableSrc, connectTo: unconnectable, replyFrom: "127.0.0.3", expected: true},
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
				src := tc.family.any
				if tc.src != "" {
					src = net.ParseIP(tc.src)
				}
				c, err := listenRawICMP(context.Background(), tc.family.network, src, ipAddr(tc.connectTo), logger)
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
		{description: "negative: IPv4 target that cannot be connected to and does not answer", target: unconnectable, icmp: config.ICMPProbe{IPProtocol: "ip4", SourceIPAddress: unconnectableSrc}, expected: false},
		{description: "negative: IPv4 with dont_fragment, target that cannot be connected to", target: unconnectable, icmp: config.ICMPProbe{IPProtocol: "ip4", SourceIPAddress: unconnectableSrc, DontFragment: true}, expected: false},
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

// TestWriteRawIPv4 checks the write of a dont_fragment probe when an ICMP error
// about the request of another probe of the same target arrived before it.
func TestWriteRawIPv4(t *testing.T) {
	rawICMPOrSkip(t)
	logger := promslog.NewNopLogger()
	ctx := context.Background()
	src, target := ipAddr("127.0.0.1"), ipAddr("127.0.0.2")

	// open opens a socket as a dont_fragment probe does.
	open := func(t *testing.T, connected bool) *ipv4.RawConn {
		t.Helper()
		dst := target
		if !connected {
			dst = nil
		}
		pc, ok, err := openRawICMP(ctx, familyV4.network, familyV4.any, dst, logger)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pc.Close() })
		if ok != connected {
			t.Fatalf("connected = %v, expected %v", ok, connected)
		}
		c, err := ipv4.NewRawConn(pc)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	tests := []struct {
		description     string
		connected       bool
		pending         bool // an ICMP error arrives before the write
		payloadSize     int
		expectedICMPErr error
		expectedErr     error
	}{
		{description: "positive: connected, no ICMP error", connected: true},
		{description: "positive: connected, ICMP error before the write, packet still sent", connected: true, pending: true, expectedICMPErr: syscall.EHOSTUNREACH},
		{description: "negative: connected, packet too large", connected: true, payloadSize: 65508, expectedErr: syscall.EMSGSIZE},
		{description: "negative: not connected, packet too large", payloadSize: 65508, expectedErr: syscall.EMSGSIZE},
		{description: "boundary: connected, largest packet", connected: true, payloadSize: 65507},
		{description: "corner: not connected, ICMP error before the write is not reported", pending: true},
		{description: "corner: connected, ICMP error before the write, packet too large", connected: true, pending: true, payloadSize: 65508, expectedErr: syscall.EMSGSIZE},
	}
	for i, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			// The target sees each request that is sent.
			var lc net.ListenConfig
			pc, err := lc.ListenPacket(ctx, familyV4.network, target.String())
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()

			// The kernel goes through all sockets connected to the target to
			// report an ICMP error. Once the sockets opened before and after c
			// have the error, c has it too.
			before := open(t, true)
			c := open(t, tc.connected)
			after := open(t, true)
			if tc.pending {
				quoted := familyV4.echo(t, 1)
				quote := append(familyV4.innerHeader(t, src.IP, target.IP, len(quoted)), quoted...)
				msg, err := (&icmp.Message{Type: ipv4.ICMPTypeDestinationUnreachable, Code: 13, Body: &icmp.DstUnreach{Data: quote}}).Marshal(nil)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := pc.WriteTo(msg, src); err != nil {
					t.Fatal(err)
				}
				for _, other := range []*ipv4.RawConn{before, after} {
					err := other.SetReadDeadline(time.Now().Add(5 * time.Second))
					for err == nil {
						_, _, _, err = other.ReadFrom(make([]byte, 1500))
					}
					if !errors.Is(err, syscall.EHOSTUNREACH) {
						t.Fatalf("ICMP error not reported: %v", err)
					}
				}
			}

			id := 0x4444 + i
			b, err := (&icmp.Message{Type: familyV4.request, Body: &icmp.Echo{ID: id, Data: make([]byte, tc.payloadSize)}}).Marshal(nil)
			if err != nil {
				t.Fatal(err)
			}
			h := &ipv4.Header{
				Version:  ipv4.Version,
				Len:      ipv4.HeaderLen,
				TotalLen: ipv4.HeaderLen + len(b),
				TTL:      64,
				Protocol: protocolICMP,
				Flags:    ipv4.DontFragment,
				Src:      familyV4.any,
				Dst:      target.IP,
			}
			icmpErr, err := writeRawIPv4(c, h, b, tc.connected)
			if !errors.Is(err, tc.expectedErr) {
				t.Errorf("error = %v, expected %v", err, tc.expectedErr)
			}
			if !errors.Is(icmpErr, tc.expectedICMPErr) {
				t.Errorf("ICMP error = %v, expected %v", icmpErr, tc.expectedICMPErr)
			}

			// Count the requests that reached the target, up to a marker.
			const marker = 0x4545
			if _, err := pc.WriteTo(familyV4.echo(t, marker), target); err != nil {
				t.Fatal(err)
			}
			if err := pc.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			sent := 0
			buf := make([]byte, 65536)
			for {
				n, _, err := pc.ReadFrom(buf)
				if err != nil {
					t.Fatal(err)
				}
				m, err := icmp.ParseMessage(protocolICMP, buf[:n])
				if err != nil || m.Type != familyV4.request {
					continue
				}
				got := m.Body.(*icmp.Echo).ID
				if got == marker {
					break
				}
				if got == id {
					sent++
				}
			}
			expectedSent := 1
			if tc.expectedErr != nil {
				expectedSent = 0
			}
			if sent != expectedSent {
				t.Errorf("%d requests sent, expected %d", sent, expectedSent)
			}
		})
	}
}

// silentNetnsOrSkip turns off echo replies for the test, so that a probe only
// gets the ICMP errors the test sends. It only runs in a network namespace of
// its own, with no interface up but loopback, and where unprivileged ICMP
// sockets are not allowed, so that probes use raw sockets:
//
//	unshare -Urn sh -c 'ip link set lo up && go test ./prober/ -run ProbeICMPError'
func silentNetnsOrSkip(t *testing.T) {
	t.Helper()
	rawICMPOrSkip(t)
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range ifs {
		if i.Flags&net.FlagUp != 0 && i.Flags&net.FlagLoopback == 0 {
			t.Skip("not in a network namespace of its own")
		}
	}
	if c, err := icmp.ListenPacket("udp4", "127.0.0.1"); err == nil {
		c.Close()
		t.Skip("unprivileged ICMP sockets are allowed, probes would not use raw sockets")
	}
	for _, p := range []string{"/proc/sys/net/ipv4/icmp_echo_ignore_all", "/proc/sys/net/ipv6/icmp/echo_ignore_all"} {
		old, err := os.ReadFile(p)
		if err != nil {
			t.Skip(err)
		}
		if err := os.WriteFile(p, []byte("1"), 0o644); err != nil {
			t.Skip(err)
		}
		t.Cleanup(func() { _ = os.WriteFile(p, old, 0o644) })
	}
}

// innerHeader is the IP header of a packet from src to dst that carries an
// ICMP message of n bytes, as an ICMP error quotes it.
func (f icmpFamily) innerHeader(tb testing.TB, src, dst net.IP, n int) []byte {
	tb.Helper()
	if f.protocol == protocolICMP {
		h, err := (&ipv4.Header{Version: 4, Len: ipv4.HeaderLen, TotalLen: ipv4.HeaderLen + n, TTL: 64, Protocol: protocolICMP, Src: src, Dst: dst}).Marshal()
		if err != nil {
			tb.Fatal(err)
		}
		return h
	}
	h := make([]byte, ipv6.HeaderLen)
	h[0] = 6 << 4
	h[4], h[5] = byte(n>>8), byte(n)
	h[6], h[7] = protocolICMPv6, 64
	copy(h[8:24], src.To16())
	copy(h[24:40], dst.To16())
	return h
}

// rejectEcho waits for an echo request on ln, which is bound to the target,
// and answers it with an ICMP error of type typ and code that quotes it, as a
// router or firewall does. If reply is true, an echo reply follows the error.
func (f icmpFamily) rejectEcho(t *testing.T, ln icmpPacketConn, typ icmp.Type, code int, reply bool) error {
	b := make([]byte, 1500)
	for {
		n, peer, err := f.readFrom(ln, b)
		if err != nil {
			return err
		}
		m, err := icmp.ParseMessage(f.protocol, b[:n])
		if err != nil || m.Type != f.request {
			continue
		}
		src := peer.(*net.IPAddr).IP
		target := net.IP(nil)
		if a, ok := ln.(*rawICMPConn).LocalAddr().(*net.IPAddr); ok {
			target = a.IP
		}
		quote := append(f.innerHeader(t, src, target, n), b[:min(n, 8)]...)
		var body icmp.MessageBody = &icmp.DstUnreach{Data: quote}
		if typ == ipv4.ICMPTypeTimeExceeded || typ == ipv6.ICMPTypeTimeExceeded {
			body = &icmp.TimeExceeded{Data: quote}
		}
		wb, err := (&icmp.Message{Type: typ, Code: code, Body: body}).Marshal(nil)
		if err != nil {
			return err
		}
		if _, err := ln.WriteTo(wb, peer); err != nil || !reply {
			return err
		}
		m.Type = f.reply
		if wb, err = m.Marshal(nil); err != nil {
			return err
		}
		_, err = ln.WriteTo(wb, peer)
		return err
	}
}

// TestProbeICMPError checks probes on a connected raw socket that get an
// ICMP error about a request to the target. The kernel reports the error on
// every socket connected to the target, not only on the one that sent the
// request, so the probe keeps waiting for its reply. The error is logged
// with the timeout, and never at error level.
func TestProbeICMPError(t *testing.T) {
	silentNetnsOrSkip(t)

	const timeout = 500 * time.Millisecond
	tests := []struct {
		description string
		family      icmpFamily
		target      string
		icmp        config.ICMPProbe
		errType     icmp.Type // nil sends no error
		errCode     int
		reply       bool // an echo reply follows the error
		logged      bool // the timeout is logged with the ICMP error
		expected    bool
	}{
		{description: "positive: IPv4, administratively prohibited, then a reply", family: familyV4, target: "127.0.0.2", icmp: config.ICMPProbe{IPProtocol: "ip4"}, errType: ipv4.ICMPTypeDestinationUnreachable, errCode: 13, reply: true, expected: true},
		{description: "positive: IPv4, protocol unreachable, then a reply", family: familyV4, target: "127.0.0.2", icmp: config.ICMPProbe{IPProtocol: "ip4"}, errType: ipv4.ICMPTypeDestinationUnreachable, errCode: 2, reply: true, expected: true},
		{description: "positive: IPv4 with dont_fragment, fragmentation needed, then a reply", family: familyV4, target: "127.0.0.2", icmp: config.ICMPProbe{IPProtocol: "ip4", DontFragment: true}, errType: ipv4.ICMPTypeDestinationUnreachable, errCode: 4, reply: true, expected: true},
		{description: "positive: IPv4, time exceeded, then a reply", family: familyV4, target: "127.0.0.2", icmp: config.ICMPProbe{IPProtocol: "ip4"}, errType: ipv4.ICMPTypeTimeExceeded, reply: true, expected: true},
		{description: "positive: IPv6, administratively prohibited, then a reply", family: familyV6, target: "::1", icmp: config.ICMPProbe{IPProtocol: "ip6"}, errType: ipv6.ICMPTypeDestinationUnreachable, errCode: 1, reply: true, expected: true},
		{description: "positive: IPv6, port unreachable, then a reply", family: familyV6, target: "::1", icmp: config.ICMPProbe{IPProtocol: "ip6"}, errType: ipv6.ICMPTypeDestinationUnreachable, errCode: 4, reply: true, expected: true},
		{description: "negative: IPv4, no error and no reply", family: familyV4, target: "127.0.0.2", icmp: config.ICMPProbe{IPProtocol: "ip4"}, expected: false},
		{description: "negative: IPv4, administratively prohibited, no reply", family: familyV4, target: "127.0.0.2", icmp: config.ICMPProbe{IPProtocol: "ip4"}, errType: ipv4.ICMPTypeDestinationUnreachable, errCode: 13, logged: true, expected: false},
		{description: "negative: IPv4 with dont_fragment, fragmentation needed, no reply", family: familyV4, target: "127.0.0.2", icmp: config.ICMPProbe{IPProtocol: "ip4", DontFragment: true}, errType: ipv4.ICMPTypeDestinationUnreachable, errCode: 4, logged: true, expected: false},
		{description: "negative: IPv6, administratively prohibited, no reply", family: familyV6, target: "::1", icmp: config.ICMPProbe{IPProtocol: "ip6"}, errType: ipv6.ICMPTypeDestinationUnreachable, errCode: 1, logged: true, expected: false},
		{description: "corner: IPv4, host unreachable is a soft error, not reported", family: familyV4, target: "127.0.0.2", icmp: config.ICMPProbe{IPProtocol: "ip4"}, errType: ipv4.ICMPTypeDestinationUnreachable, errCode: 1, expected: false},
		{description: "corner: IPv6, time exceeded is a soft error, not reported", family: familyV6, target: "::1", icmp: config.ICMPProbe{IPProtocol: "ip6"}, errType: ipv6.ICMPTypeTimeExceeded, expected: false},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()

			injected := make(chan error, 1)
			if tc.errType != nil {
				// Bound to the target, so that it sees the request and its
				// reply comes from the target.
				var lc net.ListenConfig
				c, err := lc.ListenPacket(ctx, tc.family.network, tc.target)
				if err != nil {
					t.Fatal(err)
				}
				ln := &rawICMPConn{PacketConn: c}
				if tc.family.protocol == protocolICMP {
					ln.p4 = ipv4.NewPacketConn(c)
				} else {
					ln.p6 = ipv6.NewPacketConn(c)
				}
				defer ln.Close()
				if err := ln.SetReadDeadline(time.Now().Add(timeout)); err != nil {
					t.Fatal(err)
				}
				go func() { injected <- tc.family.rejectEcho(t, ln, tc.errType, tc.errCode, tc.reply) }()
			} else {
				injected <- nil
			}

			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
			got := ProbeICMP(ctx, tc.target, config.Module{ICMP: tc.icmp}, prometheus.NewRegistry(), logger)
			if err := <-injected; err != nil {
				t.Fatalf("sending the ICMP error: %v", err)
			}
			if got != tc.expected {
				t.Errorf("ProbeICMP = %v, expected %v\n%s", got, tc.expected, logs.String())
			}
			if strings.Contains(logs.String(), "level=ERROR") {
				t.Errorf("logged at error level:\n%s", logs.String())
			}
			if logged := strings.Contains(logs.String(), "icmp_err="); logged != tc.logged {
				t.Errorf("timeout logged with the ICMP error = %v, expected %v\n%s", logged, tc.logged, logs.String())
			}
		})
	}
}
