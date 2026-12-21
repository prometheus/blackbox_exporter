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
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/promslog"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"

	"github.com/prometheus/blackbox_exporter/config"
)

// rawICMPOrSkip skips the test where raw sockets are not allowed. To run it
// without root: unshare -Urn sh -c 'ip link set lo up && go test ./prober/ -run RawICMP'
func rawICMPOrSkip(t *testing.T) {
	t.Helper()
	c, err := net.ListenPacket("ip4:icmp", "127.0.0.1")
	if errors.Is(err, os.ErrPermission) {
		t.Skip("raw sockets are not permitted")
	}
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

func TestRawSockaddr(t *testing.T) {
	tests := []struct {
		description string
		dst         *net.IPAddr
		expected    syscall.Sockaddr
		expectedErr bool
	}{
		{
			description: "positive: IPv4",
			dst:         &net.IPAddr{IP: net.ParseIP("192.0.2.1")},
			expected:    &syscall.SockaddrInet4{Addr: [4]byte{192, 0, 2, 1}},
		},
		{
			description: "positive: IPv4 in its 4 byte form",
			dst:         &net.IPAddr{IP: net.IPv4(192, 0, 2, 1).To4()},
			expected:    &syscall.SockaddrInet4{Addr: [4]byte{192, 0, 2, 1}},
		},
		{
			description: "positive: IPv6",
			dst:         &net.IPAddr{IP: net.ParseIP("2001:db8::1")},
			expected:    &syscall.SockaddrInet6{Addr: [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1}},
		},
		{
			description: "boundary: IPv6 with a numeric zone",
			dst:         &net.IPAddr{IP: net.ParseIP("fe80::1"), Zone: "7"},
			expected:    &syscall.SockaddrInet6{Addr: [16]byte{0xfe, 0x80, 15: 1}, ZoneId: 7},
		},
		{
			description: "corner: a zone on an IPv4 address is ignored",
			dst:         &net.IPAddr{IP: net.ParseIP("192.0.2.1"), Zone: "no-such-interface"},
			expected:    &syscall.SockaddrInet4{Addr: [4]byte{192, 0, 2, 1}},
		},
		{
			description: "negative: IPv6 zone that is no interface and no number",
			dst:         &net.IPAddr{IP: net.ParseIP("fe80::1"), Zone: "no-such-interface"},
			expectedErr: true,
		},
		{
			description: "negative: no address",
			dst:         nil,
			expectedErr: true,
		},
		{
			description: "negative: empty IP",
			dst:         &net.IPAddr{},
			expectedErr: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			got, err := rawSockaddr(tc.dst)
			if (err != nil) != tc.expectedErr {
				t.Fatalf("error = %v, expected an error: %v", err, tc.expectedErr)
			}
			if tc.expectedErr {
				return
			}
			switch want := tc.expected.(type) {
			case *syscall.SockaddrInet4:
				g, ok := got.(*syscall.SockaddrInet4)
				if !ok || g.Addr != want.Addr {
					t.Errorf("got %#v, expected %#v", got, want)
				}
			case *syscall.SockaddrInet6:
				g, ok := got.(*syscall.SockaddrInet6)
				if !ok || g.Addr != want.Addr || g.ZoneId != want.ZoneId {
					t.Errorf("got %#v, expected %#v", got, want)
				}
			}
		})
	}
}

// TestRawICMPConnectDelivery checks which echo replies the kernel gives to a
// raw socket: all of them, or only those from the connected address.
func TestRawICMPConnectDelivery(t *testing.T) {
	rawICMPOrSkip(t)
	logger := promslog.NewNopLogger()

	tests := []struct {
		description string
		connectTo   string // empty: socket as icmp.ListenPacket makes it
		replyFrom   string
		expected    bool // the reply reaches the socket
	}{
		{description: "positive: connected, reply from the target", connectTo: "127.0.0.2", replyFrom: "127.0.0.2", expected: true},
		{description: "negative: connected, reply from another address", connectTo: "127.0.0.2", replyFrom: "127.0.0.3", expected: false},
		{description: "boundary: connected, reply from the next address", connectTo: "127.0.0.2", replyFrom: "127.0.0.1", expected: false},
		{description: "corner: not connected, reply from any address", connectTo: "", replyFrom: "127.0.0.3", expected: true},
	}
	for i, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			var listener icmpPacketConn
			if tc.connectTo == "" {
				c, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
				if err != nil {
					t.Fatal(err)
				}
				listener = c
			} else {
				c, err := listenRawICMP("ip4:icmp", "0.0.0.0", &net.IPAddr{IP: net.ParseIP(tc.connectTo)}, logger)
				if err != nil {
					t.Fatal(err)
				}
				listener = c
			}
			defer listener.Close()

			sender, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
			if err != nil {
				t.Fatal(err)
			}
			defer sender.Close()

			id := 0x4242 + i
			req, err := (&icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: id, Seq: 1}}).Marshal(nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := sender.WriteTo(req, &net.IPAddr{IP: net.ParseIP(tc.replyFrom)}); err != nil {
				t.Fatal(err)
			}

			if err := listener.SetReadDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			got := false
			buf := make([]byte, 1500)
			for {
				n, _, peer, err := listener.IPv4PacketConn().ReadFrom(buf)
				if err != nil {
					break // deadline: nothing more for this socket
				}
				m, err := icmp.ParseMessage(1, buf[:n])
				if err != nil || m.Type != ipv4.ICMPTypeEchoReply {
					continue
				}
				if e, ok := m.Body.(*icmp.Echo); ok && e.ID == id && peer.String() == tc.replyFrom {
					got = true
					break
				}
			}
			if got != tc.expected {
				t.Errorf("reply delivered = %v, expected %v", got, tc.expected)
			}
		})
	}
}

// TestProbeICMPRawSocket runs whole probes of the loopback addresses. Where
// unprivileged ICMP sockets are allowed, only the dont_fragment row uses a raw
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
		{description: "positive: IPv6", target: "::1", icmp: config.ICMPProbe{IPProtocol: "ip6"}, expected: true},
		{description: "boundary: IPv4 with the largest payload of the loopback MTU", target: "127.0.0.1", icmp: config.ICMPProbe{IPProtocol: "ip4", PayloadSize: 65507}, expected: true},
		{description: "negative: IPv4 target without a route or an answer", target: "192.0.2.1", icmp: config.ICMPProbe{IPProtocol: "ip4"}, expected: false},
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
