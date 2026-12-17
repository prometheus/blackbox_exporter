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
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// The Test*Dialer tests give a probe a dialer whose control function records
// every destination and refuses one server, told apart by its port. Test
// servers listen on IPv4 loopback, so no test needs IPv6.

var errRefused = errors.New("destination refused")

type destination struct {
	network string
	addr    netip.AddrPort
}

// dialRecorder records the destinations its dialer is called for, and refuses
// those on refusedPort. The zero value refuses nothing.
type dialRecorder struct {
	refusedPort uint16

	mu   sync.Mutex
	seen []destination
}

func refusing(addr net.Addr) *dialRecorder {
	return &dialRecorder{refusedPort: netip.MustParseAddrPort(addr.String()).Port()}
}

func (r *dialRecorder) dialer() *net.Dialer {
	return &net.Dialer{ControlContext: func(_ context.Context, network, address string, _ syscall.RawConn) error {
		addr, err := netip.ParseAddrPort(address)
		if err != nil {
			return fmt.Errorf("unexpected control address %q for %s", address, network)
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		r.seen = append(r.seen, destination{network, addr})
		if addr.Port() == r.refusedPort {
			return errRefused
		}
		return nil
	}}
}

func (r *dialRecorder) destinations() []destination {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.seen)
}

// assertRefused requires that the dialer refused a destination, that nothing
// reached the refused server and that the probe failed. The first check stops
// a probe that fails for another reason from passing.
func assertRefused(t *testing.T, r *dialRecorder, success bool, reached int32) {
	t.Helper()
	if !slices.ContainsFunc(r.destinations(), func(d destination) bool { return d.addr.Port() == r.refusedPort }) {
		t.Errorf("dialer never refused a destination; saw %v", r.destinations())
	}
	if reached != 0 {
		t.Errorf("refused server was reached %d time(s), want 0", reached)
	}
	if success {
		t.Error("probe succeeded, want failure")
	}
}

// countingListener counts the connections it accepts.
type countingListener struct {
	net.Listener
	accepted atomic.Int32
}

func (l *countingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		l.accepted.Add(1)
	}
	return conn, err
}

func listenCounting(t *testing.T) *countingListener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := &countingListener{Listener: ln}
	t.Cleanup(func() { l.Close() })
	return l
}

// countingHTTPServer serves empty 200 responses and counts connections.
func countingHTTPServer(t *testing.T) (*countingListener, string) {
	t.Helper()
	l := listenCounting(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Listener = l
	srv.Start()
	t.Cleanup(srv.Close)
	return l, srv.URL
}

func portOf(addr net.Addr) string {
	return strconv.Itoa(int(netip.MustParseAddrPort(addr.String()).Port()))
}

func probeContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// useDialer makes probes dial with copies of d until the test ends.
func useDialer(t *testing.T, d *net.Dialer) {
	t.Helper()
	Dialer = func() *net.Dialer {
		c := *d
		return &c
	}
	t.Cleanup(func() { Dialer = nil })
}
