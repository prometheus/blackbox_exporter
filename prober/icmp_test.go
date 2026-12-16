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
	"net/netip"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/promslog"

	"github.com/prometheus/blackbox_exporter/config"
)

func TestICMPFilter(t *testing.T) {
	// The check runs before ICMP opens a socket, so this test needs no privileges.
	f := &portFilter{port: 0}
	registry := prometheus.NewRegistry()
	ctx := context.WithValue(context.Background(), filterCtxKey{}, true)
	if ProbeICMP(ctx, "127.0.0.1", config.Module{Prober: "icmp", ICMP: config.ICMPProbe{IPProtocol: "ip4"}}, registry, promslog.NewNopLogger(), f) {
		t.Fatal("ICMP probe succeeded with a rejected address")
	}
	want := netip.MustParseAddrPort("127.0.0.1:0")
	if len(f.dials) != 1 || f.dials[0] != want {
		t.Fatalf("dials = %v, want [%v]", f.dials, want)
	}

	registry = prometheus.NewRegistry()
	module := config.Module{Prober: "icmp", ICMP: config.ICMPProbe{IPProtocol: "ip4"}}
	if ProbeICMP(ctx, "127.0.0.1", module, registry, promslog.NewNopLogger(), loopbackDeny.Rules()) {
		t.Fatal("ICMP probe succeeded with a denied filter address")
	}
	mfs, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	// Without privileges the probe fails anyway, so the gauge proves the filter stopped it.
	checkRegistryResults(map[string]float64{"probe_failed_due_to_filter": 1}, mfs, t)
}
