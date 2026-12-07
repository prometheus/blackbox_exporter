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
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/promslog"

	"github.com/prometheus/blackbox_exporter/config"
)

func TestDNSFailIfAllMatchRegexpProperty(t *testing.T) {
	var candidates []dns.RR
	for _, ip := range []string{"127.0.0.1", "127.0.0.2", "192.0.2.1"} {
		rr, err := dns.NewRR("example.com. 3600 IN A " + ip)
		if err != nil {
			t.Fatal(err)
		}
		candidates = append(candidates, rr)
	}
	patterns := []struct {
		regexp string
		mask   int
	}{
		{`.*127\.0\.0\.1$`, 1},
		{`.*192\.0\.2\.1$`, 4},
	}
	for _, protocol := range PROTOCOLS {
		for mask := 0; mask < 1<<len(candidates); mask++ {
			var rrs []dns.RR
			for i, rr := range candidates {
				if mask&(1<<i) != 0 {
					rrs = append(rrs, rr)
				}
			}
			server, addr := startDNSServer(protocol, func(w dns.ResponseWriter, r *dns.Msg) {
				m := new(dns.Msg)
				m.SetReply(r)
				m.Answer, m.Ns, m.Extra = rrs, rrs, rrs
				if err := w.WriteMsg(m); err != nil {
					t.Error(err)
				}
			})
			for _, pattern := range patterns {
				for _, section := range []string{"answer", "authority", "additional"} {
					t.Run(fmt.Sprintf("%s/%d/%s/%s", protocol, mask, pattern.regexp, section), func(t *testing.T) {
						probe := config.DNSProbe{IPProtocol: "ip4", QueryName: "example.com", TransportProtocol: protocol}
						validator := config.DNSRRValidator{FailIfAllMatchRegexp: []string{pattern.regexp}}
						switch section {
						case "answer":
							probe.ValidateAnswer = validator
						case "authority":
							probe.ValidateAuthority = validator
						case "additional":
							probe.ValidateAdditional = validator
						}
						ctx, cancel := context.WithTimeout(context.Background(), time.Second)
						defer cancel()
						registry := prometheus.NewRegistry()
						got := ProbeDNS(ctx, addr.String(), config.Module{DNS: probe}, registry, promslog.NewNopLogger())
						mfs, err := registry.Gather()
						if err != nil {
							t.Fatal(err)
						}
						checkRegistryResults(map[string]float64{
							"probe_dns_query_succeeded": 1,
							"probe_dns_answer_rrs":      float64(len(rrs)),
							"probe_dns_authority_rrs":   float64(len(rrs)),
							"probe_dns_additional_rrs":  float64(len(rrs)),
						}, mfs, t)
						want := mask == 0 || mask & ^pattern.mask != 0
						if got != want {
							t.Errorf("ProbeDNS with RR subset %03b and regexp %q = %v, want %v", mask, pattern.regexp, got, want)
						}
					})
				}
			}
			if err := server.Shutdown(); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestDNSRRValidation(t *testing.T) {
	tests := []struct {
		name      string
		empty     bool
		validator config.DNSRRValidator
		want      bool
	}{
		{name: "disabled", want: true},
		{name: "matches", validator: config.DNSRRValidator{FailIfMatchesRegexp: []string{"127"}}},
		{name: "not matches", validator: config.DNSRRValidator{FailIfNotMatchesRegexp: []string{"192"}}},
		{name: "none matches", validator: config.DNSRRValidator{FailIfNoneMatchesRegexp: []string{"192"}}},
		{name: "some match", validator: config.DNSRRValidator{FailIfNoneMatchesRegexp: []string{"127"}}, want: true},
		{name: "all match", validator: config.DNSRRValidator{FailIfAllMatchRegexp: []string{"127", "IN"}}},
		{name: "not all patterns match", validator: config.DNSRRValidator{FailIfAllMatchRegexp: []string{"127", "192"}}, want: true},
		{name: "combined", validator: config.DNSRRValidator{FailIfAllMatchRegexp: []string{"192"}, FailIfNoneMatchesRegexp: []string{"192"}}},
		{name: "empty all", empty: true, validator: config.DNSRRValidator{FailIfAllMatchRegexp: []string{"127"}}, want: true},
		{name: "empty invalid all", empty: true, validator: config.DNSRRValidator{FailIfAllMatchRegexp: []string{"["}}, want: true},
		{name: "empty not", empty: true, validator: config.DNSRRValidator{FailIfNotMatchesRegexp: []string{"127"}}},
		{name: "empty none", empty: true, validator: config.DNSRRValidator{FailIfNoneMatchesRegexp: []string{"127"}}},
		{name: "invalid matches", validator: config.DNSRRValidator{FailIfMatchesRegexp: []string{"["}}},
		{name: "invalid all after nonmatch", validator: config.DNSRRValidator{FailIfAllMatchRegexp: []string{"192", "["}}},
		{name: "invalid not", validator: config.DNSRRValidator{FailIfNotMatchesRegexp: []string{"["}}},
		{name: "invalid none", validator: config.DNSRRValidator{FailIfNoneMatchesRegexp: []string{"["}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server, addr := startDNSServer("udp", func(w dns.ResponseWriter, r *dns.Msg) {
				m := new(dns.Msg)
				m.SetReply(r)
				if !test.empty {
					rr, err := dns.NewRR("example.com. 3600 IN A 127.0.0.1")
					if err != nil {
						t.Error(err)
						return
					}
					m.Answer, m.Ns, m.Extra = []dns.RR{rr}, []dns.RR{rr}, []dns.RR{rr}
				}
				if err := w.WriteMsg(m); err != nil {
					t.Error(err)
				}
			})
			defer server.Shutdown()
			for _, section := range []string{"answer", "authority", "additional"} {
				t.Run(section, func(t *testing.T) {
					probe := config.DNSProbe{IPProtocol: "ip4", QueryName: "example.com"}
					switch section {
					case "answer":
						probe.ValidateAnswer = test.validator
					case "authority":
						probe.ValidateAuthority = test.validator
					case "additional":
						probe.ValidateAdditional = test.validator
					}
					registry := prometheus.NewPedanticRegistry()
					ctx, cancel := context.WithTimeout(context.Background(), time.Second)
					defer cancel()
					if got := ProbeDNS(ctx, addr.String(), config.Module{DNS: probe}, registry, promslog.NewNopLogger()); got != test.want {
						t.Errorf("ProbeDNS = %v, want %v", got, test.want)
					}
					mfs, err := registry.Gather()
					if err != nil {
						t.Fatal(err)
					}
					var failed float64
					if !test.want {
						failed = 1
					}
					checkRegistryResults(map[string]float64{"probe_failed_due_to_regex": failed}, mfs, t)
				})
			}
		})
	}
}

func TestDNSRegexMetricIsolation(t *testing.T) {
	server, addr := startDNSServer("udp", authoritativeDNSHandler)
	defer server.Shutdown()
	probe := config.DNSProbe{IPProtocol: "ip4", QueryName: "example.com"}
	failedRegistry := prometheus.NewRegistry()
	probe.ValidateAnswer.FailIfMatchesRegexp = []string{"127"}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if ProbeDNS(ctx, addr.String(), config.Module{DNS: probe}, failedRegistry, promslog.NewNopLogger()) {
		t.Fatal("ProbeDNS succeeded despite matching fail_if_matches_regexp")
	}
	probe.ValidateAnswer = config.DNSRRValidator{}
	successRegistry := prometheus.NewRegistry()
	if !ProbeDNS(ctx, addr.String(), config.Module{DNS: probe}, successRegistry, promslog.NewNopLogger()) {
		t.Fatal("ProbeDNS failed with no validation configured")
	}
	for _, result := range []struct {
		registry *prometheus.Registry
		failed   float64
	}{
		{failedRegistry, 1},
		{successRegistry, 0},
	} {
		mfs, err := result.registry.Gather()
		if err != nil {
			t.Fatal(err)
		}
		checkRegistryResults(map[string]float64{"probe_failed_due_to_regex": result.failed}, mfs, t)
	}
}
