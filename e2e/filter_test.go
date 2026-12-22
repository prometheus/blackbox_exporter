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

//go:build e2e

package e2e

import "testing"

func TestFilter(t *testing.T) {
	// Docker picks the subnets, so the cases match every address.
	runCases(t, []probeCase{
		{
			prober:  "http",
			name:    "deny",
			target:  "http://testserver:30080",
			filter:  `{deny_cidrs: [0.0.0.0/0, "::/0"]}`,
			want:    0,
			wantLog: "rejected by filter",
			metrics: []metricWant{{name: "probe_failed_due_to_filter", labels: map[string]string{"prober": "http"}, value: 1}},
		},
		{
			prober:  "http",
			name:    "allow",
			target:  "http://testserver:30080",
			filter:  `{allow_cidrs: [0.0.0.0/0, "::/0"]}`,
			want:    1,
			metrics: []metricWant{{name: "probe_failed_due_to_filter", labels: map[string]string{"prober": "http"}, value: 0}},
		},
		{
			prober:  "http",
			name:    "deny host",
			target:  "http://testserver:30080",
			filter:  `{deny_hosts: [testserver]}`,
			want:    0,
			wantLog: "rejected by filter",
			metrics: []metricWant{{name: "probe_failed_due_to_filter", labels: map[string]string{"prober": "http"}, value: 1}},
		},
		{
			prober:  "http",
			name:    "allow host",
			target:  "http://testserver:30080",
			filter:  `{allow_hosts: [testserver]}`,
			want:    1,
			metrics: []metricWant{{name: "probe_failed_due_to_filter", labels: map[string]string{"prober": "http"}, value: 0}},
		},
	})
}
