// Copyright 2016 The Prometheus Authors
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

package config

import (
	"context"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"go.yaml.in/yaml/v3"
)

func TestLoadConfig(t *testing.T) {
	sc := NewSafeConfig(prometheus.NewRegistry())

	err := sc.ReloadConfig("testdata/blackbox-good.yml", nil)
	if err != nil {
		t.Errorf("Error loading config %v: %v", "blackbox.yml", err)
	}
}

func TestLoadConfigFilter(t *testing.T) {
	sc := NewSafeConfig(prometheus.NewRegistry())
	if err := sc.ReloadConfig("testdata/blackbox-good.yml", nil); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	tests := []struct {
		module   string
		host     string
		addr     string
		rejected bool
	}{
		{module: "http_filter_deny", addr: "169.254.169.254:80", rejected: true},
		{module: "http_filter_deny", addr: "[fe80::1]:80", rejected: true},
		{module: "http_filter_deny", addr: "192.0.2.1:80"},
		{module: "tcp_filter_allow", addr: "192.0.2.2:80"},
		{module: "tcp_filter_allow", addr: "192.0.2.1:80", rejected: true},
		{module: "tcp_filter_allow", addr: "198.51.100.1:80", rejected: true},
		{module: "http_filter_hosts", host: "a.example.com"},
		{module: "http_filter_hosts", host: "example.net"},
		{module: "http_filter_hosts", host: "admin.example.com", rejected: true},
		{module: "http_filter_hosts", host: "example.org", rejected: true},
	}
	for _, tc := range tests {
		t.Run(tc.module+" "+tc.host+tc.addr, func(t *testing.T) {
			f := sc.C.Modules[tc.module].Filter.Rules()
			if f == nil {
				t.Fatalf("module %s has no filter", tc.module)
			}
			var err error
			if tc.host != "" {
				err = f.Target(ctx, tc.host)
			} else {
				err = f.Dial(ctx, netip.MustParseAddrPort(tc.addr))
			}
			if (err != nil) != tc.rejected {
				t.Fatalf("err = %v, want rejected %v", err, tc.rejected)
			}
		})
	}
}

func TestGRPCModuleDefaultsWithoutBlock(t *testing.T) {
	cfg := Config{}
	err := yaml.Unmarshal([]byte("modules:\n  grpc:\n    prober: grpc\n"), &cfg)
	if err != nil {
		t.Fatalf("Error loading config: %v", err)
	}
	if !cfg.Modules["grpc"].GRPC.IPProtocolFallback {
		t.Fatal("grpc ip_protocol_fallback default is false, want true")
	}
}

func TestQueryResponseLabels(t *testing.T) {
	tests := []struct {
		name   string
		labels []string
	}{
		{name: "no labels"},
		{name: "empty name", labels: []string{""}},
		{name: "reserved name", labels: []string{"__reserved__"}},
		{name: "reserved prefix only", labels: []string{"__reserved"}},
		{name: "invalid UTF-8", labels: []string{"\xff"}},
		{name: "duplicate name", labels: []string{"version", "other", "version"}},
		{name: "valid names", labels: []string{"version", "Version", "_", "_private", "版本", "0", "a.b", "a__b"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var labels []Label
			for _, name := range test.labels {
				labels = append(labels, Label{Name: name, Value: "${1}"})
			}
			input, err := yaml.Marshal(QueryResponse{Labels: labels})
			if err != nil {
				t.Fatal(err)
			}
			registryErr := prometheus.NewRegistry().Register(prometheus.NewGaugeVec(
				prometheus.GaugeOpts{Name: "probe_expect_info", Help: "Explicit content matched"},
				test.labels,
			))
			var qr QueryResponse
			err = yaml.Unmarshal(input, &qr)
			if (err == nil) != (registryErr == nil) {
				t.Errorf("UnmarshalYAML() error = %v for labels %q; registry registration error = %v", err, test.labels, registryErr)
			}
			if err == nil && !slices.Equal(qr.Labels, labels) {
				t.Errorf("UnmarshalYAML() labels = %v; want %v", qr.Labels, labels)
			}
		})
	}
}

func TestLoadBadConfigs(t *testing.T) {
	sc := NewSafeConfig(prometheus.NewRegistry())
	tests := []struct {
		input string
		want  string
	}{
		{
			input: "testdata/blackbox-bad.yml",
			want:  "error parsing config file: yaml: unmarshal errors:\n  line 50: field invalid_extra_field not found in type config.plain",
		},
		{
			input: "testdata/blackbox-bad2.yml",
			want:  "error parsing config file: at most one of bearer_token & bearer_token_file must be configured",
		},
		{
			input: "testdata/invalid-prober.yml",
			want:  "error parsing config file: prober 'invalid' is not valid",
		},
		{
			input: "testdata/invalid-dns-module.yml",
			want:  "error parsing config file: query name must be set for DNS module",
		},
		{
			input: "testdata/invalid-dns-class.yml",
			want:  "error parsing config file: query class 'X' is not valid",
		},
		{
			input: "testdata/invalid-dns-type.yml",
			want:  "error parsing config file: query type 'X' is not valid",
		},
		{
			input: "testdata/invalid-http-header-match.yml",
			want:  "error parsing config file: regexp must be set for HTTP header matchers",
		},
		{
			input: "testdata/invalid-http-body-match-regexp.yml",
			want:  `error parsing config file: "Could not compile regular expression" regexp=":["`,
		},
		{
			input: "testdata/invalid-http-body-not-match-regexp.yml",
			want:  `error parsing config file: "Could not compile regular expression" regexp=":["`,
		},
		{
			input: "testdata/invalid-http-header-match-regexp.yml",
			want:  `error parsing config file: "Could not compile regular expression" regexp=":["`,
		},
		{
			input: "testdata/invalid-http-compression-mismatch.yml",
			want:  `error parsing config file: invalid configuration "Accept-Encoding: deflate", "compression: gzip"`,
		},
		{
			input: "testdata/invalid-http-compression-mismatch-special-case.yml",
			want:  `error parsing config file: invalid configuration "accEpt-enCoding: deflate", "compression: gzip"`,
		},
		{
			input: "testdata/invalid-http-request-compression-reject-all-encodings.yml",
			want:  `error parsing config file: invalid configuration "Accept-Encoding: *;q=0.0", "compression: gzip"`,
		},
		{
			input: "testdata/invalid-http-http3-http2.yml",
			want:  "error parsing config file: HTTP/3 and HTTP/2.0/1.1 cannot be used together - only HTTP/3.0 is allowed when enable_http3 is true",
		},
		{
			input: "testdata/invalid-no-versions-http3-enabled.yml",
			want:  "error parsing config file: when enable_http3 is true, enable_http2 must be set to false",
		},
		{
			input: "testdata/invalid-http-http3-http2-version.yml",
			want:  "error parsing config file: HTTP/3 and HTTP/2.0/1.1 cannot be used together - only HTTP/3.0 is allowed when enable_http3 is true",
		},
		{
			input: "testdata/invalid-http-http3-http2-enabled.yml",
			want:  "error parsing config file: when enable_http3 is true, enable_http2 must be set to false",
		},
		{
			input: "testdata/invalid-icmp-ttl.yml",
			want:  "error parsing config file: \"ttl\" cannot be negative",
		},
		{
			input: "testdata/invalid-icmp-ttl-overflow.yml",
			want:  "error parsing config file: \"ttl\" cannot exceed 255",
		},
		{
			input: "testdata/invalid-tcp-query-response-regexp.yml",
			want:  `error parsing config file: "Could not compile regular expression" regexp=":["`,
		},
		{
			input: "testdata/invalid-unix-query-response-regexp.yml",
			want:  `error parsing config file: "Could not compile regular expression" regexp=":["`,
		},
		{
			input: "testdata/invalid-websocket-query-response-regexp.yml",
			want:  `error parsing config file: "Could not compile regular expression" regexp=":["`,
		},
		{
			input: "testdata/invalid-http-body-config.yml",
			want:  `error parsing config file: setting body and body_file both are not allowed`,
		},
		{
			input: "testdata/invalid-tcp-check-revoked-without-tls.yml",
			want:  `error parsing config file: check_revoked cannot be used when tls is false and no query_response step uses starttls`,
		},
		{
			input: "testdata/invalid-grpc-check-revoked-without-tls.yml",
			want:  `error parsing config file: check_revoked cannot be used when tls is false`,
		},
		{
			input: "testdata/invalid-unix-query-response-expect-and-expect-bytes.yml",
			want:  `error parsing config file: expect and expect_bytes are mutually exclusive`,
		},
		{
			input: "testdata/invalid-tcp-query-response-label-name.yml",
			want:  `error parsing config file: invalid query_response label name: "__reserved__"`,
		},
		// One file per parse step, so each filter error is also tested through a full config load.
		{
			input: "testdata/invalid-filter-field.yml",
			want:  "error parsing config file: yaml: unmarshal errors:\n  line 5: field deny_cidr not found in type config.filterYAML",
		},
		{
			input: "testdata/invalid-filter-bare-ip.yml",
			want:  "error parsing config file: deny_cidrs: \"10.0.0.5\" is not a CIDR, write \"10.0.0.5/32\"",
		},
		{
			input: "testdata/invalid-filter-null-entry.yml",
			want:  "error parsing config file: deny_cidrs: empty entry",
		},
		{
			input: "testdata/invalid-filter-host-regexp.yml",
			want:  "error parsing config file: deny_hosts: \"(\": error parsing regexp: missing closing ): `(`",
		},
		{
			input: "testdata/invalid-filter-unix.yml",
			want:  "error parsing config file: filter is not supported by the unix prober",
		},
		{
			input: "testdata/invalid-unix-query-response-duplicate-label.yml",
			want:  `error parsing config file: duplicate query_response label name: "version"`,
		},
		{
			input: "testdata/invalid-tls-ca-and-ca-file.yml",
			want:  `error parsing config file: at most one of ca, ca_file & ca_ref must be configured`,
		},
		{
			input: "testdata/invalid-http-oauth2-jwt-bearer-key-and-key-file.yml",
			want:  `error parsing config file: at most one of oauth2 client_certificate_key, client_certificate_key_file & client_certificate_key_ref must be configured using grant-type=urn:ietf:params:oauth:grant-type:jwt-bearer`,
		},
		{
			input: "testdata/invalid-http-oauth2-jwt-bearer-signature-algorithm.yml",
			want:  `error parsing config file: valid signature algorithms are RS256, RS384 and RS512`,
		},
	}
	for _, test := range tests {
		t.Run(test.input, func(t *testing.T) {
			got := sc.ReloadConfig(test.input, nil)
			if got == nil || got.Error() != test.want {
				t.Fatalf("ReloadConfig(%q) = %v; want %q", test.input, got, test.want)
			}
		})
	}
}

func TestHideConfigSecrets(t *testing.T) {
	sc := NewSafeConfig(prometheus.NewRegistry())

	err := sc.ReloadConfig("testdata/blackbox-good.yml", nil)
	if err != nil {
		t.Errorf("Error loading config %v: %v", "testdata/blackbox-good.yml", err)
	}

	// String method must not reveal authentication credentials.
	sc.RLock()
	c, err := yaml.Marshal(sc.C)
	sc.RUnlock()
	if err != nil {
		t.Errorf("Error marshalling config: %v", err)
	}
	if strings.Contains(string(c), "mysecret") {
		t.Fatal("config's String method reveals authentication credentials.")
	}
}

func TestIsEncodingAcceptable(t *testing.T) {
	testcases := map[string]struct {
		input          string
		acceptEncoding string
		expected       bool
	}{
		"empty compression": {
			input:          "",
			acceptEncoding: "gzip",
			expected:       true,
		},
		"trivial": {
			input:          "gzip",
			acceptEncoding: "gzip",
			expected:       true,
		},
		"trivial, quality": {
			input:          "gzip",
			acceptEncoding: "gzip;q=1.0",
			expected:       true,
		},
		"first": {
			input:          "gzip",
			acceptEncoding: "gzip, compress",
			expected:       true,
		},
		"second": {
			input:          "gzip",
			acceptEncoding: "compress, gzip",
			expected:       true,
		},
		"missing": {
			input:          "br",
			acceptEncoding: "gzip, compress",
			expected:       false,
		},
		"*": {
			input:          "br",
			acceptEncoding: "gzip, compress, *",
			expected:       true,
		},
		"* with quality": {
			input:          "br",
			acceptEncoding: "gzip, compress, *;q=0.1",
			expected:       true,
		},
		"rejected": {
			input:          "br",
			acceptEncoding: "gzip, compress, br;q=0.0",
			expected:       false,
		},
		"rejected *": {
			input:          "br",
			acceptEncoding: "gzip, compress, *;q=0.0",
			expected:       false,
		},
		"complex": {
			input:          "br",
			acceptEncoding: "gzip;q=1.0, compress;q=0.5, br;q=0.1, *;q=0.0",
			expected:       true,
		},
		"complex out of order": {
			input:          "br",
			acceptEncoding: "*;q=0.0, compress;q=0.5, br;q=0.1, gzip;q=1.0",
			expected:       true,
		},
		"complex with extra blanks": {
			input:          "br",
			acceptEncoding: " gzip;q=1.0, compress; q=0.5, br;q=0.1, *; q=0.0 ",
			expected:       true,
		},
	}

	for name, tc := range testcases {
		t.Run(name, func(t *testing.T) {
			actual := isCompressionAcceptEncodingValid(tc.input, tc.acceptEncoding)
			if actual != tc.expected {
				t.Errorf("Unexpected result: input=%q acceptEncoding=%q expected=%t actual=%t", tc.input, tc.acceptEncoding, tc.expected, actual)
			}
		})
	}
}

func TestNewCELProgram(t *testing.T) {
	tests := []struct {
		name    string
		expr    string
		wantErr bool
	}{
		{
			name:    "valid expression",
			expr:    "body.foo == 'bar'",
			wantErr: false,
		},
		{
			name:    "invalid expression",
			expr:    "foo.bar",
			wantErr: true,
		},
		{
			name:    "empty expression",
			expr:    "",
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewCELProgram(tt.expr)
			if (err != nil) != tt.wantErr {
				t.Errorf("NewCELProgram() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
		})
	}
}

func TestWebsocketProbeUnmarshal(t *testing.T) {
	configStr := `
modules:
  websocket_test:
    prober: websocket
    websocket:
      http_config:
        tls_config:
          insecure_skip_verify: true
        basic_auth:
          username: myuser
          password: mypassword
`
	sc := NewSafeConfig(prometheus.NewRegistry())
	if err := yaml.Unmarshal([]byte(configStr), &sc.C); err != nil {
		t.Fatalf("Error unmarshalling config: %v", err)
	}

	module, ok := sc.C.Modules["websocket_test"]
	if !ok {
		t.Fatal("Module 'websocket_test' not found")
	}

	if !module.Websocket.HTTPClientConfig.TLSConfig.InsecureSkipVerify {
		t.Error("Expected InsecureSkipVerify to be true")
	}
	if module.Websocket.HTTPClientConfig.BasicAuth.Username != "myuser" {
		t.Errorf("Expected username 'myuser', got '%s'", module.Websocket.HTTPClientConfig.BasicAuth.Username)
	}
}

var deepHost = strings.Repeat("(", 999) + "a" + strings.Repeat(")", 999)

func TestFilterUnmarshal(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    Filter
		wantErr string
	}{
		{
			name:  "allow and deny",
			input: "allow_cidrs: [10.0.0.0/8]\ndeny_cidrs: [10.0.0.5/32, \"::1/128\"]",
			want: Filter{
				AllowCIDRs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
				DenyCIDRs:  []netip.Prefix{netip.MustParsePrefix("10.0.0.5/32"), netip.MustParsePrefix("::1/128")},
			},
		},
		{name: "empty", input: "{}", want: Filter{}},
		{name: "bare ipv4", input: "deny_cidrs: [10.0.0.5]", wantErr: `deny_cidrs: "10.0.0.5" is not a CIDR, write "10.0.0.5/32"`},
		{name: "bare ipv6", input: "allow_cidrs: [\"::1\"]", wantErr: `allow_cidrs: "::1" is not a CIDR, write "::1/128"`},
		{name: "host bits", input: "allow_cidrs: [10.0.0.5/8]", wantErr: `allow_cidrs: "10.0.0.5/8" has host bits set, write "10.0.0.0/8" or "10.0.0.5/32"`},
		{name: "ipv4-mapped", input: "deny_cidrs: [\"::ffff:127.0.0.0/104\"]", wantErr: `deny_cidrs: "::ffff:127.0.0.0/104" is an IPv4-mapped prefix, write "127.0.0.0/8"`},
		{name: "ipv4-mapped host bits", input: "allow_cidrs: [\"::ffff:10.0.0.5/104\"]", wantErr: `allow_cidrs: "::ffff:10.0.0.5/104" is an IPv4-mapped prefix, write "10.0.0.0/8"`},
		{name: "ipv4-mapped short prefix", input: "deny_cidrs: [\"::ffff:0:0/80\"]", wantErr: `deny_cidrs: "::ffff:0:0/80" has host bits set, write "::/80" or "::ffff:0.0.0.0/128"`},
		{name: "bad prefix length", input: "deny_cidrs: [10.0.0.0/33]", wantErr: "deny_cidrs: netip.ParsePrefix(\"10.0.0.0/33\"): prefix length out of range"},
		{name: "zone", input: "deny_cidrs: [\"fe80::%lo0/10\"]", wantErr: `deny_cidrs: "fe80::%lo0/10" has an IPv6 zone, remove it`},
		{name: "null cidr", input: "deny_cidrs: [~]", wantErr: "deny_cidrs: empty entry"},
		{name: "null cidr block item", input: "allow_cidrs:\n  -\n", wantErr: "allow_cidrs: empty entry"},
		{name: "null host", input: "deny_hosts: [~]", wantErr: "deny_hosts: empty entry"},
		{name: "empty host", input: "allow_hosts: [\"\"]", wantErr: "allow_hosts: empty entry"},
		{name: "bad host regexp", input: "deny_hosts: [\"(\"]", wantErr: "deny_hosts: \"(\": error parsing regexp: missing closing ): `(`"},
		{name: "host escapes anchor", input: "allow_hosts: [\"foo)|(bar\"]", wantErr: "allow_hosts: \"foo)|(bar\": error parsing regexp: unexpected ): `foo)|(bar`"},
		{name: "unknown field", input: "deny_cidr: [127.0.0.0/8]", wantErr: "yaml: unmarshal errors:\n  line 1: field deny_cidr not found in type config.filterYAML"},
		// The anchor group adds 1 nesting level, so this entry compiles alone but not anchored.
		{name: "host too deep once anchored", input: "allow_hosts: ['" + deepHost + "']", wantErr: "allow_hosts: \"" + deepHost + "\": error parsing regexp: expression nests too deeply: `^(?i:" + deepHost + ")$`"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var got Filter
			dec := yaml.NewDecoder(strings.NewReader(tc.input))
			dec.KnownFields(true)
			err := dec.Decode(&got)
			if tc.wantErr != "" {
				if err == nil || err.Error() != tc.wantErr {
					t.Fatalf("error = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestFilterRoundTrip(t *testing.T) {
	var m Module
	in := "prober: tcp\nfilter:\n  deny_cidrs: [127.0.0.0/8]\n  allow_hosts: ['.*\\.example\\.com']\n"
	if err := yaml.Unmarshal([]byte(in), &m); err != nil {
		t.Fatal(err)
	}
	out, err := yaml.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "filter:\n    deny_cidrs:\n        - 127.0.0.0/8\n    allow_hosts:\n        - .*\\.example\\.com\n") {
		t.Fatalf("marshaled module does not contain the filter:\n%s", out)
	}
}

func TestFilterRules(t *testing.T) {
	// Without lists there is no filter, so the probe output stays as before.
	if f := (Filter{}).Rules(); f != nil {
		t.Fatalf("Rules = %v, want nil without lists", f)
	}
	all := "allow_cidrs: [192.0.2.0/24]\ndeny_cidrs: [192.0.2.1/32]\nallow_hosts: ['.*\\.example\\.com']\ndeny_hosts: ['bad\\.example\\.com']"
	tests := []struct {
		name     string
		in       string
		host     string
		addr     string
		rejected bool
	}{
		// Each list turns the filter on by itself.
		{name: "allow_cidrs only", in: "allow_cidrs: [192.0.2.0/24]", addr: "198.51.100.1:80", rejected: true},
		{name: "deny_cidrs only", in: "deny_cidrs: [192.0.2.0/24]", addr: "192.0.2.1:80", rejected: true},
		{name: "allow_hosts only", in: "allow_hosts: ['good']", host: "bad", rejected: true},
		{name: "deny_hosts only", in: "deny_hosts: ['bad']", host: "bad", rejected: true},
		{name: "second deny_hosts entry", in: "deny_hosts: ['other', 'bad']", host: "bad", rejected: true},
		{name: "allowed host", in: all, host: "a.example.com"},
		{name: "denied host", in: all, host: "bad.example.com", rejected: true},
		{name: "other host", in: all, host: "example.net", rejected: true},
		// Entries are anchored at both ends and ignore case.
		{name: "allowed host upper case", in: all, host: "A.EXAMPLE.COM"},
		{name: "allowed host with suffix", in: all, host: "a.example.com.evil.org", rejected: true},
		{name: "denied host with prefix", in: all, host: "notbad.example.com"},
		{name: "allowed address", in: all, addr: "192.0.2.2:80"},
		{name: "denied address", in: all, addr: "192.0.2.1:80", rejected: true},
		{name: "other address", in: all, addr: "198.51.100.1:80", rejected: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var s Filter
			if err := yaml.Unmarshal([]byte(tc.in), &s); err != nil {
				t.Fatal(err)
			}
			f := s.Rules()
			if f == nil {
				t.Fatal("Rules = nil, want a filter")
			}
			var err error
			if tc.host != "" {
				err = f.Target(context.Background(), tc.host)
			} else {
				err = f.Dial(context.Background(), netip.MustParseAddrPort(tc.addr))
			}
			if (err != nil) != tc.rejected {
				t.Fatalf("err = %v, want rejected %v", err, tc.rejected)
			}
		})
	}
}
