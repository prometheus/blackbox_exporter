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

func TestGRPCServerStreamConfig(t *testing.T) {
	tests := []struct {
		name            string
		yaml            string
		wantErr         string
		wantMethod      string
		wantMinMessages int
	}{
		{
			name: "valid method with default min_messages",
			yaml: `
modules:
  grpc_stream:
    prober: grpc
    grpc:
      method: "example.v1.Feed/Subscribe"
`,
			wantMethod:      "example.v1.Feed/Subscribe",
			wantMinMessages: 0,
		},
		{
			name: "valid method with leading slash and min_messages",
			yaml: `
modules:
  grpc_stream:
    prober: grpc
    grpc:
      method: "/example.v1.Feed/Subscribe"
      min_messages: 3
`,
			wantMethod:      "/example.v1.Feed/Subscribe",
			wantMinMessages: 3,
		},
		{
			name: "negative min_messages",
			yaml: `
modules:
  grpc_stream:
    prober: grpc
    grpc:
      method: "example.v1.Feed/Subscribe"
      min_messages: -1
`,
			wantErr: "min_messages cannot be negative",
		},
		{
			name: "min_messages without method",
			yaml: `
modules:
  grpc_stream:
    prober: grpc
    grpc:
      min_messages: 2
`,
			wantErr: "min_messages requires method to be set",
		},
		{
			name: "service and method mutually exclusive",
			yaml: `
modules:
  grpc_stream:
    prober: grpc
    grpc:
      service: "my.service"
      method: "example.v1.Feed/Subscribe"
`,
			wantErr: "service and method are mutually exclusive",
		},
		{
			name: "invalid method missing slash",
			yaml: `
modules:
  grpc_stream:
    prober: grpc
    grpc:
      method: "InvalidMethod"
`,
			wantErr: `invalid gRPC method "InvalidMethod": expected format "service/method"`,
		},
		{
			name: "invalid method extra slash",
			yaml: `
modules:
  grpc_stream:
    prober: grpc
    grpc:
      method: "a/b/c"
`,
			wantErr: `invalid gRPC method "a/b/c": expected format "service/method"`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var cfg Config
			err := yaml.Unmarshal([]byte(tc.yaml), &cfg)
			if tc.wantErr != "" {
				if err == nil || err.Error() != tc.wantErr {
					t.Fatalf("yaml.Unmarshal() error = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("yaml.Unmarshal() unexpected error: %v", err)
			}
			mod := cfg.Modules["grpc_stream"]
			if mod.GRPC.Method != tc.wantMethod {
				t.Errorf("Method = %q, want %q", mod.GRPC.Method, tc.wantMethod)
			}
			if mod.GRPC.MinMessages != tc.wantMinMessages {
				t.Errorf("MinMessages = %d, want %d", mod.GRPC.MinMessages, tc.wantMinMessages)
			}
		})
	}
}
