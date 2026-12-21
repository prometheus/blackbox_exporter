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

package prober

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	pconfig "github.com/prometheus/common/config"
	"github.com/prometheus/common/promslog"

	"github.com/prometheus/blackbox_exporter/config"
)

var c = &config.Config{
	Modules: map[string]config.Module{
		"http_2xx": {
			Prober:  "http",
			Timeout: 10 * time.Second,
			HTTP: config.HTTPProbe{
				HTTPClientConfig: pconfig.HTTPClientConfig{
					BearerToken: "mysecret",
				},
			},
		},
	},
}

func TestPrometheusTimeoutHTTP(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		time.Sleep(2 * time.Second)
	}))
	defer ts.Close()

	req, err := http.NewRequest("GET", "?target="+ts.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Prometheus-Scrape-Timeout-Seconds", "1")

	rr := httptest.NewRecorder()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		Handler(w, r, c, promslog.NewNopLogger(), &ResultHistory{}, 0.5, nil, nil, &promslog.Config{})
	})

	handler.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusOK {
		t.Errorf("probe request handler returned wrong status code: %v, want %v", status, http.StatusOK)
	}

	if !strings.Contains(rr.Body.String(), "probe_timeout_seconds 0.5") {
		t.Errorf("probe failed, response body: %v", rr.Body.String())
	}
}

func TestPrometheusConfigSecretsHidden(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		time.Sleep(2 * time.Second)
	}))
	defer ts.Close()

	req, err := http.NewRequest("GET", "?debug=true&target="+ts.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		Handler(w, r, c, promslog.NewNopLogger(), &ResultHistory{}, 0.5, nil, nil, &promslog.Config{})
	})
	handler.ServeHTTP(rr, req)

	body := rr.Body.String()
	if strings.Contains(body, "mysecret") {
		t.Errorf("Secret exposed in debug config output: %v", body)
	}
	if !strings.Contains(body, "<secret>") {
		t.Errorf("Hidden secret missing from debug config output: %v", body)
	}
}

func TestDebugOutputSecretsHidden(t *testing.T) {
	module := c.Modules["http_2xx"]
	out := DebugOutput(&module, &bytes.Buffer{}, prometheus.NewRegistry())

	if strings.Contains(out, "mysecret") {
		t.Errorf("Secret exposed in debug output: %v", out)
	}
	if !strings.Contains(out, "<secret>") {
		t.Errorf("Hidden secret missing from debug output: %v", out)
	}
}

func TestDebugOutputScrapeLoggerLevels(t *testing.T) {
	tests := map[string]struct {
		level               string
		debug               bool
		debugCheck          string
		infoCheck           string
		debugExpected       bool
		bufferDebugExpected bool
	}{
		"info_level":             {level: "info", debugCheck: "level=DEBUG", infoCheck: "level=INFO", debugExpected: false, bufferDebugExpected: false},
		"info_level_debug_param": {level: "info", debug: true, debugCheck: "level=DEBUG", infoCheck: "level=INFO", debugExpected: false, bufferDebugExpected: true},
		"debug_level":            {level: "debug", debugCheck: "level=DEBUG", infoCheck: "level=INFO", debugExpected: true, bufferDebugExpected: true},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			lvl := promslog.NewLevel()
			lvl.Set(tc.level)
			var buf bytes.Buffer
			c := &promslog.Config{
				Level:  lvl,
				Writer: &buf,
			}

			sl := newScrapeLogger(c, "http_2xx", "prometheus.io", tc.debug)
			slLogger := slog.New(sl)
			slLogger.Info("info test")
			slLogger.Debug("debug test")
			out := buf.String()

			// Info log should always be present.
			if !strings.Contains(out, tc.infoCheck) {
				t.Errorf("Expected info level log, but none found. Logs: %s\n", out)
			}

			// Debug log should only be present if debug is enabled.
			if tc.debugExpected {
				if !strings.Contains(out, tc.debugCheck) {
					t.Errorf("Expected debug level log, but none found. Logs: %s\n", out)
				}
			} else {
				if strings.Contains(out, tc.debugCheck) {
					t.Errorf("Expected no debug level log, but a debug level entry was found. Logs: %s\n", out)
				}
			}

			if got := strings.Contains(sl.buffer.String(), tc.debugCheck); got != tc.bufferDebugExpected {
				t.Errorf("Debug level log in buffer = %v, want %v. Logs: %s\n", got, tc.bufferDebugExpected, sl.buffer.String())
			}
		})
	}
}

func TestDebugParamKeepsFullTrail(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer ts.Close()

	tests := map[string]struct {
		query         string
		debugExpected bool
	}{
		"scrape":     {query: "?target=" + ts.URL, debugExpected: false},
		"debug=true": {query: "?debug=true&target=" + ts.URL, debugExpected: true},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			lvl := promslog.NewLevel()
			lvl.Set("info")
			var stderr bytes.Buffer
			rh := &ResultHistory{MaxResults: 1}
			req := httptest.NewRequest(http.MethodGet, "/probe"+tc.query, nil)
			w := httptest.NewRecorder()
			Handler(w, req, c, promslog.NewNopLogger(), rh, 0.5, nil, nil, &promslog.Config{Level: lvl, Writer: &stderr})

			if strings.Contains(stderr.String(), "level=DEBUG") {
				t.Errorf("Expected no debug level log on stderr. Logs: %s\n", stderr.String())
			}
			if got := strings.Contains(rh.List()[0].DebugOutput, "level=DEBUG"); got != tc.debugExpected {
				t.Errorf("Debug level log in history = %v, want %v. Logs: %s\n", got, tc.debugExpected, rh.List()[0].DebugOutput)
			}
			if got := strings.Contains(w.Body.String(), "level=DEBUG"); got != tc.debugExpected {
				t.Errorf("Debug level log in response = %v, want %v. Body: %s\n", got, tc.debugExpected, w.Body.String())
			}
		})
	}
}

func TestTimeoutIsSetCorrectly(t *testing.T) {
	tests := []struct {
		inModuleTimeout     time.Duration
		inPrometheusTimeout string
		inOffset            float64
		outTimeout          float64
	}{
		{0 * time.Second, "15", 0.5, 14.5},
		{0 * time.Second, "15", 0, 15},
		{20 * time.Second, "15", 0.5, 14.5},
		{20 * time.Second, "15", 0, 15},
		{5 * time.Second, "15", 0, 5},
		{5 * time.Second, "15", 0.5, 5},
		{10 * time.Second, "", 0.5, 10},
		{10 * time.Second, "10", 0.5, 9.5},
		{9500 * time.Millisecond, "", 0.5, 9.5},
		{9500 * time.Millisecond, "", 1, 9.5},
		{0 * time.Second, "", 0.5, 119.5},
		{0 * time.Second, "", 0, 120},
	}

	for _, v := range tests {
		request, _ := http.NewRequest("GET", "", nil)
		request.Header.Set("X-Prometheus-Scrape-Timeout-Seconds", v.inPrometheusTimeout)
		module := config.Module{
			Timeout: v.inModuleTimeout,
		}

		timeout, _ := getTimeout(request, module, v.inOffset)
		if timeout != v.outTimeout {
			t.Errorf("timeout is incorrect: %v, want %v", timeout, v.outTimeout)
		}
	}
}

func TestHostnameParam(t *testing.T) {
	headers := map[string]string{}
	c := &config.Config{
		Modules: map[string]config.Module{
			"http_2xx": {
				Prober:  "http",
				Timeout: 10 * time.Second,
				HTTP: config.HTTPProbe{
					Headers:            headers,
					IPProtocolFallback: true,
				},
			},
		},
	}

	// check that 'hostname' parameter make its way to Host header
	hostname := "foo.example.com"

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != hostname {
			t.Errorf("Unexpected Host: expected %q, got %q.", hostname, r.Host)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	requrl := fmt.Sprintf("?debug=true&hostname=%s&target=%s", hostname, ts.URL)

	req, err := http.NewRequest("GET", requrl, nil)
	if err != nil {
		t.Fatal(err)
	}

	rr := httptest.NewRecorder()

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		Handler(w, r, c, promslog.NewNopLogger(), &ResultHistory{}, 0.5, nil, nil, &promslog.Config{})
	})

	handler.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusOK {
		t.Errorf("probe request handler returned wrong status code: %v, want %v", status, http.StatusOK)
	}

	// check that ts got the request to perform header check
	if !strings.Contains(rr.Body.String(), "probe_success 1") {
		t.Errorf("probe failed, response body: %v", rr.Body.String())
	}

	// check that host header both in config and in parameter will result in 400
	c.Modules["http_2xx"].HTTP.Headers["Host"] = hostname + ".something"

	handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		Handler(w, r, c, promslog.NewNopLogger(), &ResultHistory{}, 0.5, nil, nil, &promslog.Config{})
	})

	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusBadRequest {
		t.Errorf("probe request handler returned wrong status code: %v, want %v", status, http.StatusBadRequest)
	}
}

func TestTCPHostnameParam(t *testing.T) {
	c := &config.Config{
		Modules: map[string]config.Module{
			"tls_connect": {
				Prober:  "tcp",
				Timeout: 10 * time.Second,
				TCP: config.TCPProbe{
					TLS:        true,
					IPProtocol: "ip4",
					TLSConfig:  pconfig.TLSConfig{InsecureSkipVerify: true},
				},
			},
		},
	}

	// check that 'hostname' parameter make its way to server_name in the tls_config
	hostname := "foo.example.com"

	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != hostname {
			t.Errorf("Unexpected Host: expected %q, got %q.", hostname, r.Host)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	requrl := fmt.Sprintf("?module=tls_connect&debug=true&hostname=%s&target=%s", hostname, ts.Listener.Addr().(*net.TCPAddr).IP.String()+":"+strconv.Itoa(ts.Listener.Addr().(*net.TCPAddr).Port))

	req, err := http.NewRequest("GET", requrl, nil)
	if err != nil {
		t.Fatal(err)
	}

	rr := httptest.NewRecorder()

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		Handler(w, r, c, promslog.NewNopLogger(), &ResultHistory{}, 0.5, nil, nil, &promslog.Config{})
	})

	handler.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusOK {
		t.Errorf("probe request handler returned wrong status code: %v, want %v", status, http.StatusOK)
	}

	// check debug output to confirm the server_name is set in tls_config and matches supplied hostname
	if !strings.Contains(rr.Body.String(), "server_name: "+hostname) {
		t.Errorf("probe failed, response body: %v", rr.Body.String())
	}
}

func TestHandlerModuleFilter(t *testing.T) {
	secretDeny := config.Filter{DenyHosts: []config.Regexp{config.MustNewRegexp(`^(?i:secret\.example\.com)$`)}}
	c := &config.Config{
		Modules: map[string]config.Module{
			"tcp_filter": {
				Prober:  "tcp",
				Timeout: 10 * time.Second,
				TCP:     config.TCPProbe{IPProtocol: "ip4"},
				Filter:  loopbackDeny,
			},
			"tcp_host_filter": {
				Prober:  "tcp",
				Timeout: 10 * time.Second,
				TCP:     config.TCPProbe{IPProtocol: "ip4"},
				Filter:  secretDeny,
			},
			"http_host_filter": {
				Prober:  "http",
				Timeout: 10 * time.Second,
				HTTP:    config.HTTPProbe{IPProtocol: "ip4"},
				Filter:  secretDeny,
			},
		},
	}
	ts := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer ts.Close()
	tcpTarget := serveTCP(t, nil)
	tests := []struct {
		name   string
		module string
		target string
		host   string
		want   []string
	}{
		{name: "tcp address", module: "tcp_filter", target: tcpTarget, want: []string{`probe_failed_due_to_filter{prober="tcp"} 1`, "probe_success 0"}},
		{name: "tcp denied hostname", module: "tcp_host_filter", target: tcpTarget, host: "secret.example.com", want: []string{`probe_failed_due_to_filter{prober="tcp"} 1`, "probe_success 0"}},
		{name: "tcp other hostname", module: "tcp_host_filter", target: tcpTarget, host: "other.example.com", want: []string{`probe_failed_due_to_filter{prober="tcp"} 0`, "probe_success 1"}},
		{name: "http denied hostname", module: "http_host_filter", target: ts.URL, host: "secret.example.com", want: []string{`probe_failed_due_to_filter{prober="http"} 1`, "probe_success 0"}},
		{name: "http denied hostname with port", module: "http_host_filter", target: ts.URL, host: "secret.example.com:8080", want: []string{`probe_failed_due_to_filter{prober="http"} 1`, "probe_success 0"}},
		{name: "http other hostname", module: "http_host_filter", target: ts.URL, host: "other.example.com", want: []string{`probe_failed_due_to_filter{prober="http"} 0`, "probe_success 1"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest("GET", "?module="+tc.module+"&target="+url.QueryEscape(tc.target)+"&hostname="+tc.host, nil)
			if err != nil {
				t.Fatal(err)
			}
			rr := httptest.NewRecorder()
			Handler(rr, req, c, promslog.NewNopLogger(), &ResultHistory{}, 0.5, nil, nil, &promslog.Config{})
			for _, want := range tc.want {
				if !strings.Contains(rr.Body.String(), want) {
					t.Errorf("response body has no %q: %v", want, rr.Body.String())
				}
			}
		})
	}
}

func TestURLDecoding(t *testing.T) {
	c := &config.Config{
		Modules: map[string]config.Module{
			"http_2xx": {
				Prober:  "http",
				Timeout: 10 * time.Second,
				HTTP: config.HTTPProbe{
					IPProtocolFallback: true,
				},
			},
		},
	}

	// Create a test server that records the request URI it receives.
	var (
		mu         sync.Mutex
		requestURI string
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requestURI = r.RequestURI
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	tsHost, tsPort, _ := net.SplitHostPort(strings.TrimPrefix(ts.URL, "http://"))

	tests := []struct {
		name          string
		targetParam   string
		requestURI    string
		shouldSucceed bool
	}{
		{
			// Normal target without any encoding
			name:          "normal_target",
			targetParam:   ts.URL,
			requestURI:    "/",
			shouldSucceed: true,
		},
		{
			// Double-encoded colon in port: %253A -> %3A -> :
			// This happens when clients like Prometheus/Alloy encode an already-encoded URL
			// e.g., http://127.0.0.1%253A8080 -> http://127.0.0.1:8080
			name:          "double_encoded_colon_in_port",
			targetParam:   fmt.Sprintf("http://%s%%253A%s", tsHost, tsPort),
			requestURI:    "/",
			shouldSucceed: true,
		},
		{
			// Encoded colon in path: %3A should be decoded to :
			// e.g., http://example.com/api/v1%3Alatest -> http://example.com/api/v1:latest
			name:          "encoded_colon_in_path",
			targetParam:   fmt.Sprintf("http://%s:%s/api/v1%%3Alatest", tsHost, tsPort),
			requestURI:    "/api/v1:latest",
			shouldSucceed: true,
		},
		{
			// Fully encoded URL (scheme, host, port, path all encoded)
			// http%3A%2F%2Fhost%3Aport%2Fpath -> http://host:port/path
			name:          "fully_encoded_url",
			targetParam:   fmt.Sprintf("http%%3A%%2F%%2F%s%%3A%s%%2Fpath", tsHost, tsPort),
			requestURI:    "/path",
			shouldSucceed: true,
		},
		{
			// Escapes that are part of the target URL must reach the server
			// unchanged, so %2F in a path segment must stay encoded.
			name:          "encoded_slash_in_path",
			targetParam:   url.QueryEscape(ts.URL + "/api/v4/projects/group%2Fproject"),
			requestURI:    "/api/v4/projects/group%2Fproject",
			shouldSucceed: true,
		},
		{
			// A literal + in the query must not become a space.
			name:          "plus_in_query",
			targetParam:   url.QueryEscape(ts.URL + "/health?token=ab+cd"),
			requestURI:    "/health?token=ab+cd",
			shouldSucceed: true,
		},
		{
			// An encoded percent sign must not be decoded into an invalid escape.
			name:          "encoded_percent_in_path",
			targetParam:   url.QueryEscape(ts.URL + "/download/100%25"),
			requestURI:    "/download/100%25",
			shouldSucceed: true,
		},
		{
			// A double-encoded host:port parses with an empty host
			name:          "double_encoded_host_port",
			targetParam:   fmt.Sprintf("%s%%253A%s", tsHost, tsPort),
			requestURI:    "/",
			shouldSucceed: true,
		},
		{
			// A fully double-encoded URL parses with an empty host too.
			name:          "double_encoded_url",
			targetParam:   url.QueryEscape(url.QueryEscape(ts.URL + "/?q=a%2Bb")),
			requestURI:    "/?q=a%2Bb",
			shouldSucceed: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mu.Lock()
			requestURI = ""
			mu.Unlock()

			requrl := fmt.Sprintf("?debug=true&target=%s&module=http_2xx", tc.targetParam)
			req, err := http.NewRequest("GET", requrl, nil)
			if err != nil {
				t.Fatal(err)
			}

			rr := httptest.NewRecorder()
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				Handler(w, r, c, promslog.NewNopLogger(), &ResultHistory{}, 0.5, nil, nil, &promslog.Config{})
			})

			handler.ServeHTTP(rr, req)

			if tc.shouldSucceed {
				if status := rr.Code; status != http.StatusOK {
					t.Errorf("probe request handler returned wrong status code: %v, want %v", status, http.StatusOK)
				}
				if !strings.Contains(rr.Body.String(), "probe_success 1") {
					t.Errorf("probe should have succeeded but failed, response body: %v", rr.Body.String())
				}
				mu.Lock()
				got := requestURI
				mu.Unlock()
				if got != tc.requestURI {
					t.Errorf("server received request URI %q, want %q", got, tc.requestURI)
				}
			} else {
				if strings.Contains(rr.Body.String(), "probe_success 1") {
					t.Errorf("probe should have failed but succeeded, response body: %v", rr.Body.String())
				}
			}
		})
	}
}

// targetFilter rejects every target and fails the test on any dial.
type targetFilter struct {
	t    *testing.T
	host string
}

func (f *targetFilter) Target(_ context.Context, host string) error {
	f.host = host
	return errors.New("target denied")
}

func (f *targetFilter) Dial(context.Context, netip.AddrPort) error {
	f.t.Error("Dial ran after Target rejected the target")
	return nil
}

func TestProbersFilterTarget(t *testing.T) {
	tests := []struct {
		prober string
		// target must parse, because each prober parses it before the check.
		target string
		// wantHost is the host the filter checks. Empty means the prober skips the filter.
		wantHost string
	}{
		{prober: "http", target: "127.0.0.1:1", wantHost: "127.0.0.1"},
		{prober: "tcp", target: "127.0.0.1:1", wantHost: "127.0.0.1"},
		{prober: "icmp", target: "127.0.0.1", wantHost: "127.0.0.1"},
		{prober: "dns", target: "127.0.0.1:1", wantHost: "127.0.0.1"},
		{prober: "grpc", target: "127.0.0.1:1", wantHost: "127.0.0.1"},
		{prober: "websocket", target: "ws://127.0.0.1:1", wantHost: "127.0.0.1"},
		// Unix probes do not support filters.
		{prober: "unix", target: "/nonexistent.sock"},
	}
	if len(tests) != len(Probers) {
		t.Fatalf("%d test cases for %d probers, add a case for the new prober", len(tests), len(Probers))
	}

	for _, test := range tests {
		t.Run(test.prober, func(t *testing.T) {
			f := &targetFilter{t: t}
			registry := prometheus.NewRegistry()
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			if Probers[test.prober](context.Background(), test.target, config.Module{Prober: test.prober}, registry, logger, f) {
				t.Fatal("probe succeeded with a rejected target")
			}
			if f.host != test.wantHost {
				t.Errorf("target host = %q, want %q", f.host, test.wantHost)
			}

			filtered := test.wantHost != ""
			// Zero-value modules fail for other reasons too, so the log proves the filter stopped the probe.
			if got := strings.Contains(logs.String(), "Target rejected by filter"); got != filtered {
				t.Errorf("target rejected log = %v, want %v, logs:\n%s", got, filtered, logs.String())
			}
			mfs, err := registry.Gather()
			if err != nil {
				t.Fatal(err)
			}
			v, found := getMetricWithLabels(mfs, "probe_failed_due_to_filter", map[string]string{"prober": test.prober})
			if found != filtered || (found && v != 1) {
				t.Errorf("probe_failed_due_to_filter = %v (found=%v), want found=%v and 1", v, found, filtered)
			}
		})
	}
}
