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
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"os"
	"reflect"
	"runtime"
	"runtime/pprof"
	"strings"
	"syscall"
	"testing"
	"time"

	promconfig "github.com/prometheus/common/config"
	"github.com/prometheus/common/promslog"

	"github.com/gorilla/websocket"
	"github.com/prometheus/client_golang/prometheus"
	"go.yaml.in/yaml/v3"

	"github.com/prometheus/blackbox_exporter/config"
)

func TestCostructHeadersFromConfig(t *testing.T) {
	usernameFile := "/tmp/username_file_test"
	passwordFile := "/tmp/password_file_test"

	if err := os.WriteFile(usernameFile, []byte("user_from_file"), 0o644); err != nil {
		t.Fatalf("Failed to create username file: %v", err)
	}
	defer os.Remove(usernameFile)

	if err := os.WriteFile(passwordFile, []byte("password_from_file"), 0o644); err != nil {
		t.Fatalf("Failed to create password file: %v", err)
	}
	defer os.Remove(passwordFile)

	headerFile := "/tmp/header_file_test"
	if err := os.WriteFile(headerFile, []byte("header_value_from_file"), 0o644); err != nil {
		t.Fatalf("Failed to create header file: %v", err)
	}
	defer os.Remove(headerFile)

	logger := promslog.NewNopLogger()
	testConfig := config.WebsocketProbe{
		HTTPClientConfig: promconfig.HTTPClientConfig{
			BasicAuth: &promconfig.BasicAuth{
				Username: "user",
				Password: "password",
			},
		},
		Headers: promconfig.Headers{
			Headers: map[string]promconfig.Header{
				"X-Custom-Header": {
					Values: []string{"custom_value"},
				},
			},
		},
	}
	testCases := []map[string]any{
		{
			"test": testConfig,
			"expected": map[string][]string{
				"Authorization":   {"Basic " + base64.StdEncoding.EncodeToString([]byte("user:password"))},
				"X-Custom-Header": {"custom_value"},
			},
		},
		{
			"test": config.WebsocketProbe{
				HTTPClientConfig: promconfig.HTTPClientConfig{
					BasicAuth: &promconfig.BasicAuth{
						UsernameFile: usernameFile,
						PasswordFile: passwordFile,
					},
				},
			},
			"expected": map[string][]string{
				"Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte("user_from_file:password_from_file"))},
			},
		},
		{
			"test": config.WebsocketProbe{
				Headers: promconfig.Headers{
					Headers: map[string]promconfig.Header{
						"X-Header-From-File": {
							Files: []string{headerFile},
						},
					},
				},
			},
			"expected": map[string][]string{
				"X-Header-From-File": {"header_value_from_file"},
			},
		},
	}
	for _, tc := range testCases {
		actual := constructHeadersFromConfig(tc["test"].(config.WebsocketProbe), logger)
		expected := tc["expected"].(map[string][]string)
		if !reflect.DeepEqual(actual, expected) {
			t.Errorf("Expected %v, got %v", expected, actual)
		}
	}
}

func TestProbeWebsocket(t *testing.T) {
	regexp1, err := config.NewRegexp("incoming_(.+)")
	if err != nil {
		t.Errorf("Failed to create regexp: %v", err)
	}
	regexp2, err := config.NewRegexp("^passed")
	if err != nil {
		t.Errorf("Failed to create regexp: %v", err)
	}
	regexp3, err := config.NewRegexp("^someotherstring")
	if err != nil {
		t.Errorf("Failed to create regexp: %v", err)
	}

	type testCase struct {
		url             string
		ctx             context.Context
		module          config.Module
		expected        map[string]float64
		expectedSuccess bool
	}

	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upgrader := websocket.Upgrader{}

		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Errorf("Failed to upgrade connection: %v", err)
		}
		defer conn.Close()

		conn.WriteMessage(websocket.TextMessage, []byte("incoming_test"))
		_, message, err := conn.ReadMessage()
		if err != nil {
			t.Errorf("Failed to read message: %v", err)
			return
		}
		if string(message) != "outgoing_test" {
			t.Errorf("Expected: %v, got: %v", "outgoing_test", string(message))
		}
		conn.WriteMessage(websocket.TextMessage, []byte("passed"))
	}))
	defer s.Close()
	url := strings.Replace(s.URL, "http://", "ws://", 1)

	// Test with TLS. To check that certificate checking is skipped
	sSSL := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upgrader := websocket.Upgrader{}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Errorf("Failed to upgrade connection: %v", err)
		}
		defer conn.Close()
	}))
	defer sSSL.Close()
	sURL := strings.Replace(sSSL.URL, "https://", "wss://", 1)

	sSSLExchange := httptest.NewTLSServer(s.Config.Handler)
	defer sSSLExchange.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	testCases := []testCase{
		{
			url: strings.Replace(sSSLExchange.URL, "https://", "wss://", 1),
			ctx: ctx,
			module: config.Module{
				Websocket: config.WebsocketProbe{
					IPProtocolFallback: true,
					HTTPClientConfig: promconfig.HTTPClientConfig{
						TLSConfig: promconfig.TLSConfig{InsecureSkipVerify: true},
					},
					QueryResponse: []config.QueryResponse{
						{Expect: regexp1, Send: "outgoing_${1}"},
						{Expect: regexp2},
					},
				},
			},
			expected: map[string]float64{
				"probe_websocket_status_code":         101,
				"probe_websocket_connection_upgraded": 1,
				"probe_websocket_failed_due_to_regex": 0,
			},
			expectedSuccess: true,
		},
		{
			url: url,
			ctx: ctx,
			module: config.Module{
				Websocket: config.WebsocketProbe{
					IPProtocolFallback: true,
					QueryResponse: []config.QueryResponse{
						{
							Expect: regexp1,
							Send:   "outgoing_${1}",
						},
						{
							Expect: regexp2,
						},
					},
				},
			},
			expected: map[string]float64{
				"probe_websocket_status_code":         101,
				"probe_websocket_connection_upgraded": 1,
				"probe_websocket_failed_due_to_regex": 0,
			},
			expectedSuccess: true,
		},
		{
			url: url,
			module: config.Module{
				Websocket: config.WebsocketProbe{
					IPProtocolFallback: true,
					QueryResponse: []config.QueryResponse{
						{
							Expect: regexp1,
							Send:   "outgoing_${1}",
						},
						{
							Expect: regexp3,
						},
					},
				},
			},
			expected: map[string]float64{
				"probe_websocket_status_code":         101,
				"probe_websocket_connection_upgraded": 1,
				"probe_websocket_failed_due_to_regex": 1,
			},
			expectedSuccess: false,
		},
		{
			url: sURL,
			module: config.Module{
				Websocket: config.WebsocketProbe{
					IPProtocolFallback: true,
					HTTPClientConfig: promconfig.HTTPClientConfig{
						Authorization: &promconfig.Authorization{
							Credentials: "test_token",
						},
						TLSConfig: promconfig.TLSConfig{InsecureSkipVerify: true},
					},
					Headers: promconfig.Headers{
						Headers: map[string]promconfig.Header{
							"X-Should-Be-Sent": {
								Values: []string{"true"},
							},
						},
					},
				},
			},
			expected: map[string]float64{
				"probe_websocket_status_code":         101,
				"probe_websocket_connection_upgraded": 1,
			},
			expectedSuccess: true,
		},
		{
			url: url,
			module: config.Module{
				Websocket: config.WebsocketProbe{
					IPProtocol:         "ip4",
					IPProtocolFallback: true,
					QueryResponse: []config.QueryResponse{
						{
							Expect: regexp1,
							Send:   "outgoing_${1}",
						},
						{
							Expect: regexp2,
						},
					},
				},
			},
			expected: map[string]float64{
				"probe_websocket_status_code":         101,
				"probe_websocket_connection_upgraded": 1,
				"probe_websocket_failed_due_to_regex": 0,
			},
			expectedSuccess: true,
		},
	}

	log := promslog.NewNopLogger()

	for _, tc := range testCases {
		registry := prometheus.NewRegistry()
		ctx := tc.ctx
		if ctx == nil {
			ctx = context.Background()
		}

		success := ProbeWebsocket(ctx, tc.url, tc.module, registry, log)

		if success != tc.expectedSuccess {
			t.Errorf("Expected success: %v, got: %v", tc.expectedSuccess, success)
		}

		mf, err := registry.Gather()
		if err != nil {
			t.Errorf("Failed to gather metrics: %v", err)
		}

		checkRegistryResults(tc.expected, mf, t)

		// Verify duration metrics exist and are non-negative
		for _, metric := range mf {
			if metric.GetName() == "probe_websocket_duration_seconds" {
				if len(metric.Metric) == 0 {
					t.Errorf("probe_websocket_duration_seconds has no metrics")
				}
				for _, m := range metric.Metric {
					if m.GetGauge().GetValue() < 0 {
						t.Errorf("probe_websocket_duration_seconds has negative value")
					}
					foundPhase := false
					for _, label := range m.GetLabel() {
						if label.GetName() == "phase" {
							foundPhase = true
							if label.GetValue() == "" {
								t.Errorf("probe_websocket_duration_seconds has empty phase label")
							}
						}
					}
					if !foundPhase {
						t.Errorf("probe_websocket_duration_seconds missing phase label")
					}
				}
			}
		}
	}
}

func TestWebsocketQueryResponseRespectsContext(t *testing.T) {
	expect, err := config.NewRegexp("^hello$")
	if err != nil {
		t.Fatal(err)
	}
	for _, secure := range []bool{false, true} {
		for _, operation := range []string{"read_first", "read_second", "write", "close"} {
			if operation == "close" && !secure {
				continue // Only TLS teardown sends a close notification.
			}
			for _, termination := range []string{"timeout", "cancel", "cancel_without_deadline"} {
				t.Run(fmt.Sprintf("tls=%t/%s/%s", secure, operation, termination), func(t *testing.T) {
					ready := make(chan error, 1)
					accepted := make(chan *websocket.Conn, 1)
					peerClosed := make(chan error, 1)
					peerDone := make(chan struct{})
					drainWrites := make(chan struct{}, 1)
					s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						defer close(peerDone)
						upgrader := websocket.Upgrader{}
						conn, err := upgrader.Upgrade(w, r, nil)
						if err != nil {
							ready <- err
							return
						}
						defer conn.Close()
						accepted <- conn
						if operation == "close" {
							raw := conn.NetConn().(*tls.Conn).NetConn().(*net.TCPConn)
							// Keep the queued message from draining before close_notify.
							if err := raw.SetReadBuffer(1024); err != nil {
								ready <- err
								return
							}
							if err := conn.WriteMessage(websocket.TextMessage, []byte("hello")); err != nil {
								ready <- err
								return
							}
							<-drainWrites
							raw.SetReadBuffer(1 << 20)
							// Drain the queued message before observing connection closure.
							_, _, err = conn.ReadMessage()
							if err == nil {
								_, _, err = conn.ReadMessage()
							}
							peerClosed <- err
							return
						}
						if operation == "write" {
							raw := conn.NetConn()
							if secure {
								raw = raw.(*tls.Conn).NetConn()
							}
							if err := raw.(*net.TCPConn).SetReadBuffer(64 << 10); err != nil {
								ready <- err
								return
							}
							_, reader, err := conn.NextReader()
							if err != nil {
								ready <- err
								return
							}
							_, err = io.ReadFull(reader, make([]byte, 1))
							ready <- err
							// Stop consuming the large message until the probe returns.
							<-drainWrites
							raw.(*net.TCPConn).SetReadBuffer(1 << 20)
							_, err = io.Copy(io.Discard, reader)
							if err != nil {
								peerClosed <- err
								return
							}
						} else {
							if operation == "read_second" {
								if err := conn.WriteMessage(websocket.TextMessage, []byte("hello")); err != nil {
									ready <- err
									return
								}
								_, message, err := conn.ReadMessage()
								if err != nil || string(message) != "next" {
									ready <- fmt.Errorf("first exchange: message=%q, err=%v", message, err)
									return
								}
							}
							// A pong proves the probe has entered ReadMessage, not just dialed.
							conn.SetPongHandler(func(string) error {
								ready <- nil
								return nil
							})
							if err := conn.WriteMessage(websocket.PingMessage, nil); err != nil {
								ready <- err
								return
							}
						}
						_, _, err = conn.ReadMessage()
						peerClosed <- err
					}))
					if secure {
						s.StartTLS()
					} else {
						s.Start()
					}
					defer s.Close()

					ctx, cancel := context.WithTimeout(context.Background(), time.Second)
					if termination == "cancel_without_deadline" {
						cancel()
						ctx, cancel = context.WithCancel(context.Background())
					}
					result := make(chan bool, 1)
					returned := false
					defer func() {
						cancel()
						close(drainWrites)
						select {
						case conn := <-accepted:
							conn.Close()
						default:
						}
						if !returned {
							select {
							case <-result:
							case <-time.After(5 * time.Second):
								t.Error("Probe did not return after peer cleanup")
							}
						}
						select {
						case <-peerDone:
						case <-time.After(5 * time.Second):
							t.Error("Peer handler did not finish after cleanup")
						}
					}()

					queries := []config.QueryResponse{{Expect: expect}}
					switch operation {
					case "read_second":
						queries = append([]config.QueryResponse{{Expect: expect, Send: "next"}}, queries...)
					case "write":
						queries = []config.QueryResponse{{Send: strings.Repeat("x", 8<<20)}}
					case "close":
						queries = append([]config.QueryResponse{{Send: strings.Repeat("x", 64<<10)}}, queries...)
					}
					module := config.Module{Prober: "websocket", Websocket: config.WebsocketProbe{
						IPProtocol: "ip4",
						HTTPClientConfig: promconfig.HTTPClientConfig{
							TLSConfig: promconfig.TLSConfig{InsecureSkipVerify: true},
						},
						QueryResponse: queries,
					}}
					logger := promslog.NewNopLogger()
					if operation == "close" {
						var tcp *net.TCPConn
						ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
							tcp = info.Conn.(*net.TCPConn)
							// Discard queued output on TCP close so the tiny peer window
							// does not delay observing cancellation after the probe returns.
							if err := tcp.SetLinger(0); err != nil {
								t.Error(err)
							}
							if err := tcp.SetWriteBuffer(1 << 20); err != nil {
								t.Error(err)
							}
						}})
						logger = slog.New(&websocketMatchHandler{Handler: slog.DiscardHandler, onMatch: func() {
							// Queue the complete message, then make close_notify hit backpressure.
							ready <- tcp.SetWriteBuffer(1024)
						}})
					}
					go func() {
						target := strings.Replace(s.URL, "http", "ws", 1)
						if operation == "close" {
							var success bool
							pprof.Do(ctx, pprof.Labels("websocket-probe", t.Name()), func(ctx context.Context) {
								success = ProbeWebsocket(ctx, target, module, prometheus.NewRegistry(), logger)
							})
							result <- success
							return
						}
						// Handler adds a deadline and serializes the module into its history.
						// Test deadline-free contexts and large writes directly instead.
						if operation == "write" || termination == "cancel_without_deadline" {
							result <- ProbeWebsocket(ctx, target, module, prometheus.NewRegistry(), promslog.NewNopLogger())
							return
						}
						req := httptest.NewRequest(http.MethodGet, "/probe?module=websocket&target="+url.QueryEscape(target), nil).WithContext(ctx)
						rr := httptest.NewRecorder()
						Handler(rr, req, &config.Config{Modules: map[string]config.Module{"websocket": module}}, promslog.NewNopLogger(), &ResultHistory{}, 0, nil, nil, &promslog.Config{Writer: io.Discard})
						if rr.Code != http.StatusOK {
							t.Errorf("Probe handler returned status %d", rr.Code)
						}
						result <- !strings.Contains(rr.Body.String(), "\nprobe_success 0\n")
					}()
					select {
					case err := <-ready:
						if err != nil {
							t.Fatal(err)
						}
					case <-time.After(5 * time.Second):
						t.Fatal("Peer did not reach the query_response stall")
					}
					if operation == "close" {
						// Observe teardown itself, not just the completed query exchange.
						deadline := time.Now().Add(500 * time.Millisecond)
						for {
							var goroutines bytes.Buffer
							if err := pprof.Lookup("goroutine").WriteTo(&goroutines, 1); err != nil {
								t.Fatal(err)
							}
							found := false
							for stack := range strings.SplitSeq(goroutines.String(), "\n\n") {
								if strings.Contains(stack, fmt.Sprintf("%q:%q", "websocket-probe", t.Name())) && strings.Contains(stack, "crypto/tls.(*Conn).closeNotify") {
									found = true
									break
								}
							}
							if found {
								break
							}
							if time.Now().After(deadline) {
								t.Fatal("Probe did not reach TLS close notification backpressure")
							}
							runtime.Gosched()
						}
					}
					if ctx.Err() != nil {
						t.Fatal("Context expired before the query_response stall")
					}
					select {
					case success := <-result:
						returned = true
						t.Fatalf("Probe returned before cancellation: success=%t", success)
					default:
					}
					if termination != "timeout" {
						cancel()
					}
					<-ctx.Done()
					select {
					case success := <-result:
						returned = true
						if success {
							t.Error("Probe succeeded after context completion")
						}
					case <-time.After(500 * time.Millisecond):
						t.Fatal("Probe remained blocked after context completion")
					}
					drainWrites <- struct{}{}
					select {
					case err := <-peerClosed:
						if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, syscall.ECONNRESET) && !websocket.IsCloseError(err, websocket.CloseAbnormalClosure) {
							t.Errorf("Peer did not observe connection closure: %v", err)
						}
					case <-time.After(5 * time.Second):
						t.Error("Peer did not observe connection closure after probe return")
					}
				})
			}
		}
	}
}

func TestWebsocketQueryResponseStopsWatcher(t *testing.T) {
	for _, secure := range []bool{false, true} {
		for _, exchange := range []string{"success", "mismatch", "read_error", "noop"} {
			t.Run(fmt.Sprintf("tls=%t/%s", secure, exchange), func(t *testing.T) {
				peerDone := make(chan struct{}, 2)
				heldReady := make(chan struct{})
				releaseHeld := make(chan struct{}, 1)
				defer close(releaseHeld)
				s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					defer func() { peerDone <- struct{}{} }()
					upgrader := websocket.Upgrader{}
					conn, err := upgrader.Upgrade(w, r, nil)
					if err != nil {
						t.Error(err)
						return
					}
					defer conn.Close()
					if r.URL.Path == "/held" {
						conn.SetPongHandler(func(string) error {
							close(heldReady)
							<-releaseHeld
							return conn.WriteMessage(websocket.TextMessage, []byte("hello"))
						})
						if err := conn.WriteMessage(websocket.PingMessage, nil); err != nil {
							t.Error(err)
							return
						}
						conn.ReadMessage()
						return
					}
					if exchange == "read_error" {
						return
					}
					if exchange != "noop" {
						if err := conn.WriteMessage(websocket.TextMessage, []byte("hello")); err != nil {
							t.Error(err)
							return
						}
					}
					conn.ReadMessage()
				}))
				if secure {
					s.StartTLS()
				} else {
					s.Start()
				}
				defer s.Close()
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				qr := config.QueryResponse{Expect: config.MustNewRegexp("^hello$")}
				switch exchange {
				case "mismatch":
					qr.Expect = config.MustNewRegexp("^other$")
				case "noop":
					qr = config.QueryResponse{}
				}
				module := config.Module{Websocket: config.WebsocketProbe{
					IPProtocol: "ip4",
					HTTPClientConfig: promconfig.HTTPClientConfig{
						TLSConfig: promconfig.TLSConfig{InsecureSkipVerify: true},
					},
					QueryResponse: []config.QueryResponse{qr},
				}}
				target := strings.Replace(s.URL, "http", "ws", 1)
				heldLabel := t.Name() + "/held"
				heldResult := make(chan bool, 1)
				go func() {
					var success bool
					pprof.Do(ctx, pprof.Labels("websocket-probe", heldLabel), func(ctx context.Context) {
						heldModule := module
						heldModule.Websocket.QueryResponse = []config.QueryResponse{{Expect: config.MustNewRegexp("^hello$")}}
						success = ProbeWebsocket(ctx, target+"/held", heldModule, prometheus.NewRegistry(), promslog.NewNopLogger())
					})
					heldResult <- success
				}()
				select {
				case <-heldReady:
				case <-time.After(5 * time.Second):
					t.Fatal("Sibling probe did not reach its read")
				}
				pprof.Do(ctx, pprof.Labels("websocket-probe", t.Name()), func(ctx context.Context) {
					success := ProbeWebsocket(ctx, target, module, prometheus.NewRegistry(), promslog.NewNopLogger())
					if want := exchange == "success" || exchange == "noop"; success != want {
						t.Errorf("Probe success = %t, want %t", success, want)
					}
				})
				profile := func() string {
					var goroutines bytes.Buffer
					if err := pprof.Lookup("goroutine").WriteTo(&goroutines, 1); err != nil {
						t.Fatal(err)
					}
					return goroutines.String()
				}
				label := func(value string) string { return fmt.Sprintf("%q:%q", "websocket-probe", value) }
				// The stalled sibling is a positive control for label observation.
				if !strings.Contains(profile(), label(heldLabel)) {
					t.Fatal("Profile does not contain the live sibling probe")
				}
				assertStopped := func(value string) {
					// Do has restored the caller's labels. A completed probe must
					// leave no descendants; allow the runtime's goexit tail to finish.
					deadline := time.Now().Add(time.Second)
					for {
						goroutines := profile()
						if !strings.Contains(goroutines, label(value)) {
							return
						}
						if time.Now().After(deadline) {
							t.Errorf("Probe goroutine survived return:\n%s", goroutines)
							return
						}
						runtime.Gosched()
					}
				}
				assertStopped(t.Name())
				select {
				case <-heldResult:
					t.Fatal("Sibling probe returned before release")
				default:
				}
				if ctx.Err() != nil {
					t.Fatal("Context expired before watcher lifetime observation")
				}
				releaseHeld <- struct{}{}
				select {
				case success := <-heldResult:
					if !success {
						t.Error("Sibling probe failed after release")
					}
				case <-time.After(5 * time.Second):
					t.Fatal("Sibling probe did not return after release")
				}
				assertStopped(heldLabel)
				for range 2 {
					select {
					case <-peerDone:
					case <-time.After(5 * time.Second):
						t.Fatal("Peer did not observe probe connection closure")
					}
				}
			})
		}
	}
}

func TestWebsocketQueryResponseCanceledBeforeReturn(t *testing.T) {
	expect := config.MustNewRegexp("^hello$")
	for _, secure := range []bool{false, true} {
		for _, tc := range []struct {
			name    string
			queries []config.QueryResponse
			success bool
		}{
			{name: "upgrade_without_queries", success: true},
			{name: "upgrade_noop", queries: []config.QueryResponse{{}}},
			{name: "upgrade", queries: []config.QueryResponse{{Expect: expect}}},
			{name: "last_match", queries: []config.QueryResponse{{Expect: expect}}},
		} {
			t.Run(fmt.Sprintf("tls=%t/%s", secure, tc.name), func(t *testing.T) {
				s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					upgrader := websocket.Upgrader{}
					conn, err := upgrader.Upgrade(w, r, nil)
					if err != nil {
						t.Error(err)
						return
					}
					defer conn.Close()
					// Cancellation at upgrade may close the socket before this write.
					conn.WriteMessage(websocket.TextMessage, []byte("hello"))
				}))
				if secure {
					s.StartTLS()
				} else {
					s.Start()
				}
				defer s.Close()
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				logger := promslog.NewNopLogger()
				if tc.name != "last_match" {
					ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotFirstResponseByte: cancel})
				} else {
					// Cancel at the last match: no further I/O can report the cancellation.
					logger = slog.New(&websocketMatchHandler{Handler: slog.DiscardHandler, onMatch: cancel})
				}
				module := config.Module{Websocket: config.WebsocketProbe{
					IPProtocol: "ip4",
					HTTPClientConfig: promconfig.HTTPClientConfig{
						TLSConfig: promconfig.TLSConfig{InsecureSkipVerify: true},
					},
					QueryResponse: tc.queries,
				}}
				success := ProbeWebsocket(ctx, strings.Replace(s.URL, "http", "ws", 1), module, prometheus.NewRegistry(), logger)
				if ctx.Err() != context.Canceled {
					t.Fatal("Probe did not reach the cancellation boundary")
				}
				if success != tc.success {
					t.Errorf("Unexpected WebSocket probe result after cancellation: got %t, want %t", success, tc.success)
				}
			})
		}
	}
}

type websocketMatchHandler struct {
	slog.Handler
	onMatch func()
}

func (*websocketMatchHandler) Enabled(context.Context, slog.Level) bool {
	return true
}

func (h *websocketMatchHandler) Handle(_ context.Context, r slog.Record) error {
	if r.Message == "regexp matched" {
		h.onMatch()
	}
	return nil
}

func BenchmarkProbeWebsocket(b *testing.B) {
	data, err := os.ReadFile("../example.yml")
	if err != nil {
		b.Fatal(err)
	}
	var cfg config.Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		b.Fatal(err)
	}
	for _, secure := range []bool{false, true} {
		for _, deadline := range []bool{false, true} {
			for _, exchange := range []string{"noop", "send", "read", "example"} {
				b.Run(fmt.Sprintf("tls=%t/deadline=%t/%s", secure, deadline, exchange), func(b *testing.B) {
					module := config.DefaultModule
					module.Websocket = config.DefaultWebsocketProbe
					switch exchange {
					case "noop":
						module.Websocket.QueryResponse = []config.QueryResponse{{}}
					case "send":
						module.Websocket.QueryResponse = []config.QueryResponse{{Send: "x"}}
					case "read":
						module.Websocket.QueryResponse = []config.QueryResponse{{Expect: config.MustNewRegexp("^x$")}}
					case "example":
						module = cfg.Modules["websocket_example_basic_auth"]
					}
					module.Websocket.HTTPClientConfig.TLSConfig.InsecureSkipVerify = true
					s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						upgrader := websocket.Upgrader{}
						conn, err := upgrader.Upgrade(w, r, nil)
						if err != nil {
							b.Error(err)
							return
						}
						defer conn.Close()
						switch exchange {
						case "read":
							if err := conn.WriteMessage(websocket.TextMessage, []byte("x")); err != nil {
								b.Error(err)
							}
						case "send", "example":
							want := "x"
							if exchange == "example" {
								if err := conn.WriteMessage(websocket.TextMessage, []byte("Hello, client\"")); err != nil {
									b.Error(err)
									return
								}
								want = "Hello server, i'am client"
							}
							_, message, err := conn.ReadMessage()
							if err != nil || string(message) != want {
								b.Errorf("Message = %q, err = %v, want %q", message, err, want)
								return
							}
							if exchange == "example" {
								if err := conn.WriteMessage(websocket.TextMessage, []byte("Welcome")); err != nil {
									b.Error(err)
								}
							}
						}
					}))
					if secure {
						s.StartTLS()
					} else {
						s.Start()
					}
					defer s.Close()
					target := strings.Replace(s.URL, "http", "ws", 1)
					logger := promslog.NewNopLogger()
					b.ReportAllocs()
					b.ResetTimer()
					for b.Loop() {
						var ctx context.Context
						var cancel context.CancelFunc
						if deadline {
							ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
						} else {
							ctx, cancel = context.WithCancel(context.Background())
						}
						ok := ProbeWebsocket(ctx, target, module, prometheus.NewRegistry(), logger)
						cancel()
						if !ok {
							b.Fatal("Healthy WebSocket probe failed")
						}
					}
				})
			}
		}
	}
}
