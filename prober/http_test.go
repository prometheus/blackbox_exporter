// Copyright 2015 The Prometheus Authors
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
	"compress/flate"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/prometheus/client_golang/prometheus"
	pconfig "github.com/prometheus/common/config"
	"github.com/prometheus/common/promslog"
	"github.com/quic-go/quic-go/http3"

	"github.com/prometheus/blackbox_exporter/config"
)

func TestHTTPStatusCodes(t *testing.T) {
	tests := []struct {
		StatusCode       int
		ValidStatusCodes []int
		ShouldSucceed    bool
	}{
		{200, []int{}, true},
		{201, []int{}, true},
		{299, []int{}, true},
		{300, []int{}, false},
		{404, []int{}, false},
		{404, []int{200, 404}, true},
		{200, []int{200, 404}, true},
		{201, []int{200, 404}, false},
		{404, []int{404}, true},
		{200, []int{404}, false},
	}
	for i, test := range tests {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(test.StatusCode)
		}))
		defer ts.Close()
		registry := prometheus.NewRegistry()
		recorder := httptest.NewRecorder()
		testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		result := ProbeHTTP(testCTX, ts.URL,
			config.Module{Timeout: time.Second, HTTP: config.HTTPProbe{IPProtocolFallback: true, ValidStatusCodes: test.ValidStatusCodes}}, registry, promslog.NewNopLogger())
		body := recorder.Body.String()
		if result != test.ShouldSucceed {
			t.Fatalf("Test %d had unexpected result: %s", i, body)
		}
	}
}

func TestValidHTTPVersion(t *testing.T) {
	tests := []struct {
		ValidHTTPVersions []string
		ShouldSucceed     bool
	}{
		{[]string{}, true},
		{[]string{"HTTP/1.1"}, true},
		{[]string{"HTTP/1.1", "HTTP/2.0"}, true},
		{[]string{"HTTP/1.1", "HTTP/2.0", "HTTP/3.0"}, false},
		{[]string{"HTTP/2.0"}, false},
		{[]string{"HTTP/3.0"}, false},
	}
	for i, test := range tests {
		ts := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		}))
		defer ts.Close()
		recorder := httptest.NewRecorder()
		registry := prometheus.NewRegistry()
		result := ProbeHTTP(context.Background(), ts.URL,
			config.Module{Timeout: time.Second, HTTP: config.HTTPProbe{
				IPProtocolFallback: true,
				ValidHTTPVersions:  test.ValidHTTPVersions,
			}}, registry, promslog.NewNopLogger())
		body := recorder.Body.String()

		if result {
			for _, httpVersion := range test.ValidHTTPVersions {
				if httpVersion == "HTTP/3.0" && test.ShouldSucceed {
					t.Fatalf("[config.go] Did not pass config validation for ValidHTTPVersions: %v", test.ValidHTTPVersions)
				}
			}
		}
		if !result && test.ShouldSucceed {
			t.Fatalf("Test %v had unexpected result: %s", i, body)
		}
	}
}

func TestContentLength(t *testing.T) {
	type testdata struct {
		msg                    []byte
		contentLength          int
		uncompressedBodyLength int
		handler                http.HandlerFunc
		expectFailure          bool
	}

	testmsg := []byte(strings.Repeat("hello world", 10))

	notfoundMsg := []byte("not found")

	testcases := map[string]testdata{
		"identity": {
			msg:                    testmsg,
			contentLength:          len(testmsg),
			uncompressedBodyLength: len(testmsg),
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Add("Content-Encoding", "identity")
				w.WriteHeader(http.StatusOK)
				w.Write(testmsg)
			},
		},

		"no content-encoding": {
			msg:                    testmsg,
			contentLength:          len(testmsg),
			uncompressedBodyLength: len(testmsg),
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
				w.Write(testmsg)
			},
		},

		// Unknown Content-Encoding, we should let this pass thru.
		"unknown content-encoding": {
			msg:                    testmsg,
			contentLength:          len(testmsg),
			uncompressedBodyLength: len(testmsg),
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Add("Content-Encoding", "xxx")
				w.WriteHeader(http.StatusOK)
				w.Write(bytes.Repeat([]byte{'x'}, len(testmsg)))
			},
		},

		// 401 response, verify that the content-length is still computed correctly.
		"401": {
			expectFailure:          true,
			msg:                    notfoundMsg,
			contentLength:          len(notfoundMsg),
			uncompressedBodyLength: len(notfoundMsg),
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNotFound)
				// Send something in the body to make sure that this get reported as the content length.
				w.Write(notfoundMsg)
			},
		},

		// Compressed payload _without_ compression setting, it should not be decompressed.
		"brotli": func() testdata {
			msg := testmsg
			var buf bytes.Buffer
			fw := brotli.NewWriter(&buf)
			fw.Write([]byte(msg))
			fw.Close()
			return testdata{
				msg:                    msg,
				contentLength:          len(buf.Bytes()), // Content length is the length of the compressed buffer.
				uncompressedBodyLength: len(buf.Bytes()), // No decompression.
				handler: func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Add("Content-Encoding", "br")
					w.WriteHeader(http.StatusOK)
					w.Write(buf.Bytes())
				},
			}
		}(),

		// Compressed payload _without_ compression setting, it should not be decompressed.
		"deflate": func() testdata {
			msg := testmsg
			var buf bytes.Buffer
			// the only error path is an invalid compression level
			fw, _ := flate.NewWriter(&buf, flate.DefaultCompression)
			fw.Write([]byte(msg))
			fw.Close()
			return testdata{
				msg:                    msg,
				contentLength:          len(buf.Bytes()), // Content length is the length of the compressed buffer.
				uncompressedBodyLength: len(buf.Bytes()), // No decompression.
				handler: func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Add("Content-Encoding", "deflate")
					w.WriteHeader(http.StatusOK)
					w.Write(buf.Bytes())
				},
			}
		}(),

		// Compressed payload _without_ compression setting, it should not be decompressed.
		"gzip": func() testdata {
			msg := testmsg
			var buf bytes.Buffer
			gw := gzip.NewWriter(&buf)
			gw.Write([]byte(msg))
			gw.Close()
			return testdata{
				msg:                    msg,
				contentLength:          len(buf.Bytes()), // Content length is the length of the compressed buffer.
				uncompressedBodyLength: len(buf.Bytes()), // No decompression.
				handler: func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Add("Content-Encoding", "gzip")
					w.WriteHeader(http.StatusOK)
					w.Write(buf.Bytes())
				},
			}
		}(),
	}

	for name, tc := range testcases {
		t.Run(name, func(t *testing.T) {
			ts := httptest.NewServer(tc.handler)
			defer ts.Close()

			testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			registry := prometheus.NewRegistry()
			var logbuf bytes.Buffer
			result := ProbeHTTP(testCTX,
				ts.URL,
				config.Module{
					Timeout: time.Second,
					HTTP:    config.HTTPProbe{IPProtocolFallback: true},
				},
				registry,
				promslog.New(&promslog.Config{Writer: &logbuf}))
			if !tc.expectFailure && !result {
				t.Fatalf("probe failed unexpectedly: %s", logbuf.String())
			} else if tc.expectFailure && result {
				t.Fatalf("probe succeeded unexpectedly: %s", logbuf.String())
			}

			mfs, err := registry.Gather()
			if err != nil {
				t.Fatal(err)
			}

			expectedResults := map[string]float64{
				"probe_http_content_length":           float64(tc.contentLength),
				"probe_http_uncompressed_body_length": float64(tc.uncompressedBodyLength),
			}
			checkRegistryResults(expectedResults, mfs, t)
		})
	}
}

// TestHandlingOfCompressionSetting verifies that the "compression"
// setting is handled correctly: content is decompressed only if
// compression is specified, and only the specified compression
// algorithm is handled.
func TestHandlingOfCompressionSetting(t *testing.T) {
	type testdata struct {
		contentLength          int
		uncompressedBodyLength int
		handler                http.HandlerFunc
		expectFailure          bool
		httpConfig             config.HTTPProbe
	}

	testmsg := []byte(strings.Repeat("hello world", 10))

	testcases := map[string]testdata{
		"gzip": func() testdata {
			msg := testmsg
			var buf bytes.Buffer
			enc := gzip.NewWriter(&buf)
			enc.Write(msg)
			enc.Close()
			return testdata{
				contentLength:          buf.Len(), // Content length is the length of the compressed buffer.
				uncompressedBodyLength: len(msg),
				handler: func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Add("Content-Encoding", "gzip")
					w.WriteHeader(http.StatusOK)
					w.Write(buf.Bytes())
				},
				httpConfig: config.HTTPProbe{
					IPProtocolFallback: true,
					Compression:        "gzip",
				},
			}
		}(),

		"brotli": func() testdata {
			msg := testmsg
			var buf bytes.Buffer
			enc := brotli.NewWriter(&buf)
			enc.Write(msg)
			enc.Close()
			return testdata{
				contentLength:          len(buf.Bytes()), // Content length is the length of the compressed buffer.
				uncompressedBodyLength: len(msg),
				handler: func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Add("Content-Encoding", "br")
					w.WriteHeader(http.StatusOK)
					w.Write(buf.Bytes())
				},
				httpConfig: config.HTTPProbe{
					IPProtocolFallback: true,
					Compression:        "br",
				},
			}
		}(),

		"deflate": func() testdata {
			msg := testmsg
			var buf bytes.Buffer
			// the only error path is an invalid compression level
			enc, _ := flate.NewWriter(&buf, flate.DefaultCompression)
			enc.Write(msg)
			enc.Close()
			return testdata{
				contentLength:          len(buf.Bytes()), // Content length is the length of the compressed buffer.
				uncompressedBodyLength: len(msg),
				handler: func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Add("Content-Encoding", "deflate")
					w.WriteHeader(http.StatusOK)
					w.Write(buf.Bytes())
				},
				httpConfig: config.HTTPProbe{
					IPProtocolFallback: true,
					Compression:        "deflate",
				},
			}
		}(),

		"identity": {
			contentLength:          len(testmsg),
			uncompressedBodyLength: len(testmsg),
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Add("Content-Encoding", "identity")
				w.WriteHeader(http.StatusOK)
				w.Write(testmsg)
			},
			httpConfig: config.HTTPProbe{
				IPProtocolFallback: true,
				Compression:        "identity",
			},
		},

		// We do exactly as told: the server is returning a
		// gzip-encoded response, but the module is expecting a
		// delfate-encoded response. This should fail.
		"compression encoding mismatch": func() testdata {
			msg := testmsg
			var buf bytes.Buffer
			enc := gzip.NewWriter(&buf)
			enc.Write(msg)
			enc.Close()
			return testdata{
				expectFailure:          true,
				contentLength:          buf.Len(), // Content length is the length of the compressed buffer.
				uncompressedBodyLength: 0,
				handler: func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Add("Content-Encoding", "gzip")
					w.WriteHeader(http.StatusOK)
					w.Write(buf.Bytes())
				},
				httpConfig: config.HTTPProbe{
					IPProtocolFallback: true,
					Compression:        "deflate",
				},
			}
		}(),

		"accept gzip": func() testdata {
			msg := testmsg
			var buf bytes.Buffer
			enc := gzip.NewWriter(&buf)
			enc.Write(msg)
			enc.Close()
			return testdata{
				expectFailure:          false,
				contentLength:          buf.Len(), // Content length is the length of the compressed buffer.
				uncompressedBodyLength: len(msg),
				handler: func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Add("Content-Encoding", "gzip")
					w.WriteHeader(http.StatusOK)
					w.Write(buf.Bytes())
				},
				httpConfig: config.HTTPProbe{
					IPProtocolFallback: true,
					Compression:        "gzip",
					Headers: map[string]string{
						"Accept-Encoding": "gzip",
					},
				},
			}
		}(),

		"accept br, gzip": func() testdata {
			msg := testmsg
			var buf bytes.Buffer
			enc := gzip.NewWriter(&buf)
			enc.Write(msg)
			enc.Close()
			return testdata{
				expectFailure:          false,
				contentLength:          buf.Len(), // Content length is the length of the compressed buffer.
				uncompressedBodyLength: len(msg),
				handler: func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Add("Content-Encoding", "gzip")
					w.WriteHeader(http.StatusOK)
					w.Write(buf.Bytes())
				},
				httpConfig: config.HTTPProbe{
					IPProtocolFallback: true,
					Compression:        "gzip",
					Headers: map[string]string{
						"Accept-Encoding": "br, gzip",
					},
				},
			}
		}(),

		"accept anything": func() testdata {
			msg := testmsg
			var buf bytes.Buffer
			enc := gzip.NewWriter(&buf)
			enc.Write(msg)
			enc.Close()
			return testdata{
				expectFailure:          false,
				contentLength:          buf.Len(), // Content length is the length of the compressed buffer.
				uncompressedBodyLength: len(msg),
				handler: func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Add("Content-Encoding", "gzip")
					w.WriteHeader(http.StatusOK)
					w.Write(buf.Bytes())
				},
				httpConfig: config.HTTPProbe{
					IPProtocolFallback: true,
					Compression:        "gzip",
					Headers: map[string]string{
						"Accept-Encoding": "*",
					},
				},
			}
		}(),

		"compressed content without compression setting": func() testdata {
			msg := testmsg
			var buf bytes.Buffer
			enc := gzip.NewWriter(&buf)
			enc.Write(msg)
			enc.Close()
			return testdata{
				expectFailure:          false,
				contentLength:          buf.Len(),
				uncompressedBodyLength: buf.Len(), // content won't be uncompressed
				handler: func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Add("Content-Encoding", "gzip")
					w.WriteHeader(http.StatusOK)
					w.Write(buf.Bytes())
				},
				httpConfig: config.HTTPProbe{
					IPProtocolFallback: true,
				},
			}
		}(),
	}

	for name, tc := range testcases {
		t.Run(name, func(t *testing.T) {
			ts := httptest.NewServer(tc.handler)
			defer ts.Close()

			testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			registry := prometheus.NewRegistry()
			var logbuf bytes.Buffer
			result := ProbeHTTP(testCTX,
				ts.URL,
				config.Module{
					Timeout: time.Second,
					HTTP:    tc.httpConfig,
				},
				registry,
				promslog.New(&promslog.Config{Writer: &logbuf}))
			if !tc.expectFailure && !result {
				t.Fatalf("probe failed unexpectedly: %s", logbuf.String())
			} else if tc.expectFailure && result {
				t.Fatalf("probe succeeded unexpectedly: %s", logbuf.String())
			}

			mfs, err := registry.Gather()
			if err != nil {
				t.Fatal(err)
			}

			expectedResults := map[string]float64{
				"probe_http_content_length":           float64(tc.contentLength),
				"probe_http_uncompressed_body_length": float64(tc.uncompressedBodyLength),
			}
			checkRegistryResults(expectedResults, mfs, t)
		})
	}
}

func TestMaxResponseLength(t *testing.T) {
	const maxLength = 128

	var shortGzippedPayload bytes.Buffer
	enc := gzip.NewWriter(&shortGzippedPayload)
	enc.Write(bytes.Repeat([]byte{'A'}, maxLength-1))
	enc.Close()

	var longGzippedPayload bytes.Buffer
	enc = gzip.NewWriter(&longGzippedPayload)
	enc.Write(bytes.Repeat([]byte{'A'}, maxLength+1))
	enc.Close()

	testcases := map[string]struct {
		target          string
		compression     string
		expectedMetrics map[string]float64
		expectFailure   bool
	}{
		"short": {
			target: "/short",
			expectedMetrics: map[string]float64{
				"probe_http_uncompressed_body_length": float64(maxLength - 1),
				"probe_http_content_length":           float64(maxLength - 1),
			},
		},
		"long": {
			target:        "/long",
			expectFailure: true,
			expectedMetrics: map[string]float64{
				"probe_http_content_length": float64(maxLength + 1),
			},
		},
		"short compressed": {
			target:      "/short-compressed",
			compression: "gzip",
			expectedMetrics: map[string]float64{
				"probe_http_content_length":           float64(shortGzippedPayload.Len()),
				"probe_http_uncompressed_body_length": float64(maxLength - 1),
			},
		},
		"long compressed": {
			target:        "/long-compressed",
			compression:   "gzip",
			expectFailure: true,
			expectedMetrics: map[string]float64{
				"probe_http_content_length":           float64(longGzippedPayload.Len()),
				"probe_http_uncompressed_body_length": maxLength, // it should stop decompressing at maxLength bytes
			},
		},
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var resp []byte

		switch r.URL.Path {
		case "/short-compressed":
			resp = shortGzippedPayload.Bytes()
			w.Header().Add("Content-Encoding", "gzip")

		case "/long-compressed":
			resp = longGzippedPayload.Bytes()
			w.Header().Add("Content-Encoding", "gzip")

		case "/long":
			resp = bytes.Repeat([]byte{'A'}, maxLength+1)

		case "/short":
			resp = bytes.Repeat([]byte{'A'}, maxLength-1)

		default:
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		w.Header().Set("Content-Length", strconv.Itoa(len(resp)))
		w.WriteHeader(http.StatusOK)
		w.Write(resp)
	}))
	defer ts.Close()

	for name, tc := range testcases {
		t.Run(name, func(t *testing.T) {
			registry := prometheus.NewRegistry()
			testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			result := ProbeHTTP(
				testCTX,
				ts.URL+tc.target,
				config.Module{
					Timeout: time.Second,
					HTTP: config.HTTPProbe{
						IPProtocolFallback: true,
						BodySizeLimit:      maxLength,
						HTTPClientConfig:   pconfig.DefaultHTTPClientConfig,
						Compression:        tc.compression,
					},
				},
				registry,
				promslog.NewNopLogger(),
			)

			switch {
			case tc.expectFailure && result:
				t.Fatalf("test passed unexpectedly")
			case !tc.expectFailure && !result:
				t.Fatalf("test failed unexpectedly")
			}

			mfs, err := registry.Gather()
			if err != nil {
				t.Fatal(err)
			}

			checkRegistryResults(tc.expectedMetrics, mfs, t)
		})
	}
}

func TestRedirectFollowed(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/noredirect", http.StatusFound)
		}
	}))
	defer ts.Close()

	// Follow redirect, should succeed with 200.
	recorder := httptest.NewRecorder()
	registry := prometheus.NewRegistry()
	testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result := ProbeHTTP(testCTX, ts.URL, config.Module{Timeout: time.Second, HTTP: config.HTTPProbe{IPProtocolFallback: true, HTTPClientConfig: pconfig.DefaultHTTPClientConfig}}, registry, promslog.NewNopLogger())
	body := recorder.Body.String()
	if !result {
		t.Fatalf("Redirect test failed unexpectedly, got %s", body)
	}

	mfs, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	expectedResults := map[string]float64{
		"probe_http_redirects": 1,
	}
	checkRegistryResults(expectedResults, mfs, t)
}

func TestRedirectNotFollowed(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/noredirect", http.StatusFound)
	}))
	defer ts.Close()

	// Follow redirect, should succeed with 200.
	recorder := httptest.NewRecorder()
	registry := prometheus.NewRegistry()
	testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result := ProbeHTTP(testCTX, ts.URL,
		config.Module{Timeout: time.Second, HTTP: config.HTTPProbe{IPProtocolFallback: true, HTTPClientConfig: pconfig.HTTPClientConfig{FollowRedirects: false}, ValidStatusCodes: []int{302}}}, registry, promslog.NewNopLogger())
	body := recorder.Body.String()
	if !result {
		t.Fatalf("Redirect test failed unexpectedly, got %s", body)
	}
}

// TestRedirectionLimit verifies that the probe stops following
// redirects after some limit
func TestRedirectionLimit(t *testing.T) {
	const redirectLimit = 11

	tooManyRedirects := false

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == fmt.Sprintf("/redirect-%d", redirectLimit+1):
			// the client should never hit this path
			// because they should stop at the previous one.
			w.WriteHeader(http.StatusTooManyRequests)
			tooManyRedirects = true
			return

		case strings.HasPrefix(r.URL.Path, "/redirect-"):
			n, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/redirect-"))
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				fmt.Fprintf(w, "failed to extract redirect number from %s", r.URL.Path)
				return
			}
			http.Redirect(w, r, fmt.Sprintf("/redirect-%d", n+1), http.StatusFound)

		default:
			http.Redirect(w, r, "/redirect-1", http.StatusFound)
		}
	}))
	defer ts.Close()

	// Follow redirect, should eventually fail with 302
	registry := prometheus.NewRegistry()
	testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	result := ProbeHTTP(
		testCTX,
		ts.URL,
		config.Module{Timeout: time.Second, HTTP: config.HTTPProbe{IPProtocolFallback: true, HTTPClientConfig: pconfig.DefaultHTTPClientConfig}},
		registry,
		promslog.NewNopLogger())
	if result {
		t.Fatalf("Probe succeeded unexpectedly")
	}

	if tooManyRedirects {
		t.Fatalf("Probe followed too many redirects")
	}

	mfs, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}

	expectedResults := map[string]float64{
		"probe_http_redirects":   redirectLimit,    // should stop here
		"probe_http_status_code": http.StatusFound, // final code should be Found
	}
	checkRegistryResults(expectedResults, mfs, t)
}

func TestPost(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer ts.Close()

	recorder := httptest.NewRecorder()
	registry := prometheus.NewRegistry()
	testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result := ProbeHTTP(testCTX, ts.URL,
		config.Module{Timeout: time.Second, HTTP: config.HTTPProbe{IPProtocolFallback: true, Method: "POST"}}, registry, promslog.NewNopLogger())
	body := recorder.Body.String()
	if !result {
		t.Fatalf("Post test failed unexpectedly, got %s", body)
	}
}

func TestBasicAuth(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
	}))
	defer ts.Close()

	recorder := httptest.NewRecorder()
	registry := prometheus.NewRegistry()
	testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result := ProbeHTTP(testCTX, ts.URL,
		config.Module{Timeout: time.Second, HTTP: config.HTTPProbe{
			IPProtocolFallback: true,
			HTTPClientConfig: pconfig.HTTPClientConfig{
				TLSConfig: pconfig.TLSConfig{InsecureSkipVerify: false},
				BasicAuth: &pconfig.BasicAuth{Username: "username", Password: "password"},
			},
		}}, registry, promslog.NewNopLogger())
	body := recorder.Body.String()
	if !result {
		t.Fatalf("HTTP probe failed, got %s", body)
	}
}

func TestBearerToken(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
	}))
	defer ts.Close()

	recorder := httptest.NewRecorder()
	registry := prometheus.NewRegistry()
	testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result := ProbeHTTP(testCTX, ts.URL,
		config.Module{Timeout: time.Second, HTTP: config.HTTPProbe{
			IPProtocolFallback: true,
			HTTPClientConfig: pconfig.HTTPClientConfig{
				BearerToken: pconfig.Secret("mysecret"),
			},
		}}, registry, promslog.NewNopLogger())
	body := recorder.Body.String()
	if !result {
		t.Fatalf("HTTP probe failed, got %s", body)
	}
}

func TestFailIfNotSSL(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
	}))
	defer ts.Close()

	recorder := httptest.NewRecorder()
	registry := prometheus.NewRegistry()
	testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result := ProbeHTTP(testCTX, ts.URL,
		config.Module{Timeout: time.Second, HTTP: config.HTTPProbe{IPProtocolFallback: true, FailIfNotSSL: true}}, registry, promslog.NewNopLogger())
	body := recorder.Body.String()
	if result {
		t.Fatalf("Fail if not SSL test succeeded unexpectedly, got %s", body)
	}
	mfs, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	expectedResults := map[string]float64{
		"probe_http_ssl": 0,
	}
	checkRegistryResults(expectedResults, mfs, t)
}

type logRecorder struct {
	msgs map[string]bool
	next *slog.Logger
}

func (lr *logRecorder) Enabled(ctx context.Context, level slog.Level) bool {
	return lr.next.Enabled(ctx, level)
}

func (lr *logRecorder) Handle(_ context.Context, r slog.Record) error {
	if lr.msgs == nil {
		lr.msgs = make(map[string]bool)
	}

	lr.msgs[r.Message] = true
	return nil
}

func (lr *logRecorder) WithAttrs(attrs []slog.Attr) slog.Handler {
	lr.next = slog.New(lr.next.Handler().WithAttrs(attrs))
	return lr
}

func (lr *logRecorder) WithGroup(name string) slog.Handler {
	lr.next = slog.New(lr.next.Handler().WithGroup(name))
	return lr
}

func TestFailIfNotSSLLogMsg(t *testing.T) {
	const (
		Msg     = "Final request was not over SSL"
		Timeout = time.Second * 10
	)

	logger := promslog.New(&promslog.Config{Writer: io.Discard})

	goodServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer goodServer.Close()

	// Create a TCP server that closes the connection without an answer, to simulate failure.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	badServerURL := fmt.Sprintf("http://%s/", listener.Addr().String())

	for title, tc := range map[string]struct {
		Config          config.Module
		URL             string
		Success         bool
		MessageExpected bool
	}{
		"SSL expected, message": {
			Config:          config.Module{HTTP: config.HTTPProbe{IPProtocolFallback: true, FailIfNotSSL: true}},
			URL:             goodServer.URL,
			Success:         false,
			MessageExpected: true,
		},
		"No SSL expected, no message": {
			Config:          config.Module{HTTP: config.HTTPProbe{IPProtocolFallback: true, FailIfNotSSL: false}},
			URL:             goodServer.URL,
			Success:         true,
			MessageExpected: false,
		},
		"SSL expected, no message": {
			Config:          config.Module{HTTP: config.HTTPProbe{IPProtocolFallback: true, FailIfNotSSL: true}},
			URL:             badServerURL,
			Success:         false,
			MessageExpected: false,
		},
	} {
		t.Run(title, func(t *testing.T) {
			recorder := logRecorder{next: logger}
			registry := prometheus.NewRegistry()
			testCTX, cancel := context.WithTimeout(context.Background(), Timeout)
			defer cancel()

			result := ProbeHTTP(testCTX, tc.URL, tc.Config, registry, slog.New(&recorder))
			if result != tc.Success {
				t.Fatalf("Expected success=%v, got=%v", tc.Success, result)
			}
			if seen := recorder.msgs[Msg]; seen != tc.MessageExpected {
				t.Fatalf("SSL message expected=%v, seen=%v", tc.MessageExpected, seen)
			}
		})
	}
}

func TestFailIfBodyMatchesCEL(t *testing.T) {
	testcases := map[string]struct {
		respBody       string
		celExpression  string
		expectedResult bool
	}{
		"celExpression matches": {
			respBody:       `{"foo": {"bar": "baz"}}`,
			celExpression:  "body.foo.bar == 'baz'",
			expectedResult: false,
		},
		"celExpression does not match": {
			respBody:       `{"foo": {"bar": "baz"}}`,
			celExpression:  "body.foo.bar == 'qux'",
			expectedResult: true,
		},
		"celExpression does not match with empty body": {
			respBody:       `{}`,
			celExpression:  "body.foo.bar == 'qux'",
			expectedResult: false,
		},
		"celExpression result not boolean": {
			respBody:       `{"foo": {"bar": "baz"}}`,
			celExpression:  "body.foo.bar",
			expectedResult: false,
		},
		"body is not json": {
			respBody:       "hello world",
			celExpression:  "body.foo.bar == 'baz'",
			expectedResult: false,
		},
		"body is empty json object": {
			respBody:       "{}",
			celExpression:  "body.foo.bar == 'baz'",
			expectedResult: false,
		},
		"body is json string": {
			respBody:       `"foo"`,
			celExpression:  "body == 'foo'",
			expectedResult: false,
		},
		"body is json list": {
			respBody:       `["foo","bar","baz"]`,
			celExpression:  "body[2] == 'baz'",
			expectedResult: false,
		},
		"body is json boolean": {
			respBody:       `true`,
			celExpression:  "body",
			expectedResult: false,
		},
		"body is empty": {
			respBody:       "",
			celExpression:  "body.foo.bar == 'baz'",
			expectedResult: false,
		},
		"body returns emoji": {
			respBody:       "🤠🤠🤠",
			celExpression:  "body.foo.bar == 'baz'",
			expectedResult: false,
		},
		"body returns json with emojis": {
			respBody:       `{"foo": {"bar": "🤠🤠🤠"}}`,
			celExpression:  "body.foo.bar == '😿😿😿'",
			expectedResult: true,
		},
	}

	for name, testcase := range testcases {
		t.Run(name, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				io.WriteString(w, testcase.respBody)
			}))
			defer ts.Close()

			celProgram := config.MustNewCELProgram(testcase.celExpression)

			recorder := httptest.NewRecorder()
			registry := prometheus.NewRegistry()
			testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			result := ProbeHTTP(testCTX, ts.URL, config.Module{Timeout: time.Second, HTTP: config.HTTPProbe{IPProtocolFallback: true, FailIfBodyJSONMatchesCEL: &celProgram}}, registry, promslog.NewNopLogger())
			if testcase.expectedResult && !result {
				t.Fatalf("CEL test failed unexpectedly, got %s", recorder.Body.String())
			} else if !testcase.expectedResult && result {
				t.Fatalf("CEL test succeeded unexpectedly, got %s", recorder.Body.String())
			}
			mfs, err := registry.Gather()
			if err != nil {
				t.Fatal(err)
			}
			boolToFloat := func(v bool) float64 {
				if v {
					return 1
				}
				return 0
			}
			expectedResults := map[string]float64{
				"probe_failed_due_to_cel":             boolToFloat(!testcase.expectedResult),
				"probe_http_content_length":           float64(len(testcase.respBody)), // Issue #673: check that this is correctly populated when using regex validations.
				"probe_http_uncompressed_body_length": float64(len(testcase.respBody)), // Issue #673, see above.
			}
			checkRegistryResults(expectedResults, mfs, t)
		})
	}
}

func TestFailIfBodyNotMatchesCEL(t *testing.T) {
	testcases := map[string]struct {
		respBody       string
		celExpression  string
		expectedResult bool
	}{
		"cel matches": {
			respBody:       `{"foo": {"bar": "baz"}}`,
			celExpression:  "body.foo.bar == 'baz'",
			expectedResult: true,
		},
		"cel does not match": {
			respBody:       `{"foo": {"bar": "baz"}}`,
			celExpression:  "body.foo.bar == 'qux'",
			expectedResult: false,
		},
		"cel does not match with empty body": {
			respBody:       `{}`,
			celExpression:  "body.foo.bar == 'qux'",
			expectedResult: false,
		},
		"cel result not boolean": {
			respBody:       `{"foo": {"bar": "baz"}}`,
			celExpression:  "body.foo.bar",
			expectedResult: false,
		},
		"body is not json": {
			respBody:       "hello world",
			celExpression:  "body.foo.bar == 'baz'",
			expectedResult: false,
		},
		"body is empty json object": {
			respBody:       "{}",
			celExpression:  "!has(body.foo)",
			expectedResult: true,
		},
		"body is json string": {
			respBody:       `"foo"`,
			celExpression:  "body == 'foo'",
			expectedResult: true,
		},
		"body is json list": {
			respBody:       `["foo","bar","baz"]`,
			celExpression:  "body[2] == 'baz'",
			expectedResult: true,
		},
		"body is json boolean": {
			respBody:       `true`,
			celExpression:  "body",
			expectedResult: true,
		},
		"body is empty": {
			respBody:       "",
			celExpression:  "body.foo.bar == 'baz'",
			expectedResult: false,
		},
		"body returns emoji": {
			respBody:       "🤠🤠🤠",
			celExpression:  "body.foo.bar == 'baz'",
			expectedResult: false,
		},
		"body returns json with emojis": {
			respBody:       `{"foo": {"bar": "🤠🤠🤠"}}`,
			celExpression:  "body.foo.bar == '🤠🤠🤠'",
			expectedResult: true,
		},
	}

	for name, testcase := range testcases {
		t.Run(name, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				io.WriteString(w, testcase.respBody)
			}))
			defer ts.Close()

			celProgram := config.MustNewCELProgram(testcase.celExpression)

			recorder := httptest.NewRecorder()
			registry := prometheus.NewRegistry()
			testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			result := ProbeHTTP(testCTX, ts.URL, config.Module{Timeout: time.Second, HTTP: config.HTTPProbe{IPProtocolFallback: true, FailIfBodyJSONNotMatchesCEL: &celProgram}}, registry, promslog.NewNopLogger())
			if testcase.expectedResult && !result {
				t.Fatalf("CEL test failed unexpectedly, got %s", recorder.Body.String())
			} else if !testcase.expectedResult && result {
				t.Fatalf("CEL test succeeded unexpectedly, got %s", recorder.Body.String())
			}
			mfs, err := registry.Gather()
			if err != nil {
				t.Fatal(err)
			}
			boolToFloat := func(v bool) float64 {
				if v {
					return 1
				}
				return 0
			}
			expectedResults := map[string]float64{
				"probe_failed_due_to_cel": boolToFloat(!testcase.expectedResult),
			}
			checkRegistryResults(expectedResults, mfs, t)
		})
	}
}

func TestFailIfBodyMatchesRegexp(t *testing.T) {
	testcases := map[string]struct {
		respBody       string
		regexps        []config.Regexp
		expectedResult bool
	}{
		"one regex, match": {
			respBody:       "Bad news: could not connect to database server",
			regexps:        []config.Regexp{config.MustNewRegexp("could not connect to database")},
			expectedResult: false,
		},

		"one regex, no match": {
			respBody:       "Download the latest version here",
			regexps:        []config.Regexp{config.MustNewRegexp("could not connect to database")},
			expectedResult: true,
		},

		"multiple regexes, match": {
			respBody:       "internal error",
			regexps:        []config.Regexp{config.MustNewRegexp("could not connect to database"), config.MustNewRegexp("internal error")},
			expectedResult: false,
		},

		"multiple regexes, no match": {
			respBody:       "hello world",
			regexps:        []config.Regexp{config.MustNewRegexp("could not connect to database"), config.MustNewRegexp("internal error")},
			expectedResult: true,
		},
	}

	for name, testcase := range testcases {
		t.Run(name, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				io.WriteString(w, testcase.respBody)
			}))
			defer ts.Close()

			recorder := httptest.NewRecorder()
			registry := prometheus.NewRegistry()
			testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			result := ProbeHTTP(testCTX, ts.URL, config.Module{Timeout: time.Second, HTTP: config.HTTPProbe{IPProtocolFallback: true, FailIfBodyMatchesRegexp: testcase.regexps}}, registry, promslog.NewNopLogger())
			if testcase.expectedResult && !result {
				t.Fatalf("Regexp test failed unexpectedly, got %s", recorder.Body.String())
			} else if !testcase.expectedResult && result {
				t.Fatalf("Regexp test succeeded unexpectedly, got %s", recorder.Body.String())
			}
			mfs, err := registry.Gather()
			if err != nil {
				t.Fatal(err)
			}
			boolToFloat := func(v bool) float64 {
				if v {
					return 1
				}
				return 0
			}
			expectedResults := map[string]float64{
				"probe_failed_due_to_regex":           boolToFloat(!testcase.expectedResult),
				"probe_http_content_length":           float64(len(testcase.respBody)), // Issue #673: check that this is correctly populated when using regex validations.
				"probe_http_uncompressed_body_length": float64(len(testcase.respBody)), // Issue #673, see above.
			}
			checkRegistryResults(expectedResults, mfs, t)
		})
	}
}

func TestFailIfBodyNotMatchesRegexp(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, "Bad news: could not connect to database server")
	}))
	defer ts.Close()

	recorder := httptest.NewRecorder()
	registry := prometheus.NewRegistry()
	testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result := ProbeHTTP(testCTX, ts.URL,
		config.Module{Timeout: time.Second, HTTP: config.HTTPProbe{IPProtocolFallback: true, FailIfBodyNotMatchesRegexp: []config.Regexp{config.MustNewRegexp("Download the latest version here")}}}, registry, promslog.NewNopLogger())
	body := recorder.Body.String()
	if result {
		t.Fatalf("Regexp test succeeded unexpectedly, got %s", body)
	}

	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, "Download the latest version here")
	}))
	defer ts.Close()

	recorder = httptest.NewRecorder()
	registry = prometheus.NewRegistry()
	result = ProbeHTTP(testCTX, ts.URL,
		config.Module{Timeout: time.Second, HTTP: config.HTTPProbe{IPProtocolFallback: true, FailIfBodyNotMatchesRegexp: []config.Regexp{config.MustNewRegexp("Download the latest version here")}}}, registry, promslog.NewNopLogger())
	body = recorder.Body.String()
	if !result {
		t.Fatalf("Regexp test failed unexpectedly, got %s", body)
	}

	// With multiple regexps configured, verify that any non-matching regexp
	// causes the probe to fail, but probes succeed when all regexps match.
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, "Download the latest version here")
	}))
	defer ts.Close()

	recorder = httptest.NewRecorder()
	registry = prometheus.NewRegistry()
	result = ProbeHTTP(testCTX, ts.URL,
		config.Module{Timeout: time.Second, HTTP: config.HTTPProbe{IPProtocolFallback: true, FailIfBodyNotMatchesRegexp: []config.Regexp{config.MustNewRegexp("Download the latest version here"), config.MustNewRegexp("Copyright 2015")}}}, registry, promslog.NewNopLogger())
	body = recorder.Body.String()
	if result {
		t.Fatalf("Regexp test succeeded unexpectedly, got %s", body)
	}

	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, "Download the latest version here. Copyright 2015 Test Inc.")
	}))
	defer ts.Close()

	recorder = httptest.NewRecorder()
	registry = prometheus.NewRegistry()
	result = ProbeHTTP(testCTX, ts.URL,
		config.Module{Timeout: time.Second, HTTP: config.HTTPProbe{IPProtocolFallback: true, FailIfBodyNotMatchesRegexp: []config.Regexp{config.MustNewRegexp("Download the latest version here"), config.MustNewRegexp("Copyright 2015")}}}, registry, promslog.NewNopLogger())
	body = recorder.Body.String()
	if !result {
		t.Fatalf("Regexp test failed unexpectedly, got %s", body)
	}
}

func TestFailIfHeaderMatchesRegexp(t *testing.T) {
	tests := []struct {
		Rule          config.HeaderMatch
		Values        []string
		ShouldSucceed bool
	}{
		{config.HeaderMatch{Header: "Content-Type", Regexp: config.MustNewRegexp("text/javascript"), AllowMissing: false}, []string{"text/javascript"}, false},
		{config.HeaderMatch{Header: "Content-Type", Regexp: config.MustNewRegexp("text/javascript"), AllowMissing: false}, []string{"application/octet-stream"}, true},
		{config.HeaderMatch{Header: "content-type", Regexp: config.MustNewRegexp("text/javascript"), AllowMissing: false}, []string{"application/octet-stream"}, true},
		{config.HeaderMatch{Header: "Content-Type", Regexp: config.MustNewRegexp(".*"), AllowMissing: false}, []string{""}, false},
		{config.HeaderMatch{Header: "Content-Type", Regexp: config.MustNewRegexp(".*"), AllowMissing: false}, []string{}, false},
		{config.HeaderMatch{Header: "Content-Type", Regexp: config.MustNewRegexp(".*"), AllowMissing: true}, []string{""}, false},
		{config.HeaderMatch{Header: "Content-Type", Regexp: config.MustNewRegexp(".*"), AllowMissing: true}, []string{}, true},
		{config.HeaderMatch{Header: "Set-Cookie", Regexp: config.MustNewRegexp(".*Domain=\\.example\\.com.*"), AllowMissing: false}, []string{"gid=1; Expires=Tue, 19-Mar-2019 20:08:29 GMT; Domain=.example.com; Path=/"}, false},
		{config.HeaderMatch{Header: "Set-Cookie", Regexp: config.MustNewRegexp(".*Domain=\\.example\\.com.*"), AllowMissing: false}, []string{"zz=4; expires=Mon, 01-Jan-1990 00:00:00 GMT; Domain=www.example.com; Path=/", "gid=1; Expires=Tue, 19-Mar-2019 20:08:29 GMT; Domain=.example.com; Path=/"}, false},
	}

	for i, test := range tests {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			for _, val := range test.Values {
				w.Header().Add(test.Rule.Header, val)
			}
		}))
		defer ts.Close()
		registry := prometheus.NewRegistry()
		testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		result := ProbeHTTP(testCTX, ts.URL, config.Module{Timeout: time.Second, HTTP: config.HTTPProbe{IPProtocolFallback: true, FailIfHeaderMatchesRegexp: []config.HeaderMatch{test.Rule}}}, registry, promslog.NewNopLogger())
		if result != test.ShouldSucceed {
			t.Fatalf("Test %d had unexpected result: succeeded: %t, expected: %+v", i, result, test)
		}

		mfs, err := registry.Gather()
		if err != nil {
			t.Fatal(err)
		}
		expectedResults := map[string]float64{
			"probe_failed_due_to_regex": 1,
		}

		if test.ShouldSucceed {
			expectedResults["probe_failed_due_to_regex"] = 0
		}

		checkRegistryResults(expectedResults, mfs, t)
	}
}

func TestFailIfHeaderNotMatchesRegexp(t *testing.T) {
	tests := []struct {
		Rule          config.HeaderMatch
		Values        []string
		ShouldSucceed bool
	}{
		{config.HeaderMatch{Header: "Content-Type", Regexp: config.MustNewRegexp("text/javascript"), AllowMissing: false}, []string{"text/javascript"}, true},
		{config.HeaderMatch{Header: "content-type", Regexp: config.MustNewRegexp("text/javascript"), AllowMissing: false}, []string{"text/javascript"}, true},
		{config.HeaderMatch{Header: "Content-Type", Regexp: config.MustNewRegexp("text/javascript"), AllowMissing: false}, []string{"application/octet-stream"}, false},
		{config.HeaderMatch{Header: "Content-Type", Regexp: config.MustNewRegexp(".*"), AllowMissing: false}, []string{""}, true},
		{config.HeaderMatch{Header: "Content-Type", Regexp: config.MustNewRegexp(".*"), AllowMissing: false}, []string{}, false},
		{config.HeaderMatch{Header: "Content-Type", Regexp: config.MustNewRegexp(".*"), AllowMissing: true}, []string{}, true},
		{config.HeaderMatch{Header: "Set-Cookie", Regexp: config.MustNewRegexp(".*Domain=\\.example\\.com.*"), AllowMissing: false}, []string{"zz=4; expires=Mon, 01-Jan-1990 00:00:00 GMT; Domain=www.example.com; Path=/"}, false},
		{config.HeaderMatch{Header: "Set-Cookie", Regexp: config.MustNewRegexp(".*Domain=\\.example\\.com.*"), AllowMissing: false}, []string{"zz=4; expires=Mon, 01-Jan-1990 00:00:00 GMT; Domain=www.example.com; Path=/", "gid=1; Expires=Tue, 19-Mar-2019 20:08:29 GMT; Domain=.example.com; Path=/"}, true},
	}

	for i, test := range tests {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			for _, val := range test.Values {
				w.Header().Add(test.Rule.Header, val)
			}
		}))
		defer ts.Close()
		registry := prometheus.NewRegistry()
		testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		result := ProbeHTTP(testCTX, ts.URL, config.Module{Timeout: time.Second, HTTP: config.HTTPProbe{IPProtocolFallback: true, FailIfHeaderNotMatchesRegexp: []config.HeaderMatch{test.Rule}}}, registry, promslog.NewNopLogger())
		if result != test.ShouldSucceed {
			t.Fatalf("Test %d had unexpected result: succeeded: %t, expected: %+v", i, result, test)
		}

		mfs, err := registry.Gather()
		if err != nil {
			t.Fatal(err)
		}
		expectedResults := map[string]float64{
			"probe_failed_due_to_regex": 1,
		}

		if test.ShouldSucceed {
			expectedResults["probe_failed_due_to_regex"] = 0
		}

		checkRegistryResults(expectedResults, mfs, t)
	}
}

func TestHTTPHeaders(t *testing.T) {
	headers := map[string]string{
		"Host":            "my-secret-vhost.com",
		"User-Agent":      "unsuspicious-user",
		"Accept-Language": "en-US",
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for key, value := range headers {
			if textproto.CanonicalMIMEHeaderKey(key) == "Host" {
				if r.Host != value {
					t.Errorf("Unexpected host: expected %q, got %q.", value, r.Host)
				}
				continue
			}
			if got := r.Header.Get(key); got != value {
				t.Errorf("Unexpected value of header %q: expected %q, got %q", key, value, got)
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()
	registry := prometheus.NewRegistry()
	testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result := ProbeHTTP(testCTX, ts.URL, config.Module{Timeout: time.Second, HTTP: config.HTTPProbe{
		IPProtocolFallback: true,
		Headers:            headers,
	}}, registry, promslog.NewNopLogger())
	if !result {
		t.Fatalf("Probe failed unexpectedly.")
	}
}

func TestHTTPBodyFileContentLength(t *testing.T) {
	for _, content := range []string{"hello world", ""} {
		bodyFile := filepath.Join(t.TempDir(), "body")
		if err := os.WriteFile(bodyFile, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}

		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Servers such as older lighttpd answer 411 to a chunked body.
			if len(r.TransferEncoding) > 0 {
				t.Errorf("Unexpected Transfer-Encoding %v for body %q", r.TransferEncoding, content)
			}
			if r.ContentLength != int64(len(content)) {
				t.Errorf("Unexpected Content-Length %d for body %q", r.ContentLength, content)
			}
			got, _ := io.ReadAll(r.Body)
			if string(got) != content {
				t.Errorf("Unexpected body %q, expected %q", got, content)
			}
			w.WriteHeader(http.StatusOK)
		}))

		registry := prometheus.NewRegistry()
		testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		result := ProbeHTTP(testCTX, ts.URL, config.Module{Timeout: time.Second, HTTP: config.HTTPProbe{
			IPProtocolFallback: true,
			Method:             http.MethodPost,
			BodyFile:           bodyFile,
		}}, registry, promslog.NewNopLogger())
		cancel()
		ts.Close()
		if !result {
			t.Fatalf("Probe failed unexpectedly for body %q.", content)
		}
	}
}

func multipartBodyHandler(t *testing.T, wantLength int) http.HandlerFunc {
	return func(_ http.ResponseWriter, r *http.Request) {
		if r.ContentLength != int64(wantLength) {
			t.Errorf("Unexpected Content-Length %d, expected %d", r.ContentLength, wantLength)
		}
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			t.Errorf("Unexpected multipart parse error: %v", err)
			return
		}
		if got := r.MultipartForm.Value["env"]; len(got) != 1 || got[0] != "prod" {
			t.Errorf("Unexpected env field %q", got)
		}
	}
}

func TestHTTPBodyFileMultipart(t *testing.T) {
	lf := `--XBOUNDARY
Content-Disposition: form-data; name="env"

prod
--XBOUNDARY--
`
	tests := []struct {
		name string
		body string
	}{
		{"lf", lf},
		{"crlf", strings.ReplaceAll(lf, "\n", "\r\n")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bodyFile := filepath.Join(t.TempDir(), "body.multipart")
			if err := os.WriteFile(bodyFile, []byte(tt.body), 0o644); err != nil {
				t.Fatal(err)
			}
			ts := httptest.NewServer(multipartBodyHandler(t, len(tt.body)))
			defer ts.Close()

			testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			result := ProbeHTTP(testCTX, ts.URL, config.Module{Timeout: time.Second, HTTP: config.HTTPProbe{
				IPProtocolFallback: true,
				Method:             http.MethodPost,
				Headers:            map[string]string{"Content-Type": "multipart/form-data; boundary=XBOUNDARY"},
				BodyFile:           bodyFile,
			}}, prometheus.NewRegistry(), promslog.NewNopLogger())
			if !result {
				t.Fatalf("Probe failed unexpectedly.")
			}
		})
	}
}

func TestFailIfSelfSignedCA(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
	}))
	defer ts.Close()

	recorder := httptest.NewRecorder()
	registry := prometheus.NewRegistry()
	testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result := ProbeHTTP(testCTX, ts.URL,
		config.Module{Timeout: time.Second, HTTP: config.HTTPProbe{
			IPProtocolFallback: true,
			HTTPClientConfig: pconfig.HTTPClientConfig{
				TLSConfig: pconfig.TLSConfig{InsecureSkipVerify: false},
			},
		}}, registry, promslog.NewNopLogger())
	body := recorder.Body.String()
	if result {
		t.Fatalf("Fail if selfsigned CA test succeeded unexpectedly, got %s", body)
	}
	mfs, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	expectedResults := map[string]float64{
		"probe_http_ssl": 0,
	}
	checkRegistryResults(expectedResults, mfs, t)
}

func TestSucceedIfSelfSignedCA(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
	}))
	defer ts.Close()

	recorder := httptest.NewRecorder()
	registry := prometheus.NewRegistry()
	testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result := ProbeHTTP(testCTX, ts.URL,
		config.Module{Timeout: time.Second, HTTP: config.HTTPProbe{
			IPProtocolFallback: true,
			HTTPClientConfig: pconfig.HTTPClientConfig{
				TLSConfig: pconfig.TLSConfig{InsecureSkipVerify: true},
			},
		}}, registry, promslog.NewNopLogger())
	body := recorder.Body.String()
	if !result {
		t.Fatalf("Fail if (not strict) selfsigned CA test fails unexpectedly, got %s", body)
	}
	mfs, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	expectedResults := map[string]float64{
		"probe_http_ssl": 1,
	}
	checkRegistryResults(expectedResults, mfs, t)
}

func TestHTTPTLSCipherInfoLabels(t *testing.T) {
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {}))
	ts.TLS = &tls.Config{
		MinVersion:       tls.VersionTLS12,
		MaxVersion:       tls.VersionTLS12,
		CipherSuites:     []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
		CurvePreferences: []tls.CurveID{tls.CurveP256},
	}
	ts.StartTLS()
	defer ts.Close()

	registry := prometheus.NewRegistry()
	testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result := ProbeHTTP(testCTX, ts.URL,
		config.Module{Timeout: time.Second, HTTP: config.HTTPProbe{
			IPProtocolFallback: true,
			HTTPClientConfig: pconfig.HTTPClientConfig{
				TLSConfig: pconfig.TLSConfig{InsecureSkipVerify: true},
			},
		}}, registry, promslog.NewNopLogger())
	if !result {
		t.Fatal("Probe failed unexpectedly")
	}
	mfs, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	expectedLabels := map[string]map[string]string{
		"probe_tls_cipher_info": {
			"cipher": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
		},
		"probe_tls_key_exchange_info": {
			"key_exchange": "CurveP256",
		},
	}
	checkRegistryLabels(expectedLabels, mfs, t)
}

func TestTLSConfigIsIgnoredForPlainHTTP(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
	}))
	defer ts.Close()

	recorder := httptest.NewRecorder()
	registry := prometheus.NewRegistry()
	testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result := ProbeHTTP(testCTX, ts.URL,
		config.Module{Timeout: time.Second, HTTP: config.HTTPProbe{
			IPProtocolFallback: true,
			HTTPClientConfig: pconfig.HTTPClientConfig{
				TLSConfig: pconfig.TLSConfig{InsecureSkipVerify: false},
			},
		}}, registry, promslog.NewNopLogger())
	body := recorder.Body.String()
	if !result {
		t.Fatalf("Fail if InsecureSkipVerify affects simple http fails unexpectedly, got %s", body)
	}
	mfs, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	expectedResults := map[string]float64{
		"probe_http_ssl": 0,
	}
	checkRegistryResults(expectedResults, mfs, t)
}

func TestHTTPUsesTargetAsTLSServerName(t *testing.T) {
	// Create test certificates valid for 1 day.
	certExpiry := time.Now().AddDate(0, 0, 1)
	testCertTmpl := generateCertificateTemplate(certExpiry, false)
	testCertTmpl.IsCA = true
	_, testcertPem, testKey := generateSelfSignedCertificate(testCertTmpl)

	// CAFile must be passed via filesystem, use a tempfile.
	tmpCaFile, err := os.CreateTemp("", "cafile.pem")
	if err != nil {
		t.Fatalf("Error creating CA tempfile: %s", err)
	}
	if _, err = tmpCaFile.Write(testcertPem); err != nil {
		t.Fatalf("Error writing CA tempfile: %s", err)
	}
	if err = tmpCaFile.Close(); err != nil {
		t.Fatalf("Error closing CA tempfile: %s", err)
	}
	defer os.Remove(tmpCaFile.Name())

	testKeyPem := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(testKey)})
	testcert, err := tls.X509KeyPair(testcertPem, testKeyPem)
	if err != nil {
		panic(fmt.Sprintf("Failed to decode TLS testing keypair: %s\n", err))
	}

	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
	}))
	ts.TLS = &tls.Config{
		Certificates: []tls.Certificate{testcert},
	}
	ts.StartTLS()
	defer ts.Close()

	registry := prometheus.NewRegistry()
	module := config.Module{
		Timeout: time.Second,
		HTTP: config.HTTPProbe{
			IPProtocol:         "ip4",
			IPProtocolFallback: true,
			HTTPClientConfig: pconfig.HTTPClientConfig{
				TLSConfig: pconfig.TLSConfig{
					CAFile: tmpCaFile.Name(),
				},
			},
		},
	}

	// Replace IP address with hostname.
	url := strings.ReplaceAll(ts.URL, "127.0.0.1", "localhost")
	url = strings.ReplaceAll(url, "[::1]", "localhost")

	result := ProbeHTTP(context.Background(), url, module, registry, promslog.NewNopLogger())
	if !result {
		t.Fatalf("TLS probe failed unexpectedly")
	}
}

// tlsRequireClientCertHTTPServer starts an HTTPS server that requires (but does
// not verify) a client certificate, restricted to a single TLS version. The
// probe never presents one, so the handshake is rejected with a
// version-specific alert: TLS 1.3 sends certificate_required (116), TLS 1.2
// sends handshake_failure (40) — see prober/tcp_test.go's
// tlsRequireClientCertServer for why alert 42 (bad_certificate) doesn't apply
// to a missing certificate.
func tlsRequireClientCertHTTPServer(t *testing.T, tlsVersion uint16) *httptest.Server {
	t.Helper()

	certExpiry := time.Now().AddDate(0, 0, 1)
	tmpl := generateCertificateTemplate(certExpiry, true)
	tmpl.IsCA = true
	_, certPem, key := generateSelfSignedCertificate(tmpl)
	keyPem := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	serverCert, err := tls.X509KeyPair(certPem, keyPem)
	if err != nil {
		t.Fatalf("Failed to decode TLS testing keypair: %s", err)
	}

	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {}))
	ts.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAnyClientCert,
		MinVersion:   tlsVersion,
		MaxVersion:   tlsVersion,
	}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts
}

func TestHTTPConnectionWithExpectedTLSAlert(t *testing.T) {
	tests := []struct {
		name       string
		tlsVersion uint16
		alertCode  uint8
	}{
		{"TLS 1.3 sends certificate_required", tls.VersionTLS13, 116},
		{"TLS 1.2 sends handshake_failure", tls.VersionTLS12, 40},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ts := tlsRequireClientCertHTTPServer(t, test.tlsVersion)

			registry := prometheus.NewRegistry()
			module := config.Module{
				Timeout: 10 * time.Second,
				HTTP: config.HTTPProbe{
					IPProtocolFallback: true,
					ValidTLSAlertCodes: []uint8{test.alertCode},
					HTTPClientConfig: pconfig.HTTPClientConfig{
						TLSConfig: pconfig.TLSConfig{InsecureSkipVerify: true},
					},
				},
			}

			result := ProbeHTTP(context.Background(), ts.URL, module, registry, promslog.NewNopLogger())
			if !result {
				t.Fatalf("HTTP probe failed, expected success on expected TLS alert %d.", test.alertCode)
			}

			mfs, err := registry.Gather()
			if err != nil {
				t.Fatal(err)
			}
			expectedResults := map[string]float64{
				"probe_tls_alert_code": float64(test.alertCode),
			}
			checkRegistryResults(expectedResults, mfs, t)
		})
	}
}

func TestHTTPConnectionWithUnexpectedTLSAlert(t *testing.T) {
	tests := []struct {
		name          string
		tlsVersion    uint16
		observedAlert uint8
	}{
		{"TLS 1.3 sends certificate_required", tls.VersionTLS13, 116},
		{"TLS 1.2 sends handshake_failure", tls.VersionTLS12, 40},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ts := tlsRequireClientCertHTTPServer(t, test.tlsVersion)

			registry := prometheus.NewRegistry()
			module := config.Module{
				Timeout: 10 * time.Second,
				HTTP: config.HTTPProbe{
					IPProtocolFallback: true,
					// Listing only an unrelated code must make the probe
					// fail, regardless of which alert the server actually sent.
					ValidTLSAlertCodes: []uint8{200},
					HTTPClientConfig: pconfig.HTTPClientConfig{
						TLSConfig: pconfig.TLSConfig{InsecureSkipVerify: true},
					},
				},
			}

			result := ProbeHTTP(context.Background(), ts.URL, module, registry, promslog.NewNopLogger())
			if result {
				t.Fatalf("HTTP probe succeeded, expected failure on unexpected TLS alert.")
			}

			mfs, err := registry.Gather()
			if err != nil {
				t.Fatal(err)
			}
			expectedResults := map[string]float64{
				"probe_tls_alert_code": float64(test.observedAlert),
			}
			checkRegistryResults(expectedResults, mfs, t)
		})
	}
}

func TestHTTPConnectionSucceedsWithTLSAlertCodesConfiguredFails(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {}))
	defer ts.Close()

	registry := prometheus.NewRegistry()
	module := config.Module{
		Timeout: 10 * time.Second,
		HTTP: config.HTTPProbe{
			IPProtocolFallback: true,
			ValidTLSAlertCodes: []uint8{116},
			HTTPClientConfig: pconfig.HTTPClientConfig{
				TLSConfig: pconfig.TLSConfig{InsecureSkipVerify: true},
			},
		},
	}

	result := ProbeHTTP(context.Background(), ts.URL, module, registry, promslog.NewNopLogger())
	if result {
		t.Fatalf("HTTP probe succeeded, expected failure because valid_tls_alert_codes requires rejection.")
	}
}

func TestHTTPConnectionPlainHTTPWithTLSAlertCodesFails(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {}))
	defer ts.Close()

	registry := prometheus.NewRegistry()
	module := config.Module{
		Timeout: 10 * time.Second,
		HTTP: config.HTTPProbe{
			IPProtocolFallback: true,
			ValidTLSAlertCodes: []uint8{116},
		},
	}

	result := ProbeHTTP(context.Background(), ts.URL, module, registry, promslog.NewNopLogger())
	if result {
		t.Fatalf("HTTP probe succeeded against a plain http:// target, expected failure because valid_tls_alert_codes requires a TLS rejection.")
	}

	// No TLS handshake ever happens, so no alert can have been observed.
	mfs, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	expectedResults := map[string]float64{
		"probe_tls_alert_code": 0,
	}
	checkRegistryResults(expectedResults, mfs, t)
}

func TestHTTPConnectionNonAlertFailureWithTLSAlertCodesConfigured(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Error listening on socket: %s", err)
	}
	addr := ln.Addr().String()
	// Nothing listens on addr anymore, so dialing it fails at the TCP level
	// (connection refused) before any TLS handshake can occur.
	ln.Close()

	registry := prometheus.NewRegistry()
	module := config.Module{
		Timeout: 10 * time.Second,
		HTTP: config.HTTPProbe{
			IPProtocolFallback: true,
			ValidTLSAlertCodes: []uint8{116},
			HTTPClientConfig: pconfig.HTTPClientConfig{
				TLSConfig: pconfig.TLSConfig{InsecureSkipVerify: true},
			},
		},
	}

	result := ProbeHTTP(context.Background(), "https://"+addr, module, registry, promslog.NewNopLogger())
	if result {
		t.Fatalf("HTTP probe succeeded, expected failure on a non-TLS connection error.")
	}

	// The connection failed before any TLS alert could be observed.
	mfs, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	expectedResults := map[string]float64{
		"probe_tls_alert_code": 0,
	}
	checkRegistryResults(expectedResults, mfs, t)
}

// tlsRejectClientCertHTTPServer starts an HTTPS server that requires a client
// certificate and always rejects it via VerifyPeerCertificate, restricted to a
// single TLS version. Unlike the missing-certificate case above, bad_certificate
// (42) is sent for the same reason regardless of TLS version, since
// VerifyPeerCertificate is invoked from shared, version-independent code.
func tlsRejectClientCertHTTPServer(t *testing.T, tlsVersion uint16) *httptest.Server {
	t.Helper()

	certExpiry := time.Now().AddDate(0, 0, 1)
	tmpl := generateCertificateTemplate(certExpiry, true)
	tmpl.IsCA = true
	_, certPem, key := generateSelfSignedCertificate(tmpl)
	keyPem := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	serverCert, err := tls.X509KeyPair(certPem, keyPem)
	if err != nil {
		t.Fatalf("Failed to decode TLS testing keypair: %s", err)
	}

	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {}))
	ts.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAnyClientCert,
		MinVersion:   tlsVersion,
		MaxVersion:   tlsVersion,
		VerifyPeerCertificate: func(_ [][]byte, _ [][]*x509.Certificate) error {
			return errors.New("reject: simulated bad certificate")
		},
	}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts
}

func TestHTTPConnectionWithBadCertificateTLSAlert(t *testing.T) {
	tests := []struct {
		name       string
		tlsVersion uint16
	}{
		{"TLS 1.3 sends bad_certificate", tls.VersionTLS13},
		{"TLS 1.2 sends bad_certificate", tls.VersionTLS12},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ts := tlsRejectClientCertHTTPServer(t, test.tlsVersion)

			registry := prometheus.NewRegistry()
			module := config.Module{
				Timeout: 10 * time.Second,
				HTTP: config.HTTPProbe{
					IPProtocolFallback: true,
					ValidTLSAlertCodes: []uint8{42},
					HTTPClientConfig: pconfig.HTTPClientConfig{
						TLSConfig: clientCertTLSConfig(t),
					},
				},
			}

			result := ProbeHTTP(context.Background(), ts.URL, module, registry, promslog.NewNopLogger())
			if !result {
				t.Fatalf("HTTP probe failed, expected success on expected TLS alert 42.")
			}

			mfs, err := registry.Gather()
			if err != nil {
				t.Fatal(err)
			}
			expectedResults := map[string]float64{
				"probe_tls_alert_code": 42,
			}
			checkRegistryResults(expectedResults, mfs, t)
		})
	}
}

// TestHTTPConnectionWithExpectedTLSAlertReportsCertificateMetrics asserts that
// on the accepted-alert path, HTTP still captures the server's certificate via
// VerifyConnection: SSL indicator, expiry, TLS version/cipher, certificate
// information, and CRL availability are all populated, exactly as they would
// be for an ordinary successful TLS connection.
func TestHTTPConnectionWithExpectedTLSAlertReportsCertificateMetrics(t *testing.T) {
	tests := []struct {
		name       string
		tlsVersion uint16
		alertCode  uint8
	}{
		{"TLS 1.3 sends certificate_required", tls.VersionTLS13, 116},
		{"TLS 1.2 sends handshake_failure", tls.VersionTLS12, 40},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			leaf, leafKey, ca := newCRLLeafCert(t)
			ts := tlsRequireClientCertHTTPServerWithCert(t, test.tlsVersion, leaf, leafKey, ca)

			registry := prometheus.NewRegistry()
			module := config.Module{
				Timeout: 10 * time.Second,
				HTTP: config.HTTPProbe{
					IPProtocolFallback: true,
					ValidTLSAlertCodes: []uint8{test.alertCode},
					CheckRevoked:       true,
					HTTPClientConfig: pconfig.HTTPClientConfig{
						TLSConfig: pconfig.TLSConfig{InsecureSkipVerify: true},
					},
				},
			}

			result := ProbeHTTP(context.Background(), ts.URL, module, registry, promslog.NewNopLogger())
			if !result {
				t.Fatalf("HTTP probe failed, expected success on expected TLS alert %d.", test.alertCode)
			}

			mfs, err := registry.Gather()
			if err != nil {
				t.Fatal(err)
			}

			expectedResults := map[string]float64{
				"probe_http_ssl":                 1,
				"probe_ssl_earliest_cert_expiry": float64(leaf.NotAfter.Unix()),
				"probe_tls_version_info":         1,
				"probe_tls_cipher_info":          1,
			}
			checkRegistryResults(expectedResults, mfs, t)

			leafSubject := leaf.Subject.String()
			if val, ok := getMetricWithLabels(mfs, "probe_ssl_last_chain_info", map[string]string{"subject": leafSubject}); !ok || val != 1 {
				t.Errorf("Expected probe_ssl_last_chain_info=1 with subject=%q, got %v (found=%v)", leafSubject, val, ok)
			}
			if val, ok := getMetricWithLabels(mfs, "probe_ssl_crl_available", map[string]string{"subject": leafSubject}); !ok || val != 1 {
				t.Errorf("Expected probe_ssl_crl_available=1 with subject=%q, got %v (found=%v)", leafSubject, val, ok)
			}
			if val, ok := getMetricWithLabels(mfs, "probe_ssl_crl_revoked", map[string]string{"subject": leafSubject}); !ok || val != 0 {
				t.Errorf("Expected probe_ssl_crl_revoked=0 with subject=%q, got %v (found=%v)", leafSubject, val, ok)
			}
		})
	}
}

func TestHTTPCRLUnreachableReportsUnavailable(t *testing.T) {
	// CRL responder that hangs until the probe context is cancelled,
	// reproducing a "context deadline exceeded" during the CRL fetch.
	crlServer := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer crlServer.Close()

	// HTTPS server whose leaf cert points its CRL distribution point at the
	// hanging responder.
	ca, caKey := generateCRLTestCert(t, crlCertOptions{CommonName: "Test CA", Serial: 1, IsCA: true}, nil, nil)
	leaf, leafKey := generateCRLTestCert(t, crlCertOptions{CommonName: "Test Leaf", Serial: 1234, CRLURL: crlServer.URL}, ca, caKey)
	serverCert := tls.Certificate{
		Certificate: [][]byte{leaf.Raw, ca.Raw},
		PrivateKey:  leafKey,
	}

	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {}))
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{serverCert}}
	ts.StartTLS()
	defer ts.Close()

	registry := prometheus.NewRegistry()
	module := config.Module{
		Timeout: time.Second,
		HTTP: config.HTTPProbe{
			IPProtocol:         "ip4",
			IPProtocolFallback: true,
			CheckRevoked:       true,
			HTTPClientConfig: pconfig.HTTPClientConfig{
				TLSConfig: pconfig.TLSConfig{InsecureSkipVerify: true},
			},
		},
	}

	// Short probe deadline so the hanging CRL fetch is cancelled by the probe
	// context — mirroring the production scrape-timeout case.
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	result := ProbeHTTP(ctx, ts.URL, module, registry, promslog.NewNopLogger())

	mfs, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}

	val, ok := getMetricWithLabels(mfs, "probe_ssl_crl_available", map[string]string{"subject": "CN=Test Leaf,O=Example Org"})
	if !ok {
		t.Fatal("probe_ssl_crl_available is missing after CRL fetch timeout — expected it present with value 0")
	}
	if val != 0 {
		t.Errorf("Expected probe_ssl_crl_available=0 on CRL timeout, got %v", val)
	}
	t.Logf("probe success=%v, probe_ssl_crl_available=%v", result, val)
}

func TestRedirectToTLSHostWorks(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping network dependent test")
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://prometheus.io", http.StatusFound)
	}))
	defer ts.Close()

	// Follow redirect, should succeed with 200.
	registry := prometheus.NewRegistry()
	testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result := ProbeHTTP(testCTX, ts.URL,
		config.Module{Timeout: time.Second, HTTP: config.HTTPProbe{IPProtocolFallback: true, HTTPClientConfig: pconfig.DefaultHTTPClientConfig}}, registry, promslog.NewNopLogger())
	if !result {
		t.Fatalf("Redirect test failed unexpectedly")
	}
}

func TestHTTPPhases(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
	}))
	defer ts.Close()

	// Follow redirect, should succeed with 200.
	recorder := httptest.NewRecorder()
	registry := prometheus.NewRegistry()
	testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	result := ProbeHTTP(testCTX, ts.URL, config.Module{Timeout: time.Second, HTTP: config.HTTPProbe{
		IPProtocolFallback: true,
		HTTPClientConfig: pconfig.HTTPClientConfig{
			TLSConfig: pconfig.TLSConfig{InsecureSkipVerify: true},
		},
	}}, registry, promslog.NewNopLogger())
	body := recorder.Body.String()
	if !result {
		t.Fatalf("HTTP Phases test failed unexpectedly, got %s", body)
	}

	mfs, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}

	expectedMetrics := map[string]map[string]map[string]struct{}{
		"probe_http_duration_seconds": {
			"phase": {
				"connect":    {},
				"processing": {},
				"resolve":    {},
				"transfer":   {},
				"tls":        {},
			},
		},
	}

	checkMetrics(expectedMetrics, mfs, t)
}

func TestCookieJar(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			expiration := time.Now().Add(365 * 24 * time.Hour)
			cookie := http.Cookie{Name: "somecookie", Value: "cookie", Expires: expiration}
			http.SetCookie(w, &cookie)
			http.Redirect(w, r, "/noredirect", http.StatusFound)
		}
		if r.URL.Path == "/noredirect" {
			cookie, err := r.Cookie("somecookie")
			if err != nil {
				t.Fatalf("Error retrieving cookie, got %v", err)
			}
			if cookie.String() != "somecookie=cookie" {
				t.Errorf("Error incorrect cookie value received, got %v, wanted %v", cookie.String(), "somecookie=cookie")
			}
		}
	}))
	defer ts.Close()

	recorder := httptest.NewRecorder()
	registry := prometheus.NewRegistry()
	testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result := ProbeHTTP(testCTX, ts.URL, config.Module{Timeout: time.Second, HTTP: config.HTTPProbe{IPProtocolFallback: true, HTTPClientConfig: pconfig.DefaultHTTPClientConfig}}, registry, promslog.NewNopLogger())
	body := recorder.Body.String()
	if !result {
		t.Fatalf("Redirect test failed unexpectedly, got %s", body)
	}
}

func TestSkipResolvePhase(t *testing.T) {
	type testdata struct {
		skipResolve     bool
		proxyFromEnv    bool
		proxyFromConfig bool
		expectResolve   bool
	}

	if testing.Short() {
		t.Skip("skipping network dependent test")
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer ts.Close()

	testcases := map[string]testdata{
		"Without Proxy with skipping resolve": {
			skipResolve:     true,
			proxyFromEnv:    false,
			proxyFromConfig: false,
			expectResolve:   true,
		},
		"Without Proxy without skipping resolve": {
			skipResolve:     false,
			proxyFromEnv:    false,
			proxyFromConfig: false,
			expectResolve:   true,
		},
		"With Proxy config without skipping resolve": {
			skipResolve:     false,
			proxyFromEnv:    false,
			proxyFromConfig: true,
			expectResolve:   true,
		},
		"With Proxy config with skipping resolve": {
			skipResolve:     true,
			proxyFromEnv:    false,
			proxyFromConfig: true,
			expectResolve:   false,
		},
		"With Proxy env without skipping resolve": {
			skipResolve:     false,
			proxyFromEnv:    true,
			proxyFromConfig: false,
			expectResolve:   true,
		},
		"With Proxy env with skipping resolve": {
			skipResolve:     true,
			proxyFromEnv:    true,
			proxyFromConfig: false,
			expectResolve:   false,
		},
	}

	for name, tc := range testcases {
		t.Run(name, func(t *testing.T) {
			registry := prometheus.NewRegistry()
			testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			httpCfg := pconfig.DefaultHTTPClientConfig
			if tc.proxyFromConfig {
				u, err := url.Parse("http://127.0.0.1:3128")
				if err != nil {
					t.Fatal(err.Error())
				}
				httpCfg.ProxyURL = pconfig.URL{
					URL: u,
				}
			}
			if tc.proxyFromEnv {
				t.Setenv("HTTP_PROXY", "http://127.0.0.1:3128")
				httpCfg.ProxyFromEnvironment = true
			}

			result := ProbeHTTP(testCTX, ts.URL,
				config.Module{Timeout: time.Second, HTTP: config.HTTPProbe{IPProtocolFallback: true, HTTPClientConfig: httpCfg, SkipResolvePhaseWithProxy: tc.skipResolve}}, registry, promslog.NewNopLogger())

			// Skip probe output check in case of proxy, as there is no test proxy running on that endpoint
			if !tc.proxyFromConfig && !tc.proxyFromEnv {
				if !result {
					t.Fatalf("Probe unsuccessful")
				}
			}

			mfs, err := registry.Gather()
			if err != nil {
				t.Fatal(err)
			}

			expectedMetrics := map[string]map[string]map[string]struct{}{
				"probe_http_duration_seconds": {
					"phase": {
						"connect":    {},
						"processing": {},
						"transfer":   {},
						"tls":        {},
					},
				},
			}
			if tc.expectResolve {
				expectedMetrics["probe_http_duration_seconds"]["phase"]["resolve"] = struct{}{}
			}

			checkMetrics(expectedMetrics, mfs, t)
		})
	}
}

func TestBody(t *testing.T) {
	body := "Test Body"
	tmpBodyFile, err := os.CreateTemp("", "body.txt")
	if err != nil {
		t.Fatalf("Error creating body tempfile: %s", err)
	}
	if _, err := tmpBodyFile.Write([]byte(body)); err != nil {
		t.Fatalf("Error writing body tempfile: %s", err)
	}
	if err := tmpBodyFile.Close(); err != nil {
		t.Fatalf("Error closing body tempfie: %s", err)
	}

	tests := []config.HTTPProbe{
		{IPProtocolFallback: true, Body: body},
		{IPProtocolFallback: true, BodyFile: tmpBodyFile.Name()},
	}

	for i, test := range tests {
		ts := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			b, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatalf("Body test %d failed unexpectedly.", i)
			}
			if string(b) != body {
				t.Fatalf("Body test %d failed unexpectedly.", i)
			}
		}))
		defer ts.Close()

		registry := prometheus.NewRegistry()
		testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		result := ProbeHTTP(
			testCTX,
			ts.URL,
			config.Module{
				Timeout: time.Second,
				HTTP:    test,
			},
			registry,
			promslog.NewNopLogger(),
		)
		if !result {
			t.Fatalf("Body test %d failed unexpectedly.", i)
		}
	}
}

func TestHTTPParsingScheme(t *testing.T) {
	type serverCreator func(http.Handler) *httptest.Server

	testcases := map[string]struct {
		target          string
		serverCreator   serverCreator
		configHTTPProbe config.HTTPProbe
		expectSuccess   bool
	}{
		"lowercase http scheme": {
			target:          "http://example.com",
			serverCreator:   httptest.NewServer,
			configHTTPProbe: config.HTTPProbe{IPProtocolFallback: true},
			expectSuccess:   true,
		},
		"lowercase https scheme": {
			target:        "https://example.com",
			serverCreator: httptest.NewTLSServer,
			configHTTPProbe: config.HTTPProbe{
				IPProtocolFallback: true,
				HTTPClientConfig: pconfig.HTTPClientConfig{
					TLSConfig: pconfig.TLSConfig{InsecureSkipVerify: true},
				},
			},
			expectSuccess: true,
		},
		"uppercase http scheme": {
			target:          "HTTP://example.com",
			serverCreator:   httptest.NewServer,
			configHTTPProbe: config.HTTPProbe{IPProtocolFallback: true},
			expectSuccess:   true,
		},
		"mixed case https scheme": {
			target:        "HtTpS://example.com",
			serverCreator: httptest.NewTLSServer,
			configHTTPProbe: config.HTTPProbe{
				IPProtocolFallback: true,
				HTTPClientConfig: pconfig.HTTPClientConfig{
					TLSConfig: pconfig.TLSConfig{InsecureSkipVerify: true},
				},
			},
			expectSuccess: true,
		},
		"missing scheme": {
			target:          "example.com",
			serverCreator:   httptest.NewServer,
			configHTTPProbe: config.HTTPProbe{IPProtocolFallback: true},
			expectSuccess:   true,
		},
		"invalid scheme": {
			target:          "invalid://example.com",
			serverCreator:   httptest.NewServer,
			configHTTPProbe: config.HTTPProbe{IPProtocolFallback: true},
			expectSuccess:   false,
		},
	}

	for name, tc := range testcases {
		t.Run(name, func(t *testing.T) {
			ts := tc.serverCreator(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))
			defer ts.Close()

			// Replace the host inside url to the local test server address
			target := strings.Replace(tc.target, "example.com", ts.Listener.Addr().String(), 1)

			registry := prometheus.NewRegistry()
			testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			result := ProbeHTTP(
				testCTX,
				target,
				config.Module{
					Timeout: time.Second,
					HTTP:    tc.configHTTPProbe,
				},

				registry,
				promslog.NewNopLogger(),
			)

			if result != tc.expectSuccess {
				t.Fatalf("Test %q: expected success: %v, got: %v", name, tc.expectSuccess, result)
			}
		})
	}
}

func TestValidHTTPVersionsQUIC(t *testing.T) {
	tests := []struct {
		ValidHTTPVersions []string
		ShouldSucceed     bool
	}{
		{[]string{"HTTP/1.1", "HTTP/2.0", "HTTP/3.0"}, false},
		{[]string{"HTTP/1.1", "HTTP/2.0"}, false},
		{[]string{"HTTP/3.0"}, true},
		{[]string{"HTTP/1.1"}, false},
		{[]string{"HTTP/2.0"}, false},
		{[]string{}, true},
	}

	for i, test := range tests {
		t.Run(fmt.Sprintf("test_%d_%v", i, test.ValidHTTPVersions), func(t *testing.T) {
			s, serverURL := setupHTTP3Server(t)
			defer s.Close()

			registry := prometheus.NewRegistry()
			testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			result := ProbeHTTP(testCTX, serverURL,
				config.Module{Timeout: 5 * time.Second, HTTP: config.HTTPProbe{
					IPProtocolFallback: true,
					UseHTTP3:           true,
					ValidHTTPVersions:  test.ValidHTTPVersions,
					HTTPClientConfig: pconfig.HTTPClientConfig{
						TLSConfig: pconfig.TLSConfig{InsecureSkipVerify: true},
					},
				}}, registry, promslog.NewNopLogger())
			if result {
				for _, httpVersion := range test.ValidHTTPVersions {
					if (httpVersion == "HTTP/1.1" || httpVersion == "HTTP/2.0") && test.ShouldSucceed {
						t.Fatalf("[config.go] Did not pass config validation for ValidHTTPVersions: %v", test.ValidHTTPVersions)
					}
				}
			}
			if !result && test.ShouldSucceed {
				t.Fatalf("Test %d, ValidHTTPVersions: %v, Got result: %v, Want: %v", i, test.ValidHTTPVersions, result, test.ShouldSucceed)
			}
		})
	}
}

func TestHTTP3ProbeQUIC(t *testing.T) {
	s, serverURL := setupHTTP3Server(t)
	defer s.Close()

	registry := prometheus.NewRegistry()
	testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	result := ProbeHTTP(testCTX, serverURL,
		config.Module{
			Timeout: 5 * time.Second,
			HTTP: config.HTTPProbe{
				IPProtocolFallback: true,
				UseHTTP3:           true,
				ValidHTTPVersions:  []string{"HTTP/3.0"},
				HTTPClientConfig: pconfig.HTTPClientConfig{
					TLSConfig: pconfig.TLSConfig{InsecureSkipVerify: true},
				},
			},
		}, registry, promslog.NewNopLogger())

	if !result {
		t.Fatalf("HTTP/3 QUIC probe failed unexpectedly")
	}

	mfs, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}

	expectedResults := map[string]float64{
		"probe_http_status_code": 200,
		"probe_http_version":     3,
	}
	checkRegistryResults(expectedResults, mfs, t)
}

func TestHTTP3ProbeQUICMixedCaseHTTPScheme(t *testing.T) {
	s, serverURL := setupHTTP3Server(t)
	defer s.Close()

	target := "HtTp://" + strings.TrimPrefix(serverURL, "https://")

	registry := prometheus.NewRegistry()
	testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	result := ProbeHTTP(testCTX, target, config.Module{
		Timeout: 5 * time.Second,
		HTTP: config.HTTPProbe{
			IPProtocolFallback: true,
			UseHTTP3:           true,
			ValidHTTPVersions:  []string{"HTTP/3.0"},
			HTTPClientConfig: pconfig.HTTPClientConfig{
				TLSConfig: pconfig.TLSConfig{InsecureSkipVerify: true},
			},
		},
	}, registry, promslog.NewNopLogger())

	if !result {
		t.Fatalf("HTTP/3 QUIC probe with mixed-case http scheme failed unexpectedly")
	}
}

func generateTLSConfig() (*tls.Config, error) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		return &tls.Config{}, err
	}
	template := x509.Certificate{SerialNumber: big.NewInt(1)}
	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return &tls.Config{}, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privateKey)})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return &tls.Config{}, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		NextProtos:   []string{"h3"},
	}, nil
}

func setupHTTP3Server(t *testing.T) (*http3.Server, string) {
	tlsConfig, err := generateTLSConfig()
	if err != nil {
		t.Fatalf("failed to generate TLS config: %v", err)
	}

	udpAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to resolve UDP addr: %v", err)
	}

	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		t.Fatalf("failed to listen on UDP: %v", err)
	}
	port := udpConn.LocalAddr().(*net.UDPAddr).Port
	udpConn.Close()

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	serverURL := fmt.Sprintf("https://%s", addr)

	server := &http3.Server{
		Addr:      addr,
		TLSConfig: tlsConfig,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}),
	}

	serverStarted := make(chan error, 1)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		wg.Done()
		if err := server.ListenAndServe(); err != nil {
			if !strings.Contains(err.Error(), "server closed") {
				serverStarted <- err
				return
			}
		}
	}()

	wg.Wait()

	select {
	case err := <-serverStarted:
		t.Fatalf("HTTP/3 server failed to start: %v", err)
	default:
		// Server started
	}
	return server, serverURL
}
