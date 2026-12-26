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

package main

import (
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestComputeExternalURL(t *testing.T) {
	tests := []struct {
		input string
		valid bool
	}{
		{
			input: "",
			valid: true,
		},
		{
			input: "http://proxy.com/prometheus",
			valid: true,
		},
		{
			input: "'https://url/prometheus'",
			valid: false,
		},
		{
			input: "'relative/path/with/quotes'",
			valid: false,
		},
		{
			input: "http://alertmanager.company.com",
			valid: true,
		},
		{
			input: "https://double--dash.de",
			valid: true,
		},
		{
			input: "'http://starts/with/quote",
			valid: false,
		},
		{
			input: "ends/with/quote\"",
			valid: false,
		},
	}

	for _, test := range tests {
		_, err := computeExternalURL(test.input, "0.0.0.0:9090")
		if test.valid {
			if err != nil {
				t.Errorf("unexpected error %v", err)
			}
		} else {
			if err == nil {
				t.Errorf("expected error computing %s got none", test.input)
			}
		}
	}
}

func TestServerReadHeaderTimeout(t *testing.T) {
	const (
		timeout = 250 * time.Millisecond
		// maxWait only bounds the test when the server misbehaves.
		maxWait = 10 * time.Second
	)

	started := make(chan struct{})
	release := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/fast", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("/slow", func(http.ResponseWriter, *http.Request) {
		close(started)
		<-release
	})

	srv := newServer(timeout)
	srv.Handler = mux
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	defer srv.Close()

	// send opens a connection, writes a raw request and returns all the server
	// sends until it closes the connection.
	send := func(request string) (string, error) {
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			return "", err
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(maxWait)); err != nil {
			return "", err
		}
		if _, err := io.WriteString(conn, request); err != nil {
			return "", err
		}
		b, err := io.ReadAll(conn)
		return string(b), err
	}

	const (
		ok      = "HTTP/1.1 200 OK"
		headers = " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
	)

	// This request is in its handler while the rows below run, one of which
	// lasts for the whole timeout.
	type result struct {
		response string
		err      error
	}
	slow := make(chan result, 1)
	go func() {
		response, err := send("GET /slow" + headers + "\r\n")
		slow <- result{response, err}
	}()
	select {
	case <-started:
	case r := <-slow:
		t.Fatalf("slow request ended before its handler ran: %q, %v", r.response, r.err)
	}

	tests := []struct {
		description string
		request     string
		expected    string // Start of the response, empty for no response.
	}{
		{
			description: "positive: complete headers are answered",
			request:     "GET /fast" + headers + "\r\n",
			expected:    ok,
		},
		{
			description: "negative: headers without the final empty line, connection closed",
			request:     "GET /fast" + headers,
		},
		{
			description: "boundary: request line only, connection closed",
			request:     "GET /fast HTTP/1.1\r\n",
		},
	}
	for _, test := range tests {
		t.Run(test.description, func(t *testing.T) {
			response, err := send(test.request)
			if err != nil {
				t.Fatalf("connection not closed by the server: %v", err)
			}
			if test.expected == "" && response != "" {
				t.Errorf("unexpected response %q", response)
			}
			if !strings.HasPrefix(response, test.expected) {
				t.Errorf("response %q, expected it to start with %q", response, test.expected)
			}
		})
	}

	// The timeout has passed. It must not have ended the running request.
	close(release)
	if r := <-slow; r.err != nil || !strings.HasPrefix(r.response, ok) {
		t.Errorf("slow request: response %q, error %v, expected %q", r.response, r.err, ok)
	}
}
