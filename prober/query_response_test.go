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
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/promslog"

	"github.com/prometheus/blackbox_exporter/config"
)

func TestReadRegexpMatch(t *testing.T) {
	logger := promslog.NewNopLogger()
	tests := []struct {
		name     string
		skipLine bool
		re       string
		input    string
		want     string
		tail     string
	}{
		{
			name:  "irc banner does not match",
			re:    "^:[^ ]+ 001",
			input: ":ircd.localhost NOTICE AUTH :*** Looking up your hostname...\nERROR: Your IP address has been blacklisted.\n",
		},
		{
			name:  "multiple lines in one read",
			re:    "^second",
			input: "first\nsecond\nthird\n",
			want:  "second",
		},
		{
			name:     "no newline",
			skipLine: true,
			re:       "^SSH-2.0-",
			input:    "SSH-2.0-OpenSSH_6.9p1",
			want:     "SSH-2.0-",
			tail:     "OpenSSH_6.9p1",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			reader := bufferedReader(bytes.NewReader([]byte(test.input)))
			re := config.MustNewRegexp(test.re)
			var (
				line  []byte
				match []int
				err   error
			)
			if test.skipLine {
				line, match, err = readUntilRegexpMatch(reader, re, logger)
			} else {
				line, match, err = readLineUntilRegexpMatch(reader, re, logger)
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if test.want == "" {
				if match != nil {
					t.Fatalf("expected no match, got %q", line)
				}
				return
			}
			if match == nil {
				t.Fatal("expected match")
			}
			if string(line) != test.want {
				t.Fatalf("got line %q, want %q", line, test.want)
			}
			if test.tail == "" {
				return
			}
			rest, err := io.ReadAll(reader)
			if err != nil {
				t.Fatal(err)
			}
			if string(rest) != test.tail {
				t.Fatalf("got tail %q, want %q", rest, test.tail)
			}
		})
	}
}

func TestReadLineUntilRegexpMatchEdges(t *testing.T) {
	logger := promslog.NewNopLogger()
	stopped := errors.New("stopped")

	tests := []struct {
		name    string
		re      string
		input   []byte
		readErr error
		want    string
		wantErr bool
	}{
		{
			name:  "crlf",
			re:    "^OK$",
			input: []byte("OK\r\n"),
			want:  "OK",
		},
		{
			name:    "stopped mid-line",
			re:      "^SSH-2.0-Open$",
			input:   []byte("SSH-2.0-Open"),
			readErr: stopped,
			wantErr: true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var r io.Reader = bytes.NewReader(test.input)
			if test.readErr != nil {
				r = &prefixThenErr{b: test.input, err: test.readErr}
			}
			line, match, err := readLineUntilRegexpMatch(bufio.NewReader(r), config.MustNewRegexp(test.re), logger)
			if test.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				if match != nil {
					t.Fatalf("matched %q", line)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if match == nil {
				t.Fatal("expected match")
			}
			if string(line) != test.want {
				t.Fatalf("got line %q, want %q", line, test.want)
			}
		})
	}
}

// countReader records how many bytes the probe reader pulls from the source.
type countReader struct {
	r io.Reader
	n int
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

// prefixThenErr returns b and then err, including when both come from one Read.
type prefixThenErr struct {
	b   []byte
	err error
}

func (r *prefixThenErr) Read(p []byte) (int, error) {
	if len(r.b) == 0 {
		return 0, r.err
	}
	n := copy(p, r.b)
	r.b = r.b[n:]
	if len(r.b) == 0 {
		return n, r.err
	}
	return n, nil
}

func TestReadLineUntilRegexpMatchBufferLimit(t *testing.T) {
	logger := promslog.NewNopLogger()
	re := config.MustNewRegexp("^A+$")

	fits := append(bytes.Repeat([]byte("A"), bufio.MaxScanTokenSize-1), '\n')
	line, match, err := readLineUntilRegexpMatch(bufferedReader(bytes.NewReader(fits)), re, logger)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if match == nil || string(line) != string(fits[:len(fits)-1]) {
		t.Fatalf("got %q, match %v", line, match)
	}

	extra := 4096
	payload := append(bytes.Repeat([]byte("A"), bufio.MaxScanTokenSize+extra), '\n')
	counted := &countReader{r: bytes.NewReader(payload)}
	_, match, err = readLineUntilRegexpMatch(bufferedReader(counted), re, logger)
	if err != bufio.ErrBufferFull {
		t.Fatalf("got err %v, want ErrBufferFull", err)
	}
	if match != nil {
		t.Fatal("matched a line past the buffer")
	}
	if counted.n > bufio.MaxScanTokenSize {
		t.Fatalf("read %d bytes, limit %d", counted.n, bufio.MaxScanTokenSize)
	}
}

// chunkReader returns one chunk per Read, so a later chunk stays unread until
// the caller asks for more than it has buffered.
type chunkReader struct {
	chunks [][]byte
}

func (r *chunkReader) Read(p []byte) (int, error) {
	if len(r.chunks) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.chunks[0])
	if n < len(r.chunks[0]) {
		r.chunks[0] = r.chunks[0][n:]
		return n, nil
	}
	r.chunks = r.chunks[1:]
	return n, nil
}

func TestReadUntilRegexpMatchSplitReads(t *testing.T) {
	logger := promslog.NewNopLogger()
	r := &chunkReader{chunks: [][]byte{[]byte("SSH-2.0-"), []byte("OpenSSH")}}
	type result struct {
		line  []byte
		match []int
		err   error
	}
	ch := make(chan result, 1)
	go func() {
		line, match, err := readUntilRegexpMatch(bufferedReader(r), config.MustNewRegexp("SSH-2\\.0-OpenSSH"), logger)
		ch <- result{line, match, err}
	}()
	select {
	case got := <-ch:
		if got.err != nil {
			t.Fatalf("unexpected error: %v", got.err)
		}
		if got.match == nil || string(got.line) != "SSH-2.0-OpenSSH" {
			t.Fatalf("got %q, match %v", got.line, got.match)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for the second read")
	}
}

func TestReadUntilRegexpMatchBufferLimit(t *testing.T) {
	logger := promslog.NewNopLogger()
	extra := 4096
	payload := bytes.Repeat([]byte("A"), bufio.MaxScanTokenSize+extra)
	counted := &countReader{r: bytes.NewReader(payload)}
	_, match, err := readUntilRegexpMatch(bufferedReader(counted), config.MustNewRegexp("^<done/>$"), logger)
	if err != bufio.ErrBufferFull {
		t.Fatalf("got err %v, want ErrBufferFull", err)
	}
	if match != nil {
		t.Fatal("matched a reply past the buffer")
	}
	if counted.n > bufio.MaxScanTokenSize {
		t.Fatalf("read %d bytes, limit %d", counted.n, bufio.MaxScanTokenSize)
	}
}

func TestReadUntilRegexpMatchNoMatch(t *testing.T) {
	line, match, err := readUntilRegexpMatch(bufferedReader(bytes.NewReader([]byte("hello"))), config.MustNewRegexp("^SSH-2.0-"), promslog.NewNopLogger())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if match != nil {
		t.Fatalf("matched %q", line)
	}
}

func TestReadUntilRegexpMatchLeavesTail(t *testing.T) {
	reader := bufferedReader(bytes.NewReader([]byte("<a/><b/>")))
	line, match, err := readUntilRegexpMatch(reader, config.MustNewRegexp("^<a/>"), promslog.NewNopLogger())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if match == nil || string(line) != "<a/>" {
		t.Fatalf("got %q, match %v", line, match)
	}
	rest, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if string(rest) != "<b/>" {
		t.Fatalf("got tail %q, want %q", rest, "<b/>")
	}
}

func TestProbeQueryResponsesLineWithinBuffer(t *testing.T) {
	body := append(bytes.Repeat([]byte("B"), 32*1024), '\n')
	probeExpectBytes(t, [][]byte{body}, []config.QueryResponse{{
		Expect: config.MustNewRegexp("^B+$"),
	}})
}

func TestProbeQueryResponsesExpectBytesSplitReads(t *testing.T) {
	probeExpectBytes(t, [][]byte{[]byte("not-"), []byte("a-line")}, []config.QueryResponse{{
		ExpectBytes: "not-a-line",
	}})
}

func TestProbeQueryResponsesExpectBytesAfterLineInOneWrite(t *testing.T) {
	probeExpectBytes(t, [][]byte{[]byte("OK\nXYZ")}, []config.QueryResponse{
		{Expect: config.MustNewRegexp("^OK$")},
		{ExpectBytes: "XYZ"},
	})
}

func probeExpectBytes(t *testing.T, writes [][]byte, steps []config.QueryResponse) {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() {
		client.Close()
		server.Close()
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		var err error
		for _, chunk := range writes {
			_, err = server.Write(chunk)
			if err != nil {
				break
			}
		}
		errCh <- err
	}()

	module := config.Module{TCP: config.TCPProbe{QueryResponse: steps}}
	if !probeQueryResponses(ctx, "pipe", client, module, "tcp", prometheus.NewRegistry(), promslog.NewNopLogger()) {
		t.Fatal("probe failed, expected success")
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
}
