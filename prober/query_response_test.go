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
	"io"
	"log/slog"
	"testing"

	"github.com/prometheus/blackbox_exporter/config"
)

func TestReadLineUntilRegexpMatchIRC(t *testing.T) {
	re := config.MustNewRegexp("^:[^ ]+ 001")
	logger := slog.New(slog.DiscardHandler)

	input := ":ircd.localhost NOTICE AUTH :*** Looking up your hostname...\nERROR: Your IP address has been blacklisted.\n"
	reader := bufio.NewReader(bytes.NewReader([]byte(input)))

	_, match, err := readLineUntilRegexpMatch(reader, re, logger)
	if match != nil {
		t.Fatalf("expected no match, got match on error input")
	}
	if err != nil {
		t.Fatalf("expected nil error on EOF, got %v", err)
	}
}

func TestReadLineUntilRegexpMatchMultipleLinesInOneRead(t *testing.T) {
	re := config.MustNewRegexp("^second")
	logger := slog.New(slog.DiscardHandler)

	input := "first\nsecond\nthird\n"
	reader := bufio.NewReader(bytes.NewReader([]byte(input)))

	line, match, err := readLineUntilRegexpMatch(reader, re, logger)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if match == nil {
		t.Fatal("expected match")
	}
	if string(line) != "second" {
		t.Fatalf("got line %q, want %q", line, "second")
	}
}

func TestReadUntilRegexpMatchNoNewline(t *testing.T) {
	re := config.MustNewRegexp("^SSH-2.0-")
	logger := slog.New(slog.DiscardHandler)

	input := "SSH-2.0-OpenSSH_6.9p1"
	reader := bufio.NewReader(bytes.NewReader([]byte(input)))

	line, match, err := readUntilRegexpMatch(reader, re, logger)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if match == nil {
		t.Fatal("expected match")
	}
	if string(line) != "SSH-2.0-" {
		t.Fatalf("got line %q, want %q", line, "SSH-2.0-")
	}
	rest, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if string(rest) != "OpenSSH_6.9p1" {
		t.Fatalf("got tail %q, want %q", rest, "OpenSSH_6.9p1")
	}
}
