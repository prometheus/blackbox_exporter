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
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/promslog"

	"github.com/prometheus/blackbox_exporter/config"
	"github.com/prometheus/blackbox_exporter/prober/filter"
)

// Check if expected results are in the registry
func checkRegistryResults(expRes map[string]float64, mfs []*dto.MetricFamily, t *testing.T) {
	res := make(map[string]float64)
	for i := range mfs {
		res[mfs[i].GetName()] = mfs[i].Metric[0].GetGauge().GetValue()
	}
	for k, v := range expRes {
		val, ok := res[k]
		if !ok {
			t.Fatalf("Expected metric %v not found in returned metrics", k)
		}
		if val != v {
			t.Fatalf("Expected: %v: %v, got: %v: %v", k, v, k, val)
		}
	}
}

// Check if expected labels are in the registry
func checkRegistryLabels(expRes map[string]map[string]string, mfs []*dto.MetricFamily, t *testing.T) {
	results := make(map[string]map[string]string)
	for _, mf := range mfs {
		result := make(map[string]string)
		for _, metric := range mf.Metric {
			for _, l := range metric.GetLabel() {
				result[l.GetName()] = l.GetValue()
			}
		}
		results[mf.GetName()] = result
	}

	for metric, labelValues := range expRes {
		if _, ok := results[metric]; !ok {
			t.Fatalf("Expected metric %v not found in returned metrics", metric)
		}
		for name, exp := range labelValues {
			val, ok := results[metric][name]
			if !ok {
				t.Fatalf("Expected label %v for metric %v not found in returned metrics", val, name)
			}
			if val != exp {
				t.Fatalf("Expected: %v{%q=%q}, got: %v{%q=%q}", metric, name, exp, metric, name, val)
			}
		}
	}
}

func generateCertificateTemplate(expiry time.Time, IPAddressSAN bool) *x509.Certificate {
	template := &x509.Certificate{
		BasicConstraintsValid: true,
		SubjectKeyId:          []byte{1},
		SerialNumber:          big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   "Example",
			Organization: []string{"Example Org"},
		},
		NotBefore:   time.Now(),
		NotAfter:    expiry,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
	}

	template.DNSNames = append(template.DNSNames, "localhost")
	if IPAddressSAN {
		template.IPAddresses = append(template.IPAddresses, net.ParseIP("127.0.0.1"))
		template.IPAddresses = append(template.IPAddresses, net.ParseIP("::1"))
	}

	return template
}

func generateCertificate(template, _ *x509.Certificate, publickey *rsa.PublicKey, privatekey *rsa.PrivateKey) (*x509.Certificate, []byte) {
	derCert, err := x509.CreateCertificate(rand.Reader, template, template, publickey, privatekey)
	if err != nil {
		panic(fmt.Sprintf("Error signing test-certificate: %s", err))
	}
	cert, err := x509.ParseCertificate(derCert)
	if err != nil {
		panic(fmt.Sprintf("Error parsing test-certificate: %s", err))
	}
	pemCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derCert})
	return cert, pemCert
}

func generateSignedCertificate(template, parentCert *x509.Certificate, parentKey *rsa.PrivateKey) (*x509.Certificate, []byte, *rsa.PrivateKey) {
	privatekey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(fmt.Sprintf("Error creating rsa key: %s", err))
	}
	cert, pemCert := generateCertificate(template, parentCert, &privatekey.PublicKey, parentKey)
	return cert, pemCert, privatekey
}

func generateSelfSignedCertificate(template *x509.Certificate) (*x509.Certificate, []byte, *rsa.PrivateKey) {
	privatekey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(fmt.Sprintf("Error creating rsa key: %s", err))
	}
	publickey := &privatekey.PublicKey

	cert, pemCert := generateCertificate(template, template, publickey, privatekey)
	return cert, pemCert, privatekey
}

func generateSelfSignedCertificateWithPrivateKey(template *x509.Certificate, privatekey *rsa.PrivateKey) (*x509.Certificate, []byte) {
	publickey := &privatekey.PublicKey
	cert, pemCert := generateCertificate(template, template, publickey, privatekey)
	return cert, pemCert
}

// crlCertOptions describes a certificate to generate for CRL tests.
type crlCertOptions struct {
	CommonName string
	Serial     int64
	CRLURL     string // CRL distribution point; empty means the cert has none
	IsCA       bool   // CA certs are allowed to sign certificates and CRLs
}

// generateCRLTestCert creates a certificate from opts, signed by parent. When
// parent is nil the certificate is self-signed. Unlike generateSignedCertificate
// this honours parent, so the resulting chain has correct issuer names.
func generateCRLTestCert(t *testing.T, opts crlCertOptions, parent *x509.Certificate, parentKey *rsa.PrivateKey) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()

	template := generateCertificateTemplate(time.Now().Add(24*time.Hour), true)
	template.NotBefore = time.Now().Add(-1 * time.Hour)
	template.Subject.CommonName = opts.CommonName
	template.SerialNumber = big.NewInt(opts.Serial)
	template.IsCA = opts.IsCA
	if opts.IsCA {
		template.KeyUsage |= x509.KeyUsageCRLSign
	}
	if opts.CRLURL != "" {
		template.CRLDistributionPoints = []string{opts.CRLURL}
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating key for %q: %s", opts.CommonName, err)
	}

	signer, signerKey := template, key
	if parent != nil {
		signer, signerKey = parent, parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, template, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatalf("creating certificate %q: %s", opts.CommonName, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parsing certificate %q: %s", opts.CommonName, err)
	}
	return cert, key
}

// createCRL creates a DER-encoded CRL signed by issuer. Serials in revoked are
// listed as revoked; thisUpdate/nextUpdate control validity and staleness.
func createCRL(t *testing.T, issuer *x509.Certificate, issuerKey *rsa.PrivateKey, thisUpdate, nextUpdate time.Time, revoked ...int64) []byte {
	t.Helper()
	var revokedEntries []x509.RevocationListEntry
	for _, serial := range revoked {
		revokedEntries = append(revokedEntries, x509.RevocationListEntry{
			SerialNumber:   big.NewInt(serial),
			RevocationTime: time.Now().Add(-1 * time.Hour),
		})
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    big.NewInt(1),
		ThisUpdate:                thisUpdate,
		NextUpdate:                nextUpdate,
		RevokedCertificateEntries: revokedEntries,
	}, issuer, issuerKey)
	if err != nil {
		t.Fatalf("creating CRL: %s", err)
	}
	return der
}

// newCRLServer serves the given DER-encoded CRL and is torn down with the test.
func newCRLServer(t *testing.T, der []byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/pkix-crl")
		if _, err := w.Write(der); err != nil {
			t.Errorf("writing CRL response: %s", err)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// chainState builds a TLS connection state from an ordered certificate chain.
func chainState(chain ...*x509.Certificate) *tls.ConnectionState {
	return &tls.ConnectionState{PeerCertificates: chain}
}

// serverTLSCert builds a tls.Certificate presenting the given chain, signed with key.
func serverTLSCert(key *rsa.PrivateKey, chain ...*x509.Certificate) tls.Certificate {
	raw := make([][]byte, 0, len(chain))
	for _, cert := range chain {
		raw = append(raw, cert.Raw)
	}
	return tls.Certificate{Certificate: raw, PrivateKey: key}
}

// getMetricValue returns the value of the first metric in the named family.
func getMetricValue(mfs []*dto.MetricFamily, name string) (float64, bool) {
	for _, mf := range mfs {
		if mf.GetName() == name && len(mf.GetMetric()) > 0 {
			return mf.GetMetric()[0].GetGauge().GetValue(), true
		}
	}
	return 0, false
}

// getMetricWithLabels returns the value of the metric in the named family whose
// labels are a superset of the given labels.
func getMetricWithLabels(mfs []*dto.MetricFamily, name string, labels map[string]string) (float64, bool) {
	for _, mf := range mfs {
		if mf.GetName() != name {
			continue
		}
		for _, m := range mf.GetMetric() {
			if metricHasLabels(m, labels) {
				return m.GetGauge().GetValue(), true
			}
		}
	}
	return 0, false
}

func metricHasLabels(m *dto.Metric, labels map[string]string) bool {
	for wantName, wantValue := range labels {
		found := false
		for _, l := range m.GetLabel() {
			if l.GetName() == wantName && l.GetValue() == wantValue {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func TestChooseProtocol(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping network dependent test")
	}
	ctx := context.Background()
	registry := prometheus.NewPedanticRegistry()
	logger := promslog.New(&promslog.Config{})

	ip, _, err := chooseProtocol(ctx, "ip4", true, "ipv6.google.com", registry, logger)
	if err != nil {
		t.Error(err)
	}
	if ip == nil || ip.IP.To4() != nil {
		t.Error("with fallback it should answer")
	}

	registry = prometheus.NewPedanticRegistry()

	ip, _, err = chooseProtocol(ctx, "ip4", false, "ipv6.google.com", registry, logger)
	if err != nil && !err.(*net.DNSError).IsNotFound {
		t.Error(err)
	} else if err == nil {
		t.Error("should set error")
	}
	if ip != nil {
		t.Error("without fallback it should not answer")
	}
}

func checkMetrics(expected map[string]map[string]map[string]struct{}, mfs []*dto.MetricFamily, t *testing.T) {
	type (
		valueValidation struct {
			found bool
		}
		labelValidation struct {
			found  bool
			values map[string]valueValidation
		}
		metricValidation struct {
			found  bool
			labels map[string]labelValidation
		}
	)

	foundMetrics := map[string]metricValidation{}

	for mname, labels := range expected {
		var mv metricValidation
		if labels != nil {
			mv.labels = map[string]labelValidation{}
			for lname, values := range labels {
				var lv labelValidation
				if values != nil {
					lv.values = map[string]valueValidation{}
					for vname := range values {
						lv.values[vname] = valueValidation{}
					}
				}
				mv.labels[lname] = lv
			}
		}
		foundMetrics[mname] = mv
	}

	for _, mf := range mfs {
		info, wanted := foundMetrics[mf.GetName()]
		if !wanted {
			continue
		}
		info.found = true
		for _, metric := range mf.GetMetric() {
			if info.labels == nil {
				continue
			}
			for _, lp := range metric.Label {
				if label, labelWanted := info.labels[lp.GetName()]; labelWanted {
					label.found = true
					if label.values != nil {
						if value, wanted := label.values[lp.GetValue()]; !wanted {
							t.Fatalf("Unexpected label %s=%s", lp.GetName(), lp.GetValue())
						} else if value.found {
							t.Fatalf("Label %s=%s duplicated", lp.GetName(), lp.GetValue())
						}
						label.values[lp.GetValue()] = valueValidation{found: true}
					}
					info.labels[lp.GetName()] = label
				}
			}
		}
		foundMetrics[mf.GetName()] = info
	}

	for mname, m := range foundMetrics {
		if !m.found {
			t.Fatalf("metric %s wanted, not found", mname)
		}
		for lname, label := range m.labels {
			if !label.found {
				t.Fatalf("metric %s, label %s wanted, not found", mname, lname)
			}
			for vname, value := range label.values {
				if !value.found {
					t.Fatalf("metric %s, label %s, value %s wanted, not found", mname, lname, vname)
				}
			}
		}
	}
}

func TestGetSerialNumber(t *testing.T) {
	tests := []struct {
		name         string
		serialNumber *big.Int
		expected     string
	}{
		{
			name: "Serial number with leading zeros",
			serialNumber: func() *big.Int {
				serialNumber, _ := new(big.Int).SetString("0BFFBC11F1907D02AF719AFCD64FB253", 16)
				return serialNumber
			}(),
			expected: "0bffbc11f1907d02af719afcd64fb253",
		},
		{
			name: "Serial number without leading zeros",
			serialNumber: func() *big.Int {
				serialNumber, _ := new(big.Int).SetString("BBFFBC11F1907D02AF719AFCD64FB253", 16)
				return serialNumber
			}(),
			expected: "bbffbc11f1907d02af719afcd64fb253",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cert := &x509.Certificate{
				SerialNumber: tt.serialNumber,
			}
			state := &tls.ConnectionState{
				PeerCertificates: []*x509.Certificate{cert},
			}
			result := getSerialNumber(state)
			if result != tt.expected {
				t.Errorf("expected %s, got %s", tt.expected, result)
			}
		})
	}
}

func checkAbsentMetrics(absent []string, mfs []*dto.MetricFamily, t *testing.T) {
	for _, v := range mfs {
		name := v.GetName()
		if slices.Contains(absent, name) {
			t.Fatalf("metric %s was found but should be absent", name)
		}
	}
}

type filterCtxKey struct{}

// noChecks allows everything. Test filters embed it and override the checks they use.
type noChecks struct{}

func (noChecks) Target(context.Context, string) error       { return nil }
func (noChecks) Dial(context.Context, netip.AddrPort) error { return nil }

// portFilter rejects connections to one port and records every dial it sees.
type portFilter struct {
	noChecks
	port uint16

	mu    sync.Mutex
	dials []netip.AddrPort
	// noCtx are the ports of dials that did not get the probe context.
	noCtx []uint16
}

func (f *portFilter) Dial(ctx context.Context, addr netip.AddrPort) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dials = append(f.dials, addr)
	if ctx.Value(filterCtxKey{}) == nil {
		f.noCtx = append(f.noCtx, addr.Port())
	}
	if addr.Port() == f.port {
		return errors.New("port denied")
	}
	return nil
}

func (f *portFilter) dialedPorts() map[uint16]bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	ports := map[uint16]bool{}
	for _, d := range f.dials {
		ports[d.Port()] = true
	}
	return ports
}

// serverPort returns the port of a test server, given its URL or its host:port address.
func serverPort(server string) uint16 {
	return netip.MustParseAddrPort(server[strings.LastIndex(server, "/")+1:]).Port()
}

func serveTCP(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if handle != nil {
				handle(c)
			}
			c.Close()
		}
	}()
	return ln.Addr().String()
}

// filterProbe is one probe against a local server, and the ports a filter must see.
type filterProbe struct {
	probe  ProbeFn
	target string
	module config.Module
	// ports are the server ports the probe connects to. The last one is denied in the deny run.
	ports []uint16
	// notDialed are ports the probe must not connect to, such as a target behind a proxy.
	notDialed []uint16
}

var loopbackDeny = config.Filter{DenyCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}

// checkFilterDials runs p with a filter that allows all, one that denies its last port, and a module filter.
func checkFilterDials(t *testing.T, p filterProbe) {
	t.Helper()
	t.Run("allow", func(t *testing.T) {
		f := &portFilter{}
		runFilterProbe(t, p, f, true)
		checkDials(t, p, f)
	})
	t.Run("deny", func(t *testing.T) {
		f := &portFilter{port: p.ports[len(p.ports)-1]}
		runFilterProbe(t, p, f, false)
		checkDials(t, p, f)
	})
	// The handler passes the module filter.
	t.Run("config", func(t *testing.T) {
		runFilterProbe(t, p, loopbackDeny.Rules(), false)
	})
}

// runFilterProbe runs p with f and checks the probe result and probe_failed_due_to_filter.
func runFilterProbe(t *testing.T, p filterProbe, f filter.Filter, wantSuccess bool) {
	t.Helper()
	registry := prometheus.NewRegistry()
	ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), filterCtxKey{}, true), 5*time.Second)
	defer cancel()
	if ok := p.probe(ctx, p.target, p.module, registry, promslog.NewNopLogger(), f); ok != wantSuccess {
		t.Fatalf("probe success = %v, want %v", ok, wantSuccess)
	}
	mfs, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	v, found := getMetricWithLabels(mfs, "probe_failed_due_to_filter", map[string]string{"prober": p.module.Prober})
	if rejected := v == 1; !found || rejected == wantSuccess {
		t.Fatalf("probe_failed_due_to_filter = %v (found=%v), probe success = %v", v, found, wantSuccess)
	}
}

// checkDials checks the ports that f saw, and that each dial got the probe context.
func checkDials(t *testing.T, p filterProbe, f *portFilter) {
	t.Helper()
	dialed := f.dialedPorts()
	for _, port := range p.ports {
		if !dialed[port] {
			t.Errorf("filter did not see a dial to port %d, saw %v", port, f.dials)
		}
	}
	for _, port := range p.notDialed {
		if dialed[port] {
			t.Errorf("filter saw a dial to port %d, want only %v", port, p.ports)
		}
	}
	if len(f.noCtx) > 0 {
		t.Errorf("dials to ports %v did not get the probe context", f.noCtx)
	}
}

func TestDialQUIC(t *testing.T) {
	ips, err := net.DefaultResolver.LookupNetIP(context.Background(), "ip", "localhost")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		addr string
		// want is the zero AddrPort for an address that must fail before the filter runs.
		want    netip.AddrPort
		wantNet string
	}{
		// The default http3 dial prefers IPv4 for a host with both families.
		{name: "localhost", addr: "localhost:443", want: netip.MustParseAddrPort("127.0.0.1:443"), wantNet: "udp4"},
		{name: "::1", addr: "[::1]:443", want: netip.MustParseAddrPort("[::1]:443"), wantNet: "udp6"},
		{name: "missing port", addr: "localhost"},
		{name: "named port", addr: "localhost:https"},
		{name: "port out of range", addr: "localhost:65536"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := &portFilter{port: 443}
			_, err := dialQUIC(context.Background(), f, tc.addr, nil, nil)
			if err == nil {
				t.Fatal("dialQUIC succeeded past a rejecting filter")
			}
			if !tc.want.IsValid() {
				if len(f.dials) != 0 {
					t.Fatalf("dialQUIC ran the filter for %q: %v", tc.addr, f.dials)
				}
				return
			}
			if len(f.dials) != 1 || f.dials[0] != tc.want {
				t.Fatalf("dials = %v, want [%v] (localhost resolves to %v)", f.dials, tc.want, ips)
			}
			if opErr, ok := errors.AsType[*net.OpError](err); !ok || opErr.Net != tc.wantNet {
				t.Fatalf("error = %v, want a %s *net.OpError", err, tc.wantNet)
			}
		})
	}
}

func TestWithRejectGauge(t *testing.T) {
	registry := prometheus.NewRegistry()
	if f := withRejectGauge(registry, nil, "tcp"); f != nil {
		t.Fatalf("withRejectGauge = %v, want nil", f)
	}
	mfs, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	// Without a filter the probe output must not change.
	checkAbsentMetrics([]string{"probe_failed_due_to_filter"}, mfs, t)
}
