// Copyright 2021 The Prometheus Authors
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
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"testing"
	"time"

	"google.golang.org/grpc/metadata"

	"github.com/prometheus/client_golang/prometheus"
	pconfig "github.com/prometheus/common/config"
	"github.com/prometheus/common/promslog"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	"google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"

	"github.com/prometheus/blackbox_exporter/config"
)

func TestGRPCConnection(t *testing.T) {
	if os.Getenv("CI") == "true" {
		t.Skip("skipping; CI is failing on ipv6 dns requests")
	}

	ln, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatalf("Error listening on socket: %s", err)
	}
	defer ln.Close()

	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("Error retrieving port for socket: %s", err)
	}
	s := grpc.NewServer()
	healthServer := health.NewServer()
	healthServer.SetServingStatus("service", grpc_health_v1.HealthCheckResponse_SERVING)
	grpc_health_v1.RegisterHealthServer(s, healthServer)

	go func() {
		if err := s.Serve(ln); err != nil {
			t.Errorf("failed to serve: %v", err)
			return
		}
	}()
	defer s.GracefulStop()

	testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	registry := prometheus.NewRegistry()

	result := ProbeGRPC(testCTX, "localhost:"+port,
		config.Module{
			Timeout: time.Second, GRPC: config.GRPCProbe{
				IPProtocolFallback: false,
			},
		}, registry, promslog.NewNopLogger())

	if !result {
		t.Fatalf("GRPC probe failed")
	}

	mfs, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}

	expectedMetrics := map[string]map[string]map[string]struct{}{
		"probe_grpc_healthcheck_response": {
			"serving_status": {
				"UNKNOWN":         {},
				"SERVING":         {},
				"NOT_SERVING":     {},
				"SERVICE_UNKNOWN": {},
			},
		},
	}

	checkMetrics(expectedMetrics, mfs, t)

	expectedResults := map[string]float64{
		"probe_grpc_ssl":         0,
		"probe_grpc_status_code": 0,
	}

	checkRegistryResults(expectedResults, mfs, t)
}

func TestGRPCConnectionWithMetadata(t *testing.T) {
	if os.Getenv("CI") == "true" {
		t.Skip("skipping; CI is failing on ipv6 dns requests")
	}

	binaryMetadataValue := []byte{'t', 'e', 's', 't'}

	ln, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatalf("Error listening on socket: %s", err)
	}
	defer ln.Close()

	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("Error retrieving port for socket: %s", err)
	}

	metadataUnaryInterceptor := func(ctx context.Context,
		req any,
		_ *grpc.UnaryServerInfo,
		handler grpc.UnaryHandler,
	) (any, error) {
		h, err := handler(ctx, req)
		md, _ := metadata.FromIncomingContext(ctx)

		expectedMetadata := map[string][]string{
			"key1":          {"value1", "value2"},
			"key2-bin":      {string(binaryMetadataValue)},
			"authorization": {"Bearer token"},
		}

		for key, expectedValues := range expectedMetadata {
			actualValues := md.Get(key)
			if len(actualValues) != len(expectedValues) {
				t.Fatalf("Metadata key '%s' length mismatch. Expected %d, got %d", key, len(expectedValues), len(actualValues))
			}
			for i, expectedValue := range expectedValues {
				if actualValues[i] != expectedValue {
					t.Fatalf("Metadata key '%s' value mismatch at index %d. Expected '%s', got '%s'", key, i, expectedValue, actualValues[i])
				}
			}
		}

		return h, err
	}

	serverInterceptor := grpc.UnaryInterceptor(metadataUnaryInterceptor)

	s := grpc.NewServer(serverInterceptor)
	healthServer := health.NewServer()
	healthServer.SetServingStatus("service", grpc_health_v1.HealthCheckResponse_SERVING)
	grpc_health_v1.RegisterHealthServer(s, healthServer)

	go func() {
		if err := s.Serve(ln); err != nil {
			t.Errorf("failed to serve: %v", err)
			return
		}
	}()
	defer s.GracefulStop()

	testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	registry := prometheus.NewRegistry()

	result := ProbeGRPC(testCTX, "localhost:"+port,
		config.Module{
			Timeout: time.Second, GRPC: config.GRPCProbe{
				IPProtocolFallback: false,
				Metadata: metadata.Pairs("key1", "value1",
					"key1", "value2",
					"key2-bin", string(binaryMetadataValue),
					"Authorization", "Bearer token",
				),
			},
		}, registry, promslog.NewNopLogger())

	if !result {
		t.Fatalf("GRPC probe failed")
	}

	mfs, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}

	expectedMetrics := map[string]map[string]map[string]struct{}{
		"probe_grpc_healthcheck_response": {
			"serving_status": {
				"UNKNOWN":         {},
				"SERVING":         {},
				"NOT_SERVING":     {},
				"SERVICE_UNKNOWN": {},
			},
		},
	}

	checkMetrics(expectedMetrics, mfs, t)

	expectedResults := map[string]float64{
		"probe_grpc_ssl":         0,
		"probe_grpc_status_code": 0,
	}

	checkRegistryResults(expectedResults, mfs, t)
}

func TestMultipleGRPCservices(t *testing.T) {
	if os.Getenv("CI") == "true" {
		t.Skip("skipping; CI is failing on ipv6 dns requests")
	}

	ln, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatalf("Error listening on socket: %s", err)
	}
	defer ln.Close()

	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("Error retrieving port for socket: %s", err)
	}
	s := grpc.NewServer()
	healthServer := health.NewServer()
	healthServer.SetServingStatus("service1", grpc_health_v1.HealthCheckResponse_SERVING)
	healthServer.SetServingStatus("service2", grpc_health_v1.HealthCheckResponse_NOT_SERVING)
	grpc_health_v1.RegisterHealthServer(s, healthServer)

	go func() {
		if err := s.Serve(ln); err != nil {
			t.Errorf("failed to serve: %v", err)
			return
		}
	}()
	defer s.GracefulStop()

	testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	registryService1 := prometheus.NewRegistry()

	resultService1 := ProbeGRPC(testCTX, "localhost:"+port,
		config.Module{
			Timeout: time.Second, GRPC: config.GRPCProbe{
				IPProtocolFallback: false,
				Service:            "service1",
			},
		}, registryService1, promslog.NewNopLogger())

	if !resultService1 {
		t.Fatalf("GRPC probe failed for service1")
	}

	registryService2 := prometheus.NewRegistry()
	resultService2 := ProbeGRPC(testCTX, "localhost:"+port,
		config.Module{
			Timeout: time.Second, GRPC: config.GRPCProbe{
				IPProtocolFallback: false,
				Service:            "service2",
			},
		}, registryService2, promslog.NewNopLogger())

	if resultService2 {
		t.Fatalf("GRPC probe succeed for service2")
	}

	registryService3 := prometheus.NewRegistry()
	resultService3 := ProbeGRPC(testCTX, "localhost:"+port,
		config.Module{
			Timeout: time.Second, GRPC: config.GRPCProbe{
				IPProtocolFallback: false,
				Service:            "service3",
			},
		}, registryService3, promslog.NewNopLogger())

	if resultService3 {
		t.Fatalf("GRPC probe succeed for service3")
	}
}

func TestGRPCTLSConnection(t *testing.T) {
	if os.Getenv("CI") == "true" {
		t.Skip("skipping; CI is failing on ipv6 dns requests")
	}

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

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{testcert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
	}

	ln, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatalf("Error listening on socket: %s", err)
	}
	defer ln.Close()

	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("Error retrieving port for socket: %s", err)
	}

	s := grpc.NewServer(grpc.Creds(credentials.NewTLS(tlsConfig)))
	healthServer := health.NewServer()
	healthServer.SetServingStatus("service", grpc_health_v1.HealthCheckResponse_SERVING)
	grpc_health_v1.RegisterHealthServer(s, healthServer)

	go func() {
		if err := s.Serve(ln); err != nil {
			t.Errorf("failed to serve: %v", err)
			return
		}
	}()
	defer s.GracefulStop()

	testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	registry := prometheus.NewRegistry()

	result := ProbeGRPC(testCTX, "localhost:"+port,
		config.Module{
			Timeout: time.Second, GRPC: config.GRPCProbe{
				TLS:                true,
				TLSConfig:          pconfig.TLSConfig{InsecureSkipVerify: true},
				IPProtocolFallback: false,
			},
		}, registry, promslog.NewNopLogger())

	if !result {
		t.Fatalf("GRPC probe failed")
	}

	mfs, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}

	expectedLabels := map[string]map[string]string{
		"probe_tls_version_info": {
			"version": "TLS 1.2",
		},
	}
	checkRegistryLabels(expectedLabels, mfs, t)

	expectedResults := map[string]float64{
		"probe_grpc_ssl":         1,
		"probe_grpc_status_code": 0,
	}

	checkRegistryResults(expectedResults, mfs, t)
}

func TestGRPCTLSConnectionWithCRL(t *testing.T) {
	if os.Getenv("CI") == "true" {
		t.Skip("skipping; CI is failing on ipv6 dns requests")
	}

	ca, caKey := generateCRLTestCert(t, crlCertOptions{CommonName: "Test CA", Serial: 1, IsCA: true}, nil, nil)
	crlServer := newCRLServer(t, createCRL(t, ca, caKey, time.Now().Add(-1*time.Hour), time.Now().Add(24*time.Hour)))
	leaf, leafKey := generateCRLTestCert(t, crlCertOptions{CommonName: "Test Leaf", Serial: 1300, CRLURL: crlServer.URL}, ca, caKey)

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{serverTLSCert(leafKey, leaf, ca)},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
	}

	ln, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatalf("Error listening on socket: %s", err)
	}
	defer ln.Close()

	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("Error retrieving port for socket: %s", err)
	}

	s := grpc.NewServer(grpc.Creds(credentials.NewTLS(tlsConfig)))
	healthServer := health.NewServer()
	healthServer.SetServingStatus("service", grpc_health_v1.HealthCheckResponse_SERVING)
	grpc_health_v1.RegisterHealthServer(s, healthServer)

	go func() {
		if err := s.Serve(ln); err != nil {
			t.Errorf("failed to serve: %v", err)
			return
		}
	}()
	defer s.GracefulStop()

	testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	registry := prometheus.NewRegistry()

	result := ProbeGRPC(testCTX, "localhost:"+port,
		config.Module{
			Timeout: time.Second, GRPC: config.GRPCProbe{
				TLS:                true,
				TLSConfig:          pconfig.TLSConfig{InsecureSkipVerify: true},
				CheckRevoked:       true,
				IPProtocolFallback: false,
			},
		}, registry, promslog.NewNopLogger())

	if !result {
		t.Fatalf("GRPC probe failed")
	}

	mfs, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	if val, ok := getMetricWithLabels(mfs, "probe_ssl_crl_available", map[string]string{"subject": "CN=Test Leaf,O=Example Org"}); !ok || val != 1 {
		t.Errorf("Expected probe_ssl_crl_available=1, got %v (found=%v)", val, ok)
	}
}

func TestNoTLSConnection(t *testing.T) {
	if os.Getenv("CI") == "true" {
		t.Skip("skipping; CI is failing on ipv6 dns requests")
	}

	ln, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatalf("Error listening on socket: %s", err)
	}
	defer ln.Close()

	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("Error retrieving port for socket: %s", err)
	}
	s := grpc.NewServer()
	healthServer := health.NewServer()
	healthServer.SetServingStatus("service", grpc_health_v1.HealthCheckResponse_SERVING)
	grpc_health_v1.RegisterHealthServer(s, healthServer)

	go func() {
		if err := s.Serve(ln); err != nil {
			t.Errorf("failed to serve: %v", err)
			return
		}
	}()
	defer s.GracefulStop()

	testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	registry := prometheus.NewRegistry()

	result := ProbeGRPC(testCTX, "localhost:"+port,
		config.Module{
			Timeout: time.Second, GRPC: config.GRPCProbe{
				TLS:                true,
				TLSConfig:          pconfig.TLSConfig{InsecureSkipVerify: true},
				IPProtocolFallback: false,
			},
		}, registry, promslog.NewNopLogger())

	if result {
		t.Fatalf("GRPC probe succeed")
	}

	mfs, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}

	expectedResults := map[string]float64{
		"probe_grpc_ssl":         0,
		"probe_grpc_status_code": 14, // UNAVAILABLE
	}

	checkRegistryResults(expectedResults, mfs, t)
}

func TestGRPCServiceNotFound(t *testing.T) {
	if os.Getenv("CI") == "true" {
		t.Skip("skipping; CI is failing on ipv6 dns requests")
	}

	ln, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatalf("Error listening on socket: %s", err)
	}
	defer ln.Close()

	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("Error retrieving port for socket: %s", err)
	}
	s := grpc.NewServer()
	healthServer := health.NewServer()
	healthServer.SetServingStatus("service", grpc_health_v1.HealthCheckResponse_SERVING)
	grpc_health_v1.RegisterHealthServer(s, healthServer)

	go func() {
		if err := s.Serve(ln); err != nil {
			t.Errorf("failed to serve: %v", err)
			return
		}
	}()
	defer s.GracefulStop()

	testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	registry := prometheus.NewRegistry()

	result := ProbeGRPC(testCTX, "localhost:"+port,
		config.Module{
			Timeout: time.Second, GRPC: config.GRPCProbe{
				IPProtocolFallback: false,
				Service:            "NonExistingService",
			},
		}, registry, promslog.NewNopLogger())

	if result {
		t.Fatalf("GRPC probe succeed")
	}

	mfs, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}

	expectedResults := map[string]float64{
		"probe_grpc_ssl":         0,
		"probe_grpc_status_code": 5, // NOT_FOUND
	}

	checkRegistryResults(expectedResults, mfs, t)
}

func TestGRPCHealthCheckUnimplemented(t *testing.T) {
	if os.Getenv("CI") == "true" {
		t.Skip("skipping; CI is failing on ipv6 dns requests")
	}

	ln, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatalf("Error listening on socket: %s", err)
	}
	defer ln.Close()

	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("Error retrieving port for socket: %s", err)
	}
	s := grpc.NewServer()

	go func() {
		if err := s.Serve(ln); err != nil {
			t.Errorf("failed to serve: %v", err)
			return
		}
	}()
	defer s.GracefulStop()

	testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	registry := prometheus.NewRegistry()

	result := ProbeGRPC(testCTX, "localhost:"+port,
		config.Module{
			Timeout: time.Second, GRPC: config.GRPCProbe{
				IPProtocolFallback: false,
				Service:            "NonExistingService",
			},
		}, registry, promslog.NewNopLogger())

	if result {
		t.Fatalf("GRPC probe succeed")
	}

	mfs, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}

	expectedResults := map[string]float64{
		"probe_grpc_ssl":         0,
		"probe_grpc_status_code": 12, // UNIMPLEMENTED
	}

	checkRegistryResults(expectedResults, mfs, t)
}

func TestGRPCAbsentFailedTLS(t *testing.T) {
	testCTX, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	registry := prometheus.NewRegistry()

	// probe and invalid port to trigger TCP/TLS error
	result := ProbeGRPC(testCTX, "localhost:0",
		config.Module{
			Timeout: time.Second, GRPC: config.GRPCProbe{
				IPProtocolFallback: false,
				Service:            "NonExistingService",
			},
		}, registry, promslog.NewNopLogger())

	if result {
		t.Fatalf("GRPC probe succeeded, should have failed")
	}

	mfs, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}

	absentMetrics := []string{
		"probe_ssl_earliest_cert_expiry",
		"probe_tls_version_info",
		"probe_ssl_last_chain_info",
	}

	checkAbsentMetrics(absentMetrics, mfs, t)
}

type testFeedServer interface {
	Subscribe(stream grpc.ServerStream) error
}

type testFeedService struct {
	handler func(stream grpc.ServerStream) error
}

func (s *testFeedService) Subscribe(stream grpc.ServerStream) error {
	return s.handler(stream)
}

var testFeedServiceDesc = grpc.ServiceDesc{
	ServiceName: "example.v1.Feed",
	HandlerType: (*testFeedServer)(nil),
	Streams: []grpc.StreamDesc{
		{
			StreamName: "Subscribe",
			Handler: func(srv any, stream grpc.ServerStream) error {
				return srv.(testFeedServer).Subscribe(stream)
			},
			ServerStreams: true,
		},
	},
}

func startTestStreamServer(t *testing.T, handler func(stream grpc.ServerStream) error) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatalf("Error listening on socket: %s", err)
	}
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		ln.Close()
		t.Fatalf("Error retrieving port for socket: %s", err)
	}
	s := grpc.NewServer()
	s.RegisterService(&testFeedServiceDesc, &testFeedService{handler: handler})
	go func() {
		if err := s.Serve(ln); err != nil {
			t.Errorf("failed to serve: %v", err)
		}
	}()
	return port, func() {
		s.Stop()
		ln.Close()
	}
}

func TestGRPCServerStreamSuccess(t *testing.T) {
	if os.Getenv("CI") == "true" {
		t.Skip("skipping; CI is failing on ipv6 dns requests")
	}

	port, cleanup := startTestStreamServer(t, func(stream grpc.ServerStream) error {
		req := &grpc_health_v1.HealthCheckRequest{}
		if err := stream.RecvMsg(req); err != nil {
			return err
		}
		for i := 0; i < 3; i++ {
			if err := stream.SendMsg(&grpc_health_v1.HealthCheckResponse{
				Status: grpc_health_v1.HealthCheckResponse_SERVING,
			}); err != nil {
				return err
			}
		}
		<-stream.Context().Done()
		return nil
	})
	defer cleanup()

	// Default min_messages (0 -> 1)
	testCTX, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	registry := prometheus.NewRegistry()

	result := ProbeGRPC(testCTX, "localhost:"+port,
		config.Module{
			Timeout: time.Second,
			GRPC: config.GRPCProbe{
				IPProtocolFallback: false,
				Method:             "example.v1.Feed/Subscribe",
			},
		}, registry, promslog.NewNopLogger())

	if !result {
		t.Fatalf("GRPC server-streaming probe failed, expected success")
	}

	mfs, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}

	checkRegistryResults(map[string]float64{
		"probe_grpc_ssl":             0,
		"probe_grpc_status_code":     0,
		"probe_grpc_stream_messages": 1,
	}, mfs, t)

	if _, ok := getMetricWithLabels(mfs, "probe_grpc_duration_seconds", map[string]string{"phase": "first_message"}); !ok {
		t.Errorf("Expected probe_grpc_duration_seconds{phase=\"first_message\"} metric to be present")
	}

	// Explicit min_messages: 3
	registry3 := prometheus.NewRegistry()
	result3 := ProbeGRPC(testCTX, "localhost:"+port,
		config.Module{
			Timeout: time.Second,
			GRPC: config.GRPCProbe{
				IPProtocolFallback: false,
				Method:             "/example.v1.Feed/Subscribe",
				MinMessages:        3,
			},
		}, registry3, promslog.NewNopLogger())

	if !result3 {
		t.Fatalf("GRPC server-streaming probe with min_messages=3 failed, expected success")
	}

	mfs3, err := registry3.Gather()
	if err != nil {
		t.Fatal(err)
	}
	checkRegistryResults(map[string]float64{
		"probe_grpc_status_code":     0,
		"probe_grpc_stream_messages": 3,
	}, mfs3, t)
}

func TestGRPCServerStreamEmptyClose(t *testing.T) {
	if os.Getenv("CI") == "true" {
		t.Skip("skipping; CI is failing on ipv6 dns requests")
	}

	port, cleanup := startTestStreamServer(t, func(stream grpc.ServerStream) error {
		req := &grpc_health_v1.HealthCheckRequest{}
		if err := stream.RecvMsg(req); err != nil {
			return err
		}
		// Send headers, then close cleanly without sending any message.
		if err := stream.SendHeader(metadata.Pairs("x-stream", "empty")); err != nil {
			return err
		}
		return nil
	})
	defer cleanup()

	testCTX, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	registry := prometheus.NewRegistry()

	result := ProbeGRPC(testCTX, "localhost:"+port,
		config.Module{
			Timeout: time.Second,
			GRPC: config.GRPCProbe{
				IPProtocolFallback: false,
				Method:             "example.v1.Feed/Subscribe",
			},
		}, registry, promslog.NewNopLogger())

	if result {
		t.Fatalf("GRPC server-streaming probe succeeded on empty stream, expected failure")
	}

	mfs, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	checkRegistryResults(map[string]float64{
		"probe_grpc_status_code":     0, // OK status, but 0 messages received
		"probe_grpc_stream_messages": 0,
	}, mfs, t)
}

func TestGRPCServerStreamInsufficientMessages(t *testing.T) {
	if os.Getenv("CI") == "true" {
		t.Skip("skipping; CI is failing on ipv6 dns requests")
	}

	port, cleanup := startTestStreamServer(t, func(stream grpc.ServerStream) error {
		req := &grpc_health_v1.HealthCheckRequest{}
		if err := stream.RecvMsg(req); err != nil {
			return err
		}
		return stream.SendMsg(&grpc_health_v1.HealthCheckResponse{
			Status: grpc_health_v1.HealthCheckResponse_SERVING,
		})
	})
	defer cleanup()

	testCTX, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	registry := prometheus.NewRegistry()

	result := ProbeGRPC(testCTX, "localhost:"+port,
		config.Module{
			Timeout: time.Second,
			GRPC: config.GRPCProbe{
				IPProtocolFallback: false,
				Method:             "example.v1.Feed/Subscribe",
				MinMessages:        3,
			},
		}, registry, promslog.NewNopLogger())

	if result {
		t.Fatalf("GRPC server-streaming probe succeeded with fewer messages than min_messages, expected failure")
	}

	mfs, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	checkRegistryResults(map[string]float64{
		"probe_grpc_status_code":     0,
		"probe_grpc_stream_messages": 1,
	}, mfs, t)
}

func TestGRPCServerStreamTimeoutBeforeMessage(t *testing.T) {
	if os.Getenv("CI") == "true" {
		t.Skip("skipping; CI is failing on ipv6 dns requests")
	}

	port, cleanup := startTestStreamServer(t, func(stream grpc.ServerStream) error {
		req := &grpc_health_v1.HealthCheckRequest{}
		if err := stream.RecvMsg(req); err != nil {
			return err
		}
		// Send headers so the stream opens, then hang without sending messages.
		if err := stream.SendHeader(metadata.Pairs("x-stream", "stalled")); err != nil {
			return err
		}
		<-stream.Context().Done()
		return stream.Context().Err()
	})
	defer cleanup()

	testCTX, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	registry := prometheus.NewRegistry()

	result := ProbeGRPC(testCTX, "localhost:"+port,
		config.Module{
			Timeout: 150 * time.Millisecond,
			GRPC: config.GRPCProbe{
				IPProtocolFallback: false,
				Method:             "example.v1.Feed/Subscribe",
			},
		}, registry, promslog.NewNopLogger())

	if result {
		t.Fatalf("GRPC server-streaming probe succeeded on stalled stream, expected failure")
	}

	mfs, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	checkRegistryResults(map[string]float64{
		"probe_grpc_status_code":     float64(codes.DeadlineExceeded),
		"probe_grpc_stream_messages": 0,
	}, mfs, t)
}

func TestGRPCServerStreamErrorStatus(t *testing.T) {
	if os.Getenv("CI") == "true" {
		t.Skip("skipping; CI is failing on ipv6 dns requests")
	}

	port, cleanup := startTestStreamServer(t, func(stream grpc.ServerStream) error {
		return status.Error(codes.PermissionDenied, "denied")
	})
	defer cleanup()

	testCTX, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	registry := prometheus.NewRegistry()

	result := ProbeGRPC(testCTX, "localhost:"+port,
		config.Module{
			Timeout: time.Second,
			GRPC: config.GRPCProbe{
				IPProtocolFallback: false,
				Method:             "example.v1.Feed/Subscribe",
			},
		}, registry, promslog.NewNopLogger())

	if result {
		t.Fatalf("GRPC server-streaming probe succeeded on error status, expected failure")
	}

	mfs, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	checkRegistryResults(map[string]float64{
		"probe_grpc_status_code":     float64(codes.PermissionDenied),
		"probe_grpc_stream_messages": 0,
	}, mfs, t)
}
