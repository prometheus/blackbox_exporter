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
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	pconfig "github.com/prometheus/common/config"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/mem"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/prometheus/blackbox_exporter/config"
)

type GRPCHealthCheck interface {
	Check(c context.Context, service string, md metadata.MD) (bool, codes.Code, *peer.Peer, string, error)
}

type gRPCHealthCheckClient struct {
	client grpc_health_v1.HealthClient
	conn   *grpc.ClientConn
}

func NewGrpcHealthCheckClient(conn *grpc.ClientConn) GRPCHealthCheck {
	client := new(gRPCHealthCheckClient)
	client.client = grpc_health_v1.NewHealthClient(conn)
	client.conn = conn
	return client
}

func (c *gRPCHealthCheckClient) Close() error {
	return c.conn.Close()
}

func (c *gRPCHealthCheckClient) Check(ctx context.Context, service string, md metadata.MD) (bool, codes.Code, *peer.Peer, string, error) {
	var res *grpc_health_v1.HealthCheckResponse
	var err error
	req := grpc_health_v1.HealthCheckRequest{
		Service: service,
	}

	metadataCtx := metadata.NewOutgoingContext(ctx, md)

	serverPeer := new(peer.Peer)
	res, err = c.client.Check(metadataCtx, &req, grpc.Peer(serverPeer))
	if err == nil {
		if res.GetStatus() == grpc_health_v1.HealthCheckResponse_SERVING {
			return true, codes.OK, serverPeer, res.Status.String(), nil
		}
		return false, codes.OK, serverPeer, res.Status.String(), nil
	}

	returnStatus, _ := status.FromError(err)

	return false, returnStatus.Code(), nil, "", err
}

// rawFrame holds raw protobuf-encoded bytes for generic gRPC stream probing.
type rawFrame struct {
	data []byte
}

// rawCodec implements encoding.CodecV2 to send and receive raw protobuf frames
// without requiring compiled protobuf message types on the client side.
type rawCodec struct{}

var _ encoding.CodecV2 = rawCodec{}

func (rawCodec) Marshal(v any) (mem.BufferSlice, error) {
	f, ok := v.(*rawFrame)
	if !ok {
		return nil, fmt.Errorf("failed to marshal: unexpected type %T", v)
	}
	if len(f.data) == 0 {
		return nil, nil
	}
	return mem.BufferSlice{mem.SliceBuffer(f.data)}, nil
}

func (rawCodec) Unmarshal(data mem.BufferSlice, v any) error {
	f, ok := v.(*rawFrame)
	if !ok {
		return fmt.Errorf("failed to unmarshal: unexpected type %T", v)
	}
	f.data = data.Materialize()
	return nil
}

func (rawCodec) Name() string {
	return "proto"
}

func checkServerStream(ctx context.Context, conn *grpc.ClientConn, method string, minMessages int, md metadata.MD) (bool, codes.Code, *peer.Peer, int, time.Duration, error) {
	if minMessages <= 0 {
		minMessages = 1
	}

	fullMethod := method
	if !strings.HasPrefix(fullMethod, "/") {
		fullMethod = "/" + fullMethod
	}

	streamCtx, cancel := context.WithCancel(metadata.NewOutgoingContext(ctx, md))
	defer cancel()

	start := time.Now()
	serverPeer := new(peer.Peer)
	streamDesc := &grpc.StreamDesc{ServerStreams: true}
	stream, err := conn.NewStream(streamCtx, streamDesc, fullMethod, grpc.ForceCodecV2(rawCodec{}), grpc.Peer(serverPeer))
	if err != nil {
		returnStatus, _ := status.FromError(err)
		return false, returnStatus.Code(), nil, 0, 0, err
	}

	if err := stream.SendMsg(&rawFrame{}); err != nil && !errors.Is(err, io.EOF) {
		returnStatus, _ := status.FromError(err)
		return false, returnStatus.Code(), serverPeer, 0, 0, err
	}
	if err := stream.CloseSend(); err != nil && !errors.Is(err, io.EOF) {
		returnStatus, _ := status.FromError(err)
		return false, returnStatus.Code(), serverPeer, 0, 0, err
	}

	var (
		received        int
		firstMessageDur time.Duration
	)
	for received < minMessages {
		frame := &rawFrame{}
		if err := stream.RecvMsg(frame); err != nil {
			if errors.Is(err, io.EOF) {
				return false, codes.OK, serverPeer, received, firstMessageDur, fmt.Errorf("gRPC server stream closed after %d message(s), expected at least %d", received, minMessages)
			}
			returnStatus, _ := status.FromError(err)
			return false, returnStatus.Code(), serverPeer, received, firstMessageDur, err
		}
		received++
		if received == 1 {
			firstMessageDur = time.Since(start)
		}
	}

	return true, codes.OK, serverPeer, received, firstMessageDur, nil
}

func ProbeGRPC(ctx context.Context, target string, module config.Module, registry *prometheus.Registry, logger *slog.Logger) (success bool) {
	var (
		durationGaugeVec = prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "probe_grpc_duration_seconds",
			Help: "Duration of gRPC request by phase",
		}, []string{"phase"})

		isSSLGauge = prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "probe_grpc_ssl",
			Help: "Indicates if SSL was used for the connection",
		})

		statusCodeGauge = prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "probe_grpc_status_code",
			Help: "Response gRPC status code",
		})

		healthCheckResponseGaugeVec = prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "probe_grpc_healthcheck_response",
			Help: "Response HealthCheck response",
		}, []string{"serving_status"})

		streamMessagesGauge = prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "probe_grpc_stream_messages",
			Help: "Number of messages received on the gRPC stream",
		})

		probeSSLEarliestCertExpiryGauge = prometheus.NewGauge(sslEarliestCertExpiryGaugeOpts)

		probeTLSVersion = prometheus.NewGaugeVec(
			probeTLSInfoGaugeOpts,
			[]string{"version"},
		)

		probeSSLLastInformation = prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "probe_ssl_last_chain_info",
				Help: "Contains SSL leaf certificate information",
			},
			[]string{"fingerprint_sha256", "subject", "issuer", "subjectalternative", "serialnumber"},
		)
	)

	for _, lv := range []string{"resolve"} {
		durationGaugeVec.WithLabelValues(lv)
	}

	registry.MustRegister(durationGaugeVec)
	registry.MustRegister(isSSLGauge)
	registry.MustRegister(statusCodeGauge)
	if module.GRPC.Method != "" {
		registry.MustRegister(streamMessagesGauge)
	} else {
		registry.MustRegister(healthCheckResponseGaugeVec)
	}

	if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
		target = "http://" + target
	}

	targetURL, err := url.Parse(target)
	if err != nil {
		logger.Error("Could not parse target URL", "err", err)
		return false
	}

	targetHost, targetPort, err := net.SplitHostPort(targetURL.Host)
	// If split fails, assuming it's a hostname without port part.
	if err != nil {
		targetHost = targetURL.Host
	}

	md := module.GRPC.Metadata

	tlsConfig, err := pconfig.NewTLSConfig(&module.GRPC.TLSConfig)
	if err != nil {
		logger.Error("Error creating TLS configuration", "err", err)
		return false
	}

	ip, lookupTime, err := chooseProtocol(ctx, module.GRPC.PreferredIPProtocol, module.GRPC.IPProtocolFallback, targetHost, registry, logger)
	if err != nil {
		logger.Error("Error resolving address", "err", err)
		return false
	}
	durationGaugeVec.WithLabelValues("resolve").Add(lookupTime)
	checkStart := time.Now()
	if len(tlsConfig.ServerName) == 0 {
		// If there is no `server_name` in tls_config, use
		// the hostname of the target.
		tlsConfig.ServerName = targetHost
	}

	if targetPort == "" {
		targetURL.Host = "[" + ip.String() + "]"
	} else {
		targetURL.Host = net.JoinHostPort(ip.String(), targetPort)
	}

	var opts []grpc.DialOption
	target = targetHost + ":" + targetPort
	if !module.GRPC.TLS {
		logger.Debug("Dialing GRPC without TLS")
		opts = append(opts, grpc.WithTransportCredentials(insecure.NewCredentials()))
		if len(targetPort) == 0 {
			target = targetHost + ":80"
		}
	} else {
		creds := credentials.NewTLS(tlsConfig)
		opts = append(opts, grpc.WithTransportCredentials(creds))
		if len(targetPort) == 0 {
			target = targetHost + ":443"
		}
	}

	conn, err := grpc.NewClient(target, opts...)
	if err != nil {
		logger.Error("did not connect", "err", err)
		return false
	}
	defer conn.Close()

	var (
		ok         bool
		statusCode codes.Code
		serverPeer *peer.Peer
	)
	if module.GRPC.Method != "" {
		var (
			received        int
			firstMessageDur time.Duration
		)
		ok, statusCode, serverPeer, received, firstMessageDur, err = checkServerStream(ctx, conn, module.GRPC.Method, module.GRPC.MinMessages, md)
		durationGaugeVec.WithLabelValues("check").Add(time.Since(checkStart).Seconds())
		if received > 0 {
			durationGaugeVec.WithLabelValues("first_message").Add(firstMessageDur.Seconds())
		}
		streamMessagesGauge.Set(float64(received))
	} else {
		client := NewGrpcHealthCheckClient(conn)
		var servingStatus string
		ok, statusCode, serverPeer, servingStatus, err = client.Check(ctx, module.GRPC.Service, md)
		durationGaugeVec.WithLabelValues("check").Add(time.Since(checkStart).Seconds())

		for servingStatusName := range grpc_health_v1.HealthCheckResponse_ServingStatus_value {
			healthCheckResponseGaugeVec.WithLabelValues(servingStatusName).Set(float64(0))
		}
		if servingStatus != "" {
			healthCheckResponseGaugeVec.WithLabelValues(servingStatus).Set(float64(1))
		}
	}

	if serverPeer != nil {
		tlsInfo, tlsOk := serverPeer.AuthInfo.(credentials.TLSInfo)
		if tlsOk {
			registry.MustRegister(probeSSLEarliestCertExpiryGauge, probeTLSVersion, probeSSLLastInformation)
			isSSLGauge.Set(float64(1))
			probeSSLEarliestCertExpiryGauge.Set(float64(getEarliestCertExpiry(&tlsInfo.State).Unix()))
			probeTLSVersion.WithLabelValues(getTLSVersion(&tlsInfo.State)).Set(1)
			probeSSLLastInformation.WithLabelValues(getFingerprint(&tlsInfo.State), getSubject(&tlsInfo.State), getIssuer(&tlsInfo.State), getDNSNames(&tlsInfo.State), getSerialNumber(&tlsInfo.State)).Set(1)
			checkCRL(ctx, &tlsInfo.State, module.GRPC.CheckRevoked, nil, registry, logger)
		} else {
			isSSLGauge.Set(float64(0))
		}
	}
	statusCodeGauge.Set(float64(statusCode))

	if !ok || err != nil {
		logger.Error("can't connect grpc server:", "err", err)
		success = false
	} else {
		logger.Debug("connect the grpc server successfully")
		success = true
	}

	return
}
