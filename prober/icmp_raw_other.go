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

//go:build !linux

package prober

import (
	"context"
	"errors"
	"net"
)

// dialRawICMP is only implemented for Linux. Other systems refuse to send
// with an explicit destination on a connected socket.
func dialRawICMP(context.Context, string, net.IP, *net.IPAddr) (net.PacketConn, error) {
	return nil, errors.New("connected raw sockets are not supported on this system")
}
