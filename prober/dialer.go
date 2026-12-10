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

import "net"

// Dialer, when set, is called for each probe to get the dialer it opens its
// connections with, for programs that use the prober package as a library.
// Every connection a probe makes goes through that dialer, including
// redirects, proxy and OAuth2 token requests, and CRL fetches, so its Control
// or ControlContext function sees each resolved destination. HTTP/3 and ICMP
// probes do not dial.
//
// Set Dialer before probes start. It may be called concurrently and must
// return a new dialer on each call, as probes set fields such as LocalAddr
// on it.
var Dialer func() *net.Dialer

// customDialer returns a dialer from Dialer, or nil if Dialer is not set.
func customDialer() *net.Dialer {
	if Dialer == nil {
		return nil
	}
	return Dialer()
}
