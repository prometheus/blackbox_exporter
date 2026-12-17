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
	"crypto/tls"
	"testing"
)

func TestGetTLSKeyExchange(t *testing.T) {
	tests := []struct {
		name    string
		curveID tls.CurveID
		want    string
	}{
		{"no group", 0, "legacy_RSA"},
		{"elliptic curve", tls.CurveP256, "CurveP256"},
		{"x25519", tls.X25519, "X25519"},
		{"hybrid post-quantum", tls.X25519MLKEM768, "X25519MLKEM768"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := getTLSKeyExchange(&tls.ConnectionState{CurveID: tc.curveID}); got != tc.want {
				t.Errorf("getTLSKeyExchange(%d) = %q, want %q", tc.curveID, got, tc.want)
			}
		})
	}
}
