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
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"math/big"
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

// rsaKeyOfSize returns a public key whose modulus has the given bit length.
// Only the length matters for rating, so no key needs to be generated.
func rsaKeyOfSize(bits int) *rsa.PublicKey {
	return &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), uint(bits-1)), E: 65537}
}

func certWithKey(pub any) *x509.Certificate {
	return &x509.Certificate{PublicKey: pub}
}

func TestKeySecurityStrength(t *testing.T) {
	tests := []struct {
		name   string
		pub    any
		want   int
		wantOK bool
	}{
		{"RSA 512", rsaKeyOfSize(512), 56, true},
		{"RSA 1024", rsaKeyOfSize(1024), 80, true},
		// The common modulus sizes of NIST SP 800-56B Rev. 2, Table 4.
		{"RSA 2048", rsaKeyOfSize(2048), 112, true},
		{"RSA 3072", rsaKeyOfSize(3072), 128, true},
		{"RSA 4096", rsaKeyOfSize(4096), 152, true},
		{"RSA 6144", rsaKeyOfSize(6144), 176, true},
		{"RSA 8192", rsaKeyOfSize(8192), 200, true},
		// Not in Table 4. The formula rates them above the 192 and 256 that
		// NIST SP 800-57 Part 1 Rev. 5, Table 2 lists for these sizes.
		{"RSA 7680", rsaKeyOfSize(7680), 200, true},
		{"RSA 15360", rsaKeyOfSize(15360), 264, true},
		{"RSA modulus too short to rate", rsaKeyOfSize(1), 0, true},
		{"P-224", &ecdsa.PublicKey{Curve: elliptic.P224()}, 112, true},
		{"P-256", &ecdsa.PublicKey{Curve: elliptic.P256()}, 128, true},
		{"P-384", &ecdsa.PublicKey{Curve: elliptic.P384()}, 192, true},
		{"P-521", &ecdsa.PublicKey{Curve: elliptic.P521()}, 256, true},
		{"Ed25519", ed25519.PublicKey(make([]byte, ed25519.PublicKeySize)), 128, true},
		{"unknown key type", "not a key", 0, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := keySecurityStrength(tc.pub)
			if got != tc.want || ok != tc.wantOK {
				t.Errorf("keySecurityStrength() = (%d, %v), want (%d, %v)", got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

func TestGetChainSecurityStrength(t *testing.T) {
	var (
		rsa2048 = certWithKey(rsaKeyOfSize(2048))
		rsa4096 = certWithKey(rsaKeyOfSize(4096))
		p256    = certWithKey(&ecdsa.PublicKey{Curve: elliptic.P256()})
		p384    = certWithKey(&ecdsa.PublicKey{Curve: elliptic.P384()})
		unknown = certWithKey("not a key")
	)
	tests := []struct {
		name   string
		state  tls.ConnectionState
		want   int
		wantOK bool
	}{
		{
			name: "weakest link is the intermediate",
			state: tls.ConnectionState{
				VerifiedChains: [][]*x509.Certificate{{p384, p256, rsa4096}},
			},
			want: 128, wantOK: true,
		},
		{
			name: "strongest of several verified chains",
			state: tls.ConnectionState{
				VerifiedChains: [][]*x509.Certificate{{p384, p384, rsa2048}, {p384, p384, rsa4096}},
			},
			want: 152, wantOK: true,
		},
		{
			name: "verified chains take precedence over peer certificates",
			state: tls.ConnectionState{
				PeerCertificates: []*x509.Certificate{p384, rsa2048},
				VerifiedChains:   [][]*x509.Certificate{{p384, p384}},
			},
			want: 192, wantOK: true,
		},
		{
			name: "peer certificates without verified chains",
			state: tls.ConnectionState{
				PeerCertificates: []*x509.Certificate{p384, rsa2048},
			},
			want: 112, wantOK: true,
		},
		{
			name: "chain with an unknown key is skipped",
			state: tls.ConnectionState{
				VerifiedChains: [][]*x509.Certificate{{p384, unknown}, {p384, rsa2048}},
			},
			want: 112, wantOK: true,
		},
		{
			name: "no chain can be rated",
			state: tls.ConnectionState{
				PeerCertificates: []*x509.Certificate{p384, unknown},
			},
			want: 0, wantOK: false,
		},
		{
			name:  "no certificates",
			state: tls.ConnectionState{},
			want:  0, wantOK: false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := getChainSecurityStrength(&tc.state)
			if got != tc.want || ok != tc.wantOK {
				t.Errorf("getChainSecurityStrength() = (%d, %v), want (%d, %v)", got, ok, tc.want, tc.wantOK)
			}
		})
	}
}
