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
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

func getEarliestCertExpiry(state *tls.ConnectionState) time.Time {
	earliest := time.Time{}
	for _, cert := range state.PeerCertificates {
		if (earliest.IsZero() || cert.NotAfter.Before(earliest)) && !cert.NotAfter.IsZero() {
			earliest = cert.NotAfter
		}
	}
	return earliest
}

func getFingerprint(state *tls.ConnectionState) string {
	cert := state.PeerCertificates[0]
	fingerprint := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(fingerprint[:])
}

func getSubject(state *tls.ConnectionState) string {
	cert := state.PeerCertificates[0]
	return cert.Subject.String()
}

func getIssuer(state *tls.ConnectionState) string {
	cert := state.PeerCertificates[0]
	return cert.Issuer.String()
}

func getDNSNames(state *tls.ConnectionState) string {
	cert := state.PeerCertificates[0]
	return strings.Join(cert.DNSNames, ",")
}

func getLastChainExpiry(state *tls.ConnectionState) time.Time {
	lastChainExpiry := time.Time{}
	for _, chain := range state.VerifiedChains {
		earliestCertExpiry := time.Time{}
		for _, cert := range chain {
			if (earliestCertExpiry.IsZero() || cert.NotAfter.Before(earliestCertExpiry)) && !cert.NotAfter.IsZero() {
				earliestCertExpiry = cert.NotAfter
			}
		}
		if lastChainExpiry.IsZero() || lastChainExpiry.Before(earliestCertExpiry) {
			lastChainExpiry = earliestCertExpiry
		}

	}
	return lastChainExpiry
}

func getSerialNumber(state *tls.ConnectionState) string {
	cert := state.PeerCertificates[0]
	// Using `cert.SerialNumber.Text(16)` will drop the leading zeros when converting the SerialNumber to String, see https://github.com/mozilla/tls-observatory/pull/245.
	// To avoid that, we format in lowercase the bytes with `%x` to base 16, with lower-case letters for a-f, see https://go.dev/play/p/Fylce70N2Zl.

	return fmt.Sprintf("%x", cert.SerialNumber.Bytes())
}

func getTLSVersion(state *tls.ConnectionState) string {
	switch state.Version {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return "unknown"
	}
}

func getTLSCipher(state *tls.ConnectionState) string {
	return tls.CipherSuiteName(state.CipherSuite)
}

func getTLSKeyExchange(state *tls.ConnectionState) string {
	if state.CurveID == 0 {
		return "legacy_RSA"
	}
	return state.CurveID.String()
}

// keySecurityStrength estimates the classical security strength in bits of a
// certificate public key. RSA keys use the formula of NIST SP 800-56B Rev. 2,
// Appendix D, which rates the common modulus sizes between the bands of
// NIST SP 800-57 Part 1 Rev. 5, Table 2 (RSA 4096 as 152, not 128). Elliptic
// curve keys use the bands of that Table 2, and keys below its smallest band
// are rated 0. It returns false for key types it cannot rate.
//
// SP 800-57 Part 1 Rev. 5, Table 2 is on page 54 of
// https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r5.pdf
//
// In December 2026 the German BSI warned that new, not yet validated
// cryptanalysis results could bring 256-bit and 384-bit elliptic curves below
// 120 bits of security. Revise these bands once a standard is published that
// reflects those results.
func keySecurityStrength(pub any) (int, bool) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return rsaSecurityStrength(k.N.BitLen()), true
	case *ecdsa.PublicKey:
		return strengthFromBands(k.Curve.Params().BitSize, [...]int{160, 224, 256, 384, 512}), true
	case ed25519.PublicKey:
		return 128, true
	default:
		return 0, false
	}
}

// rsaSecurityStrength estimates the strength of an RSA modulus of the given
// length with the formula of NIST SP 800-56B Rev. 2, Appendix D, rounded to
// the nearest multiple of 8 as that appendix does. It gives 112 for 2048 bits,
// 128 for 3072 and 152 for 4096, as listed in its Table 4. Appendix D is on
// page 117 of
// https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-56Br2.pdf
//
// With x = bits × ln 2, the appendix writes the formula as
// (1.923 × ∛x × ∛(ln x)² − 4.69) / ln 2; the two cube roots are merged here.
func rsaSecurityStrength(bits int) int {
	x := float64(bits) * math.Ln2
	lnX := math.Log(x)
	e := (1.923*math.Cbrt(x*lnX*lnX) - 4.69) / math.Ln2
	if !(e > 0) {
		return 0
	}
	return 8 * int(math.Round(e/8))
}

// strengthFromBands maps a key size to the strength of the highest band whose
// minimum size it reaches, for the strengths 80, 112, 128, 192 and 256.
func strengthFromBands(size int, minSizes [5]int) int {
	strengths := [...]int{80, 112, 128, 192, 256}
	strength := 0
	for i, minSize := range minSizes {
		if size >= minSize {
			strength = strengths[i]
		}
	}
	return strength
}

// getChainSecurityStrength returns the strength of the weakest key in the
// strongest verified chain, so that a stronger alternative chain (for example
// via a cross-signed root) is what gets reported. Without verified chains, as
// with insecure_skip_verify, it rates the certificates the server sent.
// It returns false if no chain could be rated.
func getChainSecurityStrength(state *tls.ConnectionState) (int, bool) {
	chains := state.VerifiedChains
	if len(chains) == 0 {
		chains = [][]*x509.Certificate{state.PeerCertificates}
	}
	best, found := 0, false
	for _, chain := range chains {
		weakest, ok := getWeakestKeyStrength(chain)
		if ok && (!found || weakest > best) {
			best, found = weakest, true
		}
	}
	return best, found
}

// getWeakestKeyStrength returns false if the chain is empty or holds a key
// that cannot be rated, since its weakest link would then be unknown.
func getWeakestKeyStrength(chain []*x509.Certificate) (int, bool) {
	weakest, found := 0, false
	for _, cert := range chain {
		strength, ok := keySecurityStrength(cert.PublicKey)
		if !ok {
			return 0, false
		}
		if !found || strength < weakest {
			weakest, found = strength, true
		}
	}
	return weakest, found
}

func registerChainSecurityStrength(state *tls.ConnectionState, registry *prometheus.Registry) {
	strength, ok := getChainSecurityStrength(state)
	if !ok {
		return
	}
	gauge := prometheus.NewGauge(sslChainSecurityStrengthGaugeOpts)
	registry.MustRegister(gauge)
	gauge.Set(float64(strength))
}
