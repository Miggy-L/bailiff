package cmd

import "crypto/fips140"

// cmvpCerts maps Go Cryptographic Module versions to their CMVP validation
// certificates, so the attestation string carries the number an assessor
// actually looks up. Versions not listed (a newer module still in process)
// render without a certificate rather than claiming one.
var cmvpCerts = map[string]string{
	"v1.0.0": "CMVP #5247",
}

// fipsStatus reports the crypto module state of this running process, for
// the audit log and `audit verify`. It reads the actual runtime state — not
// the build configuration — so a session run with GODEBUG=fips140=off is
// honestly recorded as "off": the trail carries attestation, not assumption.
func fipsStatus() string {
	return formatFipsStatus(fips140.Enabled(), fips140.Version())
}

// formatFipsStatus renders the module state, e.g.
// "on (Go Cryptographic Module v1.0.0, CMVP #5247)" or "off".
func formatFipsStatus(enabled bool, version string) string {
	if !enabled {
		return "off"
	}
	status := "on (Go Cryptographic Module " + version
	if cert, ok := cmvpCerts[version]; ok {
		status += ", " + cert
	}
	return status + ")"
}
