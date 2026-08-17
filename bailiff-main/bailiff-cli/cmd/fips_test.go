package cmd

import "testing"

func TestFormatFipsStatus(t *testing.T) {
	cases := []struct {
		name    string
		enabled bool
		version string
		want    string
	}{
		{"disabled", false, "v1.0.0", "off"},
		{"certified version cites the cert", true, "v1.0.0", "on (Go Cryptographic Module v1.0.0, CMVP #5247)"},
		{"uncertified version claims no cert", true, "v1.26.0", "on (Go Cryptographic Module v1.26.0)"},
	}
	for _, c := range cases {
		if got := formatFipsStatus(c.enabled, c.version); got != c.want {
			t.Errorf("%s: formatFipsStatus(%v, %q) = %q, want %q", c.name, c.enabled, c.version, got, c.want)
		}
	}
}
