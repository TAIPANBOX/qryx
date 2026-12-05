package detectors

import (
	"path/filepath"
	"regexp"
	"strings"

	"github.com/TAIPANBOX/qryx/internal/model"
	"github.com/TAIPANBOX/qryx/internal/scan"
)

var (
	// Go tls.Config with a weak minimum version.
	reGoTLS10 = regexp.MustCompile(`MinVersion:\s*tls\.VersionTLS10`)
	reGoTLS11 = regexp.MustCompile(`MinVersion:\s*tls\.VersionTLS11`)
	reGoTLS12 = regexp.MustCompile(`MinVersion:\s*tls\.VersionTLS12`)
	reGoSSL30 = regexp.MustCompile(`tls\.VersionSSL30`)

	// nginx / apache style directives enabling protocols.
	//
	// A protocol counts only when it is preceded by whitespace or "+", which is
	// how a directive turns one ON. "-" turns one off (Apache's
	// `SSLProtocol all -SSLv3 -TLSv1`), and these used to read it as a finding.
	// TLSv1 also has to end where the name ends: it is the first five characters
	// of TLSv1.2 and TLSv1.3, so `ssl_protocols TLSv1.3;` was reported as TLS 1.0.
	reConfTLS10 = regexp.MustCompile(`(?i)(ssl_protocols|SSLProtocol)[^\n;]*[\s+]TLSv1(?:\.0)?(?:[\s;]|$)`)
	reConfTLS11 = regexp.MustCompile(`(?i)(ssl_protocols|SSLProtocol)[^\n;]*[\s+]TLSv1\.1\b`)
	reConfTLS12 = regexp.MustCompile(`(?i)(ssl_protocols|SSLProtocol)[^\n;]*[\s+]TLSv1\.2\b`)
	reConfSSL3  = regexp.MustCompile(`(?i)(ssl_protocols|SSLProtocol)[^\n;]*[\s+]SSLv3\b`)
)

const tls12Reason = "a TLS 1.2 minimum allows a classical key exchange downgrade: the post-quantum hybrid groups exist only in TLS 1.3"

// TLSConfig flags insecure TLS protocol configuration in code and server config.
type TLSConfig struct{}

func NewTLSConfig() *TLSConfig { return &TLSConfig{} }

func (t *TLSConfig) Name() string { return "tlsconfig" }

func (t *TLSConfig) Wants(path string) bool {
	switch filepath.Ext(path) {
	case ".go":
		return true
	case ".conf":
		return true
	}
	// No name-based case here on purpose. It had one, for "nginx.conf" and
	// "httpd.conf", and it could never run: both end in .conf and are already
	// answered above. Found by mutation, when renaming those two names to
	// something else changed nothing that any test could see.
	//
	// A web server config under a name with no .conf extension is a real
	// shape and is NOT handled. Adding it back means matching on the name
	// alone, not on a name that already carries the extension.
	return false
}

func (t *TLSConfig) Detect(f scan.File) []model.Finding {
	checks := []struct {
		re     *regexp.Regexp
		proto  string
		sev    model.Severity
		reason string
	}{
		{reGoSSL30, "SSL 3.0", model.SeverityMedium, "SSL 3.0 is broken (POODLE)"},
		{reConfSSL3, "SSL 3.0", model.SeverityMedium, "SSL 3.0 is broken (POODLE)"},
		{reGoTLS10, "TLS 1.0", model.SeverityMedium, "TLS 1.0 is deprecated"},
		{reConfTLS10, "TLS 1.0", model.SeverityMedium, "TLS 1.0 is deprecated"},
		{reGoTLS11, "TLS 1.1", model.SeverityMedium, "TLS 1.1 is deprecated"},
		{reConfTLS11, "TLS 1.1", model.SeverityMedium, "TLS 1.1 is deprecated"},
		// TLS 1.2 is not broken, so it ranks below the two above. What it does is
		// keep a classical-only handshake available: the hybrid ML-KEM groups
		// exist only in TLS 1.3, so a peer that could have agreed one can be
		// pushed down to X25519 or P-256, which a recording made today lets a
		// future quantum computer decrypt.
		{reGoTLS12, "TLS 1.2", model.SeverityLow, tls12Reason},
		{reConfTLS12, "TLS 1.2", model.SeverityLow, tls12Reason},
	}

	var out []model.Finding
	for _, c := range checks {
		for _, loc := range c.re.FindAllIndex(f.Content, -1) {
			out = append(out, model.Finding{
				Asset: model.Asset{
					Type:      model.TypeProtocol,
					Algorithm: c.proto,
					Primitive: model.PrimitiveTLS,
				},
				Location: model.Location{File: f.Path, Line: lineNumber(f.Content, loc[0])},
				Evidence: strings.TrimSuffix(strings.TrimSpace(string(f.Content[loc[0]:loc[1]])), ";"),
				Source:   t.Name(),
				// Misconfig risk is asserted here because the classifier keys on
				// algorithms, not protocol-config context.
				Risk: model.Risk{
					Class:    model.RiskMisconfig,
					Severity: c.sev,
					Reason:   c.reason,
				},
			})
		}
	}
	return out
}
