package report

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/TAIPANBOX/qryx/internal/model"
	"github.com/TAIPANBOX/qryx/internal/scan"
)

func probeFinding(target string, typ model.AssetType, prim model.Primitive, algo string, bits int, class model.RiskClass) model.Finding {
	sev := model.SeverityNone
	if class != model.RiskNone {
		sev = model.SeverityHigh
	}
	return model.Finding{
		Asset:    model.Asset{Type: typ, Algorithm: algo, KeySize: bits, Primitive: prim},
		Location: model.Location{File: target},
		Source:   "tls-probe",
		Risk:     model.Risk{Class: class, Severity: sev},
	}
}

// The graph answers "which algorithms, how often". A probe run over sixty
// endpoints asks the other question, "which endpoint is still classical", and
// the human table can only answer it as "api.example:443 (+6 more)". One row
// per target, read from the same graph.
func TestTargetsReportsEachTargetsKeyExchangeAndAuthentication(t *testing.T) {
	alg, cert := model.TypeAlgorithm, model.TypeCertificate
	kex, sig := model.PrimitiveKeyExch, model.PrimitiveSignature
	qv, none, weak := model.RiskQuantumVulnerable, model.RiskNone, model.RiskWeak
	res := &scan.Result{Root: "tls://...", FilesWalked: 4, Findings: []model.Finding{
		probeFinding("hybrid.example:443", alg, kex, "X25519MLKEM768", 0, none),
		probeFinding("hybrid.example:443", cert, sig, "ECDSA", 256, qv),
		probeFinding("classic.example:443", alg, kex, "X25519", 0, qv),
		probeFinding("classic.example:443", cert, sig, "RSA", 2048, qv),
		probeFinding("git.example:22", alg, kex, "mlkem768x25519-sha256", 0, none),
		probeFinding("git.example:22", alg, sig, "Ed25519", 0, qv),
		probeFinding("git.example:22", alg, kex, "diffie-hellman-group1-sha1", 0, weak),
		probeFinding("pq.example:443", alg, kex, "X25519MLKEM768", 0, none),
		probeFinding("pq.example:443", cert, sig, "ML-DSA-65", 0, none),
	}}

	var buf bytes.Buffer
	Targets(&buf, res)
	out := buf.String()

	row := func(target string) string {
		for _, l := range strings.Split(out, "\n") {
			if strings.HasPrefix(l, target+" ") {
				return strings.Join(strings.Fields(l), " ")
			}
		}
		t.Fatalf("no row for %s in:\n%s", target, out)
		return ""
	}
	for target, want := range map[string]string{
		"classic.example:443": "classic.example:443 X25519 no RSA-2048 no -",
		"git.example:22":      "git.example:22 mlkem768x25519-sha256 yes Ed25519 no diffie-hellman-group1-sha1",
		"hybrid.example:443":  "hybrid.example:443 X25519MLKEM768 yes ECDSA-256 no -",
		"pq.example:443":      "pq.example:443 X25519MLKEM768 yes ML-DSA-65 yes -",
	} {
		if got := row(target); got != want {
			t.Errorf("row\n got %q\nwant %q", got, want)
		}
	}

	// Rows are sorted by target, never left to map order (invariant 8).
	if strings.Index(out, "classic.example") > strings.Index(out, "pq.example") {
		t.Errorf("rows are not sorted by target:\n%s", out)
	}
	if !strings.Contains(out, "4 targets: 3 with post-quantum key exchange, 1 with post-quantum authentication") {
		t.Errorf("summary missing or wrong:\n%s", out)
	}
}

// A target the scan saw no key exchange or authentication for says so with a
// dash, and is not counted as classical: unseen is not the same as classical.
func TestTargetsMarksWhatWasNotSeenRatherThanGuessing(t *testing.T) {
	res := &scan.Result{Findings: []model.Finding{
		probeFinding("quiet.example:443", model.TypeProtocol, model.PrimitiveTLS, "TLS", 0, model.RiskNone),
	}}
	var buf bytes.Buffer
	Targets(&buf, res)
	out := buf.String()
	if !strings.Contains(strings.Join(strings.Fields(out), " "), "quiet.example:443 - - - - -") {
		t.Errorf("an unseen key exchange must print as a dash:\n%s", out)
	}
	if !strings.Contains(out, "1 targets: 0 with post-quantum key exchange, 0 with post-quantum authentication, 1 with no key exchange seen") {
		t.Errorf("summary must count the unseen target separately:\n%s", out)
	}
}

func TestTargetsOnAnEmptyScanSaysSo(t *testing.T) {
	var buf bytes.Buffer
	Targets(&buf, &scan.Result{Root: "tls://"})
	if !strings.Contains(buf.String(), "No targets") {
		t.Errorf("an empty scan must say so, got:\n%s", buf.String())
	}
}

// Rows come out in target order on every run, never in map order (invariant
// 8): ten targets fed in reverse would match a random order once in 3.6 million.
func TestTargetsSortsEveryRowByTarget(t *testing.T) {
	var findings []model.Finding
	var want []string
	for i := 9; i >= 0; i-- {
		target := fmt.Sprintf("host%d.example:443", i)
		findings = append(findings, probeFinding(target, model.TypeAlgorithm, model.PrimitiveKeyExch, "X25519", 0, model.RiskQuantumVulnerable))
		want = append([]string{target}, want...)
	}
	var buf bytes.Buffer
	Targets(&buf, &scan.Result{Findings: findings})
	var got []string
	for _, l := range strings.Split(buf.String(), "\n") {
		if strings.HasPrefix(l, "host") {
			got = append(got, strings.Fields(l)[0])
		}
	}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("rows out of order\n got %v\nwant %v", got, want)
	}
}
