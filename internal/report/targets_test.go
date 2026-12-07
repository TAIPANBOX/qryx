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
		"git.example:22":      "git.example:22 mlkem768x25519-sha256 yes Ed25519 no diffie-hellman-group1-sha1(weak)",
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

// A post-quantum key exchange beside a classical one is not a post-quantum
// target, by the same rule as authentication: the classical half is what
// harvest-now-decrypt-later records.
func TestTargetsCallsAMixedKeyExchangeClassical(t *testing.T) {
	res := &scan.Result{Findings: []model.Finding{
		probeFinding("d/file.go", model.TypeAlgorithm, model.PrimitiveKeyExch, "ECDH", 0, model.RiskQuantumVulnerable),
		probeFinding("d/file.go", model.TypeAlgorithm, model.PrimitiveKeyExch, "ML-KEM-768", 0, model.RiskNone),
	}}
	out := targetsOut(res)
	if want := "d/file.go ECDH,ML-KEM-768 no"; !strings.Contains(out, want) {
		t.Errorf("mixed key exchange must read %q:\n%s", want, out)
	}
	if !strings.Contains(out, "1 targets: 0 with post-quantum key exchange") {
		t.Errorf("a mixed target must not be counted post-quantum:\n%s", out)
	}
}

// A group the probe could not name carries no risk because nothing graded it
// (invariant 21), not because it is post-quantum. It must not read as "yes".
func TestTargetsDoesNotCallAnUnnamedGroupPostQuantum(t *testing.T) {
	res := &scan.Result{Findings: []model.Finding{
		probeFinding("odd.example:443", model.TypeAlgorithm, model.PrimitiveKeyExch, "group 0x0100", 0, model.RiskNone),
	}}
	out := targetsOut(res)
	if want := "odd.example:443 group 0x0100 unknown"; !strings.Contains(out, want) {
		t.Errorf("an unnamed group must read %q:\n%s", want, out)
	}
	if !strings.Contains(out, "1 targets: 0 with post-quantum key exchange") {
		t.Errorf("an unnamed group must not be counted post-quantum:\n%s", out)
	}
}

// A target whose only key exchange is a weak one was seen, and is classical.
func TestTargetsShowsAWeakOnlyKeyExchangeAsClassical(t *testing.T) {
	res := &scan.Result{Findings: []model.Finding{
		probeFinding("old.example:22", model.TypeAlgorithm, model.PrimitiveKeyExch, "diffie-hellman-group1-sha1", 0, model.RiskWeak),
	}}
	out := targetsOut(res)
	if want := "old.example:22 diffie-hellman-group1-sha1 no - - diffie-hellman-group1-sha1(weak)"; !strings.Contains(out, want) {
		t.Errorf("a weak-only key exchange must read %q:\n%s", want, out)
	}
	if strings.Contains(out, "no key exchange seen") {
		t.Errorf("a weak key exchange was seen:\n%s", out)
	}
}

// OTHER RISKS says what is wrong, not only which algorithm it is wrong about.
func TestTargetsNamesTheRiskBesideTheAlgorithm(t *testing.T) {
	cert, sig := model.TypeCertificate, model.PrimitiveSignature
	res := &scan.Result{Findings: []model.Finding{
		probeFinding("a.example:443", cert, sig, "RSA", 2048, model.RiskExpired),
		probeFinding("b.example:443", cert, sig, "", 0, model.RiskExpired),
		probeFinding("c.example:443", model.TypeProtocol, model.PrimitiveTLS, "TLS", 0, model.RiskMisconfig),
	}}
	out := targetsOut(res)
	for _, want := range []string{
		"a.example:443 - - - - RSA-2048(expired)",
		"b.example:443 - - - - (expired)",
		"c.example:443 - - - - TLS(misconfig)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("want %q in:\n%s", want, out)
		}
	}
}

// Every standardised post-quantum signature family is post-quantum, not only
// the two FIPS ones: CNSA 2.0 approves LMS and XMSS for firmware signing.
func TestTargetsCountsEveryPostQuantumSignatureFamily(t *testing.T) {
	for _, algo := range []string{"ML-DSA-87", "SLH-DSA", "LMS", "HSS", "XMSS", "XMSSMT", "Dilithium3", "MLDSA65-ECDSA-P256"} {
		res := &scan.Result{Findings: []model.Finding{
			probeFinding("fw.bin", model.TypeAlgorithm, model.PrimitiveSignature, algo, 0, model.RiskNone),
		}}
		if out := targetsOut(res); !strings.Contains(out, algo+" yes") {
			t.Errorf("%s must read post-quantum:\n%s", algo, out)
		}
	}
	for _, algo := range []string{"Ed25519", "ECDSA", "RSA", "SHA-384"} {
		res := &scan.Result{Findings: []model.Finding{
			probeFinding("fw.bin", model.TypeAlgorithm, model.PrimitiveSignature, algo, 0, model.RiskQuantumVulnerable),
		}}
		if out := targetsOut(res); strings.Contains(out, algo+" yes") {
			t.Errorf("%s must not read post-quantum:\n%s", algo, out)
		}
	}
}

// A certificate whose key the source could not name (an agent passport that
// declares an x509 binding) is not an authentication verdict.
func TestTargetsGivesNoVerdictOnAnUnnamedCertificateKey(t *testing.T) {
	res := &scan.Result{Findings: []model.Finding{
		probeFinding("agents/a.json", model.TypeCertificate, model.PrimitiveUnknown, "X509", 0, model.RiskNone),
		probeFinding("odd.example:443", model.TypeCertificate, model.PrimitiveUnknown, "", 0, model.RiskNone),
	}}
	out := targetsOut(res)
	for _, want := range []string{"agents/a.json - - X509 unknown", "odd.example:443 - - X509 unknown"} {
		if !strings.Contains(out, want) {
			t.Errorf("an unnamed certificate key must read %q:\n%s", want, out)
		}
	}
	if !strings.Contains(out, "0 with post-quantum authentication") {
		t.Errorf("an unnamed key must not count as post-quantum:\n%s", out)
	}
}

func targetsOut(res *scan.Result) string {
	var buf bytes.Buffer
	Targets(&buf, res)
	return strings.Join(strings.Fields(strings.ReplaceAll(buf.String(), "\n", " \n ")), " ")
}

// Every hybrid the probes name is post-quantum, TLS and SSH alike.
func TestTargetsCountsEveryPostQuantumKeyExchangeFamily(t *testing.T) {
	for _, algo := range []string{"X25519MLKEM768", "SecP384r1MLKEM1024", "mlkem768x25519-sha256", "sntrup761x25519-sha512", "ML-KEM-1024"} {
		res := &scan.Result{Findings: []model.Finding{
			probeFinding("h.example:22", model.TypeAlgorithm, model.PrimitiveKeyExch, algo, 0, model.RiskNone),
		}}
		if out := targetsOut(res); !strings.Contains(out, algo+" yes") {
			t.Errorf("%s must read post-quantum:\n%s", algo, out)
		}
	}
}
