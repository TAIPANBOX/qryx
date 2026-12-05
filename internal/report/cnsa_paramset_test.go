package report

import (
	"strings"
	"testing"

	"github.com/TAIPANBOX/qryx/internal/model"
)

// CNSA 2.0 does not approve "ML-KEM"; it approves ML-KEM-1024. The grade used
// to be given to the family name alone, so an ML-KEM-768 asset, the size most
// of the estate uses, passed the estate's own post-quantum scanner.
//
// Status vocabulary for a post-quantum asset:
//
//	compliant      on the CNSA 2.0 list at the approved parameter set
//	non-compliant  post-quantum but below or outside the CNSA 2.0 list
//	not-assessed   qryx cannot tell which parameter set it is looking at
func TestCnsaGradesPostQuantumByParameterSet(t *testing.T) {
	cases := []struct {
		algo       string
		wantStatus string
		wantInText string // a phrase the action must carry
	}{
		{"ML-KEM-1024", "compliant", "CNSA 2.0"},
		{"ML-DSA-87", "compliant", "CNSA 2.0"},
		{"ML-KEM-768", "non-compliant", "below the CNSA 2.0 level"},
		{"ML-KEM-512", "non-compliant", "below the CNSA 2.0 level"},
		{"ML-DSA-65", "non-compliant", "below the CNSA 2.0 level"},
		{"ML-DSA-44", "non-compliant", "below the CNSA 2.0 level"},
		{"SLH-DSA-SHA2-128s", "non-compliant", "outside CNSA 2.0"},
		{"SLH-DSA-SHAKE-256f", "non-compliant", "outside CNSA 2.0"},
		{"SLH-DSA", "non-compliant", "outside CNSA 2.0"},
		{"LMS", "compliant", "software and firmware signing only"},
		{"HSS", "compliant", "software and firmware signing only"},
		{"XMSS", "compliant", "software and firmware signing only"},
		{"XMSSMT", "compliant", "software and firmware signing only"},
		// The family name with no parameter set: qryx cannot tell 768 from 1024.
		{"ML-KEM", "not-assessed", "parameter set"},
		{"ML-DSA", "not-assessed", "parameter set"},
		// A parameter set that is not one FIPS 203/204 defines.
		{"ML-KEM-2048", "not-assessed", "parameter set"},
		{"ML-DSA-99", "not-assessed", "parameter set"},
	}
	for _, c := range cases {
		t.Run(c.algo, func(t *testing.T) {
			e := cnsaStatus(makeNode(c.algo, 0, model.RiskNone, model.SeverityNone))
			if e.Status != c.wantStatus {
				t.Errorf("status=%q want %q (action %q)", e.Status, c.wantStatus, e.Action)
			}
			if !strings.Contains(e.Action, c.wantInText) {
				t.Errorf("action %q does not say %q", e.Action, c.wantInText)
			}
		})
	}
}

// The key-exchange groups a TLS or SSH endpoint agrees are graded one by one.
// Of the three RFC 10024 hybrids only SecP384r1MLKEM1024 reaches the CNSA 2.0
// level; X25519 is not an approved curve and ML-KEM-768 is below the size.
func TestCnsaGradesKeyExchangeGroupsSeparately(t *testing.T) {
	cases := []struct {
		algo       string
		wantStatus string
		wantInText string
	}{
		{"SecP384r1MLKEM1024", "compliant", "reaches the CNSA 2.0 level"},
		{"MLKEM1024", "compliant", "CNSA 2.0"},
		{"X25519MLKEM768", "non-compliant", "hybrid post-quantum, below the CNSA 2.0 level"},
		{"SecP256r1MLKEM768", "non-compliant", "hybrid post-quantum, below the CNSA 2.0 level"},
		{"MLKEM768", "non-compliant", "below the CNSA 2.0 level"},
		{"MLKEM512", "non-compliant", "below the CNSA 2.0 level"},
		// SSH names the same hybrids differently.
		{"mlkem768x25519-sha256", "non-compliant", "below the CNSA 2.0 level"},
		{"mlkem1024nistp384-sha384", "compliant", "reaches the CNSA 2.0 level"},
		{"sntrup761x25519-sha512", "non-compliant", "outside CNSA 2.0"},
	}
	for _, c := range cases {
		t.Run(c.algo, func(t *testing.T) {
			n := makeNode(c.algo, 0, model.RiskNone, model.SeverityNone)
			n.Asset.Primitive = model.PrimitiveKeyExch
			e := cnsaStatus(n)
			if e.Status != c.wantStatus {
				t.Errorf("status=%q want %q (action %q)", e.Status, c.wantStatus, e.Action)
			}
			if !strings.Contains(e.Action, c.wantInText) {
				t.Errorf("action %q does not say %q", e.Action, c.wantInText)
			}
		})
	}
}

// A context risk still outranks the algorithm: an expired ML-KEM-1024 key is
// an issue, not a pass.
func TestCnsaParameterSetDoesNotOutrankContextRisk(t *testing.T) {
	e := cnsaStatus(makeNode("ML-KEM-1024", 0, model.RiskExpired, model.SeverityHigh))
	if e.Status != "issue" {
		t.Fatalf("status=%q want issue", e.Status)
	}
}
