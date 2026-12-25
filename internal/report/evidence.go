package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/TAIPANBOX/qryx/internal/attest"
	"github.com/TAIPANBOX/qryx/internal/graph"
	"github.com/TAIPANBOX/qryx/internal/model"
	"github.com/TAIPANBOX/qryx/internal/scan"
)

// evidenceReport is a self-describing, tamper-evident compliance attestation for
// a single scan. It reuses the CNSA 2.0 classification so it never disagrees
// with the `cnsa` report.
type evidenceReport struct {
	Tool        string            `json:"tool"`
	Version     string            `json:"version"`
	Standard    string            `json:"standard"`
	GeneratedAt string            `json:"generatedAt"`
	Root        string            `json:"root"`
	Summary     evidenceSummary   `json:"summary"`
	Assets      []cnsaAssetJSON   `json:"assets"`
	Digest      string            `json:"digest"`
	Signature   *attest.Signature `json:"signature,omitempty"`
}

// evidenceSummary mirrors cnsaSummary's four counts (see its doc comment for
// why NotAssessed is both reported and kept in the denominator of ScorePct)
// plus the score and severity profile this document adds.
type evidenceSummary struct {
	Compliant    int            `json:"compliant"`
	NonCompliant int            `json:"nonCompliant"`
	Issues       int            `json:"issues"`
	NotAssessed  int            `json:"notAssessed"`
	Total        int            `json:"total"`
	ScorePct     int            `json:"scorePct"`
	BySeverity   map[string]int `json:"bySeverity"`
}

// Attestation is the summary subset of an evidence document, surfaced for the
// audit trail without exposing the full per-asset records. It carries all four
// status counts, so the trail can state the same split the evidence document
// does instead of a reader recovering the fourth by subtraction.
type Attestation struct {
	ScorePct     int
	Compliant    int
	NonCompliant int
	Issues       int
	NotAssessed  int
	Total        int
	Digest       string
}

// Attest returns the compliance attestation summary for a scan: the same counts
// and integrity digest as the evidence document and dashboard.
func Attest(res *scan.Result, version string) (Attestation, error) {
	rep, err := buildEvidence(res, version)
	if err != nil {
		return Attestation{}, err
	}
	return Attestation{
		ScorePct:     rep.Summary.ScorePct,
		Compliant:    rep.Summary.Compliant,
		NonCompliant: rep.Summary.NonCompliant,
		Issues:       rep.Summary.Issues,
		NotAssessed:  rep.Summary.NotAssessed,
		Total:        rep.Summary.Total,
		Digest:       rep.Digest,
	}, nil
}

// Evidence writes a compliance evidence document with an integrity digest. When
// signer is non-nil it adds a detached signature over the digest, making the
// attestation authentic as well as tamper-evident. Returns the resulting
// signature (nil when signer is nil), so a caller emitting an
// evidence_signed agent-event (see internal/exporter) has the alg/
// fingerprint without re-signing the digest a second time.
func Evidence(w io.Writer, res *scan.Result, version string, signer *attest.Signer) (*attest.Signature, error) {
	rep, err := buildEvidence(res, version)
	if err != nil {
		return nil, err
	}
	var sig *attest.Signature
	if signer != nil {
		s, err := signer.Sign([]byte(rep.Digest))
		if err != nil {
			return nil, fmt.Errorf("sign evidence: %w", err)
		}
		rep.Signature = &s
		sig = &s
	}
	if err := encodeEvidence(w, rep); err != nil {
		return nil, err
	}
	return sig, nil
}

// encodeEvidence writes the one form an evidence document has. Evidence writes
// with it and VerifyEvidence reads against it, so the two cannot drift apart.
func encodeEvidence(w io.Writer, rep evidenceReport) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

// checkWrittenForm refuses a document that is not byte for byte what qryx
// writes for the values it was parsed into. The digest is computed over those
// values, not over the file, so anything the parse drops or merges (a member
// qryx does not know, a repeated member, a second spelling that differs only
// by case, which encoding/json folds into the same field) would otherwise ride
// along under a good signature while another reader sees it. Comparing bytes
// closes all of these at every depth without listing them.
//
// Two differences are allowed, because neither can change a value: CRLF line
// endings (a JSON string cannot hold a raw line break) and a missing final
// newline.
func checkWrittenForm(data []byte, rep evidenceReport) error {
	var buf bytes.Buffer
	if err := encodeEvidence(&buf, rep); err != nil {
		return err
	}
	want := buf.Bytes()
	got := bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	if bytes.Equal(got, want) || bytes.Equal(got, bytes.TrimSuffix(want, []byte("\n"))) {
		return nil
	}
	// Only the line number: the content is whatever the file's author chose.
	line := 1
	for i := 0; i < len(got) && i < len(want) && got[i] == want[i]; i++ {
		if got[i] == '\n' {
			line++
		}
	}
	return fmt.Errorf("document is not in the form qryx wrote it (first difference on line %d): "+
		"it was modified or re-serialized; verify the file exactly as qryx produced it", line)
}

// buildEvidence assembles the evidence report (summary, per-asset records and
// integrity digest) from a scan. Shared by Evidence (JSON) and the dashboard so
// they report identical numbers and the same digest.
func buildEvidence(res *scan.Result, version string) (evidenceReport, error) {
	rep := evidenceReport{
		Tool:        "qryx",
		Version:     version,
		Standard:    "CNSA 2.0",
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Root:        res.Root,
		Summary:     evidenceSummary{BySeverity: map[string]int{}},
	}

	for _, e := range buildEntries(res) {
		switch e.Status {
		case "compliant":
			rep.Summary.Compliant++
		case "non-compliant":
			rep.Summary.NonCompliant++
		case "issue":
			rep.Summary.Issues++
		case "not-assessed":
			rep.Summary.NotAssessed++
		}
		rep.Summary.Total++
		rep.Assets = append(rep.Assets, assetJSON(e))
	}
	if rep.Summary.Total > 0 {
		rep.Summary.ScorePct = rep.Summary.Compliant * 100 / rep.Summary.Total
	}

	for _, n := range graph.Build(res.Findings) {
		if n.Risk.Class != model.RiskNone {
			rep.Summary.BySeverity[n.Risk.Severity.String()]++
		}
	}

	digest, err := evidenceDigest(rep)
	if err != nil {
		return evidenceReport{}, err
	}
	rep.Digest = "sha256:" + digest
	return rep, nil
}

// VerifyEvidence checks a signed evidence document: it confirms the bytes are
// the ones qryx writes (checkWrittenForm), recomputes the content digest,
// confirms it matches the embedded digest, and verifies the signature against
// the embedded public key. It returns the algorithm and key fingerprint
// on success.
//
// expectedSigner pins WHO signed it. The key travels inside the document, so
// everything this function checks without a pin is internal consistency: a
// forger who re-signs a document they rewrote produces one that passes, with
// their own key reported as the signer. That is the whole of the guarantee and
// it is worth naming, because as a CI step the unpinned form is a check that
// cannot fail on a forgery.
//
// An empty expectedSigner keeps the old behaviour and is legal: the caller is
// then reading the fingerprint to decide for themselves, which the CLI supports
// and says so. A non-empty one must equal the fingerprint attest.Fingerprint
// produces, and a mismatch is an error rather than a note, because a caller who
// named a signer asked a yes-or-no question.
func VerifyEvidence(data []byte, expectedSigner string) (alg, fingerprint string, err error) {
	var rep evidenceReport
	if err := json.Unmarshal(data, &rep); err != nil {
		// The decoder names the member path, and a map key in it is the file
		// author's text: quoted, so it stays on this one line.
		return "", "", fmt.Errorf("parse evidence: %s", strconv.QuoteToASCII(err.Error()))
	}
	if rep.Signature == nil {
		return "", "", fmt.Errorf("evidence is not signed")
	}
	if err := checkWrittenForm(data, rep); err != nil {
		return "", "", err
	}

	want, err := evidenceDigest(rep)
	if err != nil {
		return "", "", err
	}
	if rep.Digest != "sha256:"+want {
		return "", "", fmt.Errorf("digest mismatch: document has been modified")
	}
	alg, err = attest.Verify([]byte(rep.Digest), *rep.Signature)
	if err != nil {
		return "", "", err
	}

	// The pin is checked AFTER the signature, so a document signed by the wrong
	// key and a document whose signature does not verify give different errors.
	// Collapsing them would tell an operator chasing a key rotation that their
	// evidence is corrupt.
	got := attest.Fingerprint(*rep.Signature)
	if expectedSigner != "" && got != expectedSigner {
		return "", "", fmt.Errorf("signed by %s, expected %s", got, expectedSigner)
	}
	return alg, got, nil
}

// assetJSON renders one CNSA entry as the shared per-asset record.
func assetJSON(e cnsaEntry) cnsaAssetJSON {
	locs := make([]string, 0, len(e.Node.Occurrences))
	for _, o := range e.Node.Occurrences {
		loc := o.Location.File
		if o.Location.Line > 0 {
			loc = fmt.Sprintf("%s:%d", o.Location.File, o.Location.Line)
		}
		locs = append(locs, loc)
	}
	return cnsaAssetJSON{
		Algorithm:   assetName(e.Node),
		Type:        string(e.Node.Asset.Type),
		Status:      e.Status,
		Deadline:    e.Deadline,
		Action:      e.Action,
		Occurrences: len(e.Node.Occurrences),
		Locations:   locs,
		Tags:        e.Node.Tags,
	}
}

// evidenceDigest is the sha256 of the report serialized with an empty Digest,
// so a verifier can recompute it by blanking the field. Deterministic:
// encoding/json sorts string-keyed maps and entries are pre-sorted.
func evidenceDigest(rep evidenceReport) (string, error) {
	rep.Digest = ""
	rep.Signature = nil
	raw, err := json.Marshal(rep)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
