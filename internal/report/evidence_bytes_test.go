package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// releasedSigner is the fingerprint of the throwaway key that signed every
// document under testdata/released. Its private half was never committed.
const releasedSigner = "sha256:64d34b2dfa8c9ab4"

// releasedDocs returns the evidence documents written by the released binaries
// themselves (each tag built from `git archive` and run with --sign-key).
func releasedDocs(t testing.TB) map[string][]byte {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join("testdata", "released", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 8 {
		t.Fatalf("want 8 released evidence documents, found %d", len(paths))
	}
	docs := map[string][]byte{}
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		docs[filepath.Base(p)] = raw
	}
	return docs
}

// TestVerifyEvidenceAcceptsDocumentsFromReleasedVersions: the stricter reading
// must not refuse anything a released qryx wrote.
func TestVerifyEvidenceAcceptsDocumentsFromReleasedVersions(t *testing.T) {
	for name, doc := range releasedDocs(t) {
		if _, _, err := VerifyEvidence(doc, releasedSigner); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestVerifyEvidenceAcceptsLineEndingDamageOnly: a CRLF checkout and a lost
// final newline change no value in the document.
func TestVerifyEvidenceAcceptsLineEndingDamageOnly(t *testing.T) {
	doc := releasedDocs(t)["v1.2.2.json"]
	for name, variant := range map[string][]byte{
		"crlf":             bytes.ReplaceAll(doc, []byte("\n"), []byte("\r\n")),
		"no final newline": bytes.TrimSuffix(doc, []byte("\n")),
	} {
		if _, _, err := VerifyEvidence(variant, releasedSigner); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestVerifyEvidenceRefusesAnythingQryxDidNotWrite: the signature covers the
// values qryx understands, so a document must carry those and nothing else. Any
// other member, a second spelling of one, or a repeat is something another
// reader can see and the check never looked at.
func TestVerifyEvidenceRefusesAnythingQryxDidNotWrite(t *testing.T) {
	doc := string(releasedDocs(t)["v1.2.2.json"])
	after := func(anchor, add string) string {
		if strings.Count(doc, anchor) < 1 {
			t.Fatalf("anchor %q is not in the document", anchor)
		}
		return strings.Replace(doc, anchor, anchor+add, 1)
	}
	before := func(anchor, add string) string {
		if strings.Count(doc, anchor) < 1 {
			t.Fatalf("anchor %q is not in the document", anchor)
		}
		return strings.Replace(doc, anchor, add+anchor, 1)
	}

	// The forged summary comes first and the signed one is renamed only by
	// case: encoding/json folds the two into one field and keeps the last,
	// while jq .summary shows the forgery.
	forged := strings.Replace(doc, `"summary": {`,
		`"summary": {"compliant": 2, "nonCompliant": 0, "scorePct": 100}, "Summary": {`, 1)

	for name, mutant := range map[string]string{
		"forged summary before Summary":      forged,
		"unknown member, top":                before(`"tool"`, `"attestedBy": "an auditor", `),
		"unknown member, summary":            before(`"compliant"`, `"waived": 2, `),
		"unknown member, asset":              before(`"algorithm"`, `"waived": true, `),
		"unknown member, signature":          before(`"alg"`, `"signer": "the security team", `),
		"repeat, top":                        before(`"root"`, `"root": "another-tree", `),
		"repeat, summary":                    before(`"scorePct"`, `"scorePct": 100, `),
		"repeat, severity map":               before(`"critical"`, `"critical": 0, `),
		"repeat, asset":                      before(`"status"`, `"status": "compliant", `),
		"repeat, signature":                  before(`"alg"`, `"alg": "none", `),
		"case variant, top":                  before(`"root"`, `"ROOT": "another-tree", `),
		"case variant, summary":              before(`"scorePct"`, `"ScorePct": 100, `),
		"case variant, asset":                before(`"status"`, `"Status": "compliant", `),
		"case variant, signature":            before(`"alg"`, `"Alg": "none", `),
		"member renamed by case":             strings.Replace(doc, `"root"`, `"Root"`, 1),
		"an empty member the writer omits":   after(`"occurrences": 1,`, `"tags": {},`),
		"second document after the first":    doc + doc,
		"blank space after the document":     doc + " \n",
		"the document reformatted by a tool": compacted(t, doc),
	} {
		if mutant == doc {
			t.Fatalf("%s: the mutation changed nothing", name)
		}
		if _, _, err := VerifyEvidence([]byte(mutant), releasedSigner); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
}

func compacted(t *testing.T, doc string) string {
	t.Helper()
	var buf bytes.Buffer
	if err := json.Compact(&buf, []byte(doc)); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

// FuzzVerifyEvidence: whatever bytes pass the check against the pinned signer
// say exactly what a released document says, to a reader with no schema too.
func FuzzVerifyEvidence(f *testing.F) {
	var originals []any
	for _, doc := range releasedDocs(f) {
		f.Add(doc)
		originals = append(originals, unsignedValue(f, doc))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if _, _, err := VerifyEvidence(data, releasedSigner); err != nil {
			return
		}
		got := unsignedValue(t, data)
		for _, want := range originals {
			if reflect.DeepEqual(got, want) {
				return
			}
		}
		t.Fatalf("verified a document that says something no signed one says: %q", data)
	})
}

// unsignedValue is the document as a schema-less reader sees it, without the
// signature block (ECDSA admits more than one signature over the same bytes).
func unsignedValue(t testing.TB, doc []byte) any {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal(doc, &v); err != nil {
		t.Fatal(err)
	}
	delete(v, "signature")
	return v
}
