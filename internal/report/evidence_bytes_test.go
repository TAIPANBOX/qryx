package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/TAIPANBOX/qryx/internal/attest"
)

// releasedSigner is the fingerprint of the throwaway key that signed the
// ed25519 documents under testdata/released. The private halves of this and of
// every other key there were never committed.
const releasedSigner = "sha256:64d34b2dfa8c9ab4"

// releasedSignerOf names the documents signed by another algorithm.
var releasedSignerOf = map[string]string{
	"v1.0.0-ecdsa-agents.json":   "sha256:75f294b2a6964cf7",
	"v1.2.2-ecdsa-agents.json":   "sha256:75f294b2a6964cf7",
	"v1.0.0-mldsa65.json":        "sha256:2408457531123348",
	"v1.2.2-mldsa44-agents.json": "sha256:eedbb87734649e34",
}

func signerOf(name string) string {
	if fp, ok := releasedSignerOf[name]; ok {
		return fp
	}
	return releasedSigner
}

// releasedDocs returns the evidence documents written by the released binaries
// themselves (each tag built from `git archive` and run with --sign-key).
func releasedDocs(t testing.TB) map[string][]byte {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join("testdata", "released", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 12 {
		t.Fatalf("want 12 released evidence documents, found %d", len(paths))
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
		if _, _, err := VerifyEvidence(doc, signerOf(name)); err != nil {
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
		"a lone carriage return":             strings.Replace(doc, "{\n", "{\r\n\r", 1),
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
	originals := map[string][]any{}
	for name, doc := range releasedDocs(f) {
		f.Add(doc)
		originals[signerOf(name)] = append(originals[signerOf(name)], unsignedValue(f, doc))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		_, fp, err := VerifyEvidence(data, "")
		if err != nil || originals[fp] == nil {
			return
		}
		got := unsignedValue(t, data)
		for _, want := range originals[fp] {
			if reflect.DeepEqual(got, want) {
				return
			}
		}
		t.Fatalf("verified a document that says something no signed one says: %q", data)
	})
}

// unsignedValue is the document as a schema-less reader sees it, without the
// signature value (ECDSA admits more than one signature over the same bytes).
// The algorithm and the key stay: the digest does not cover them either.
func unsignedValue(t testing.TB, doc []byte) any {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal(doc, &v); err != nil {
		t.Fatal(err)
	}
	if sig, ok := v["signature"].(map[string]any); ok {
		delete(sig, "value")
	}
	return v
}

// TestVerifyEvidenceRefusesARewrittenSignatureBlock: the digest does not cover
// the signature block, so each of its members has to have one spelling. An
// algorithm name the key does not carry would be printed as the verdict.
func TestVerifyEvidenceRefusesARewrittenSignatureBlock(t *testing.T) {
	docs := releasedDocs(t)
	for name, doc := range docs {
		var rep evidenceReport
		if err := json.Unmarshal(doc, &rep); err != nil {
			t.Fatal(err)
		}
		sig := *rep.Signature
		last := sig.PublicKey[:8] + "\n" + sig.PublicKey[8:]
		mutants := map[string]func(s *attest.Signature){
			"alg with a forged verdict": func(s *attest.Signature) {
				s.Alg += ")\nevidence: VERIFIED (ml-dsa-87, signed by the expected key sha256:ffffffffffffffff"
			},
			"alg with a note":              func(s *attest.Signature) { s.Alg += " (approved by the security team)" },
			"alg with an escape sequence":  func(s *attest.Signature) { s.Alg += "\x1b[2K" },
			"alg of another level":         func(s *attest.Signature) { s.Alg = "ml-dsa-87" },
			"line break in the value":      func(s *attest.Signature) { s.Value = s.Value[:8] + "\n" + s.Value[8:] },
			"CRLF in the value":            func(s *attest.Signature) { s.Value = s.Value[:8] + "\r\n" + s.Value[8:] },
			"line break in the public key": func(s *attest.Signature) { s.PublicKey = last },
		}
		if other, ok := otherSpareBits(sig.Value); ok {
			mutants["spare bits in the value"] = func(s *attest.Signature) { s.Value = other }
		}
		if other, ok := otherSpareBits(sig.PublicKey); ok {
			mutants["spare bits in the public key"] = func(s *attest.Signature) { s.PublicKey = other }
		}
		for what, mutate := range mutants {
			changed := sig
			mutate(&changed)
			if changed == sig {
				t.Fatalf("%s, %s: the mutation changed nothing", name, what)
			}
			forged := rep
			forged.Signature = &changed
			// Written the way qryx writes, so only the signature check is left.
			var buf bytes.Buffer
			if err := encodeForTest(&buf, forged); err != nil {
				t.Fatal(err)
			}
			alg, _, err := VerifyEvidence(buf.Bytes(), signerOf(name))
			if err == nil {
				t.Errorf("%s, %s: verified as %q", name, what, alg)
			} else if strings.ContainsAny(err.Error(), "\n\r\x1b") {
				t.Errorf("%s, %s: the refusal carries the document's bytes: %q", name, what, err)
			}
		}
	}
}

func encodeForTest(w *bytes.Buffer, rep evidenceReport) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

// otherSpareBits spells the same bytes with another last character: in padded
// base64 the bits below the padding are ignored by a lenient decoder.
func otherSpareBits(s string) (string, bool) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	i := strings.IndexByte(s, '=')
	if i < 1 {
		return "", false
	}
	n := strings.IndexByte(alphabet, s[i-1])
	return s[:i-1] + string(alphabet[n^1]) + s[i:], true
}

// TestVerifyEvidenceParseRefusalCarriesNoDocumentBytes: a parse error names the
// member path, and a map key in that path is the file author's own text.
func TestVerifyEvidenceParseRefusalCarriesNoDocumentBytes(t *testing.T) {
	_, _, err := VerifyEvidence([]byte(`{"assets":[{"tags":{"a\nevidence: VERIFIED":1}}]}`), "")
	if err == nil || strings.ContainsAny(err.Error(), "\n\r\x1b") {
		t.Errorf("parse refusal: %q", err)
	}
}
