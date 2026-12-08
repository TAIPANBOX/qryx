package detectors

import (
	"testing"

	"github.com/TAIPANBOX/qryx/internal/scan"
)

func TestGoASTIgnoresCommentsAndStrings(t *testing.T) {
	// "crypto/rsa" appears only in a comment and a string literal, never as a
	// real import or call. A regex detector would flag both; the AST detector
	// must report nothing.
	src := []byte(`package x

// This file talks about crypto/rsa but never imports it.
import "fmt"

func f() {
	doc := "see crypto/rsa for details"
	fmt.Println(doc)
}
`)
	got := NewGoAST().Detect(scan.File{Path: "doc.go", Content: src})
	if len(got) != 0 {
		t.Fatalf("expected 0 findings, got %d: %+v", len(got), got)
	}
}

func TestGoASTReportsRealUsageWithKeySize(t *testing.T) {
	src := []byte(`package x

import (
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
)

func g() {
	_ = md5.New()
	_, _ = rsa.GenerateKey(rand.Reader, 2048)
}
`)
	got := NewGoAST().Detect(scan.File{Path: "use.go", Content: src})

	byAlgo := map[string]int{}
	for _, f := range got {
		byAlgo[f.Asset.Algorithm] = f.Asset.KeySize
		if _, ok := map[string]bool{"use.go": true}[f.Location.File]; !ok {
			t.Errorf("unexpected location file %q", f.Location.File)
		}
	}
	if _, ok := byAlgo["MD5"]; !ok {
		t.Error("expected MD5 finding")
	}
	if size, ok := byAlgo["RSA"]; !ok {
		t.Error("expected RSA finding")
	} else if size != 2048 {
		t.Errorf("RSA key size = %d, want 2048", size)
	}
}

// A Go file that does not parse yields no findings, which is byte for byte the
// result of a Go file with no cryptography in it. The detector is the only
// place that knows which of the two happened, so it has to say.
func TestGoASTCountsAFileItCouldNotParse(t *testing.T) {
	g := NewGoAST()
	if got := g.Detect(scan.File{Path: "broken.go", Content: []byte("package x\n\nfunc f( {\n")}); len(got) != 0 {
		t.Fatalf("expected no findings from a file that does not parse, got %d", len(got))
	}
	if g.Unparsed() != 1 {
		t.Errorf("Unparsed() = %d, want 1: the parse failure was swallowed", g.Unparsed())
	}

	if got := g.Detect(scan.File{Path: "fine.go", Content: []byte("package x\n")}); len(got) != 0 {
		t.Fatalf("expected no findings from a file with no crypto, got %d", len(got))
	}
	if g.Unparsed() != 1 {
		t.Errorf("Unparsed() = %d after a file that parses cleanly, want 1", g.Unparsed())
	}
}

// algos collects the algorithm names a detection produced, with their count.
func algos(t *testing.T, src string) map[string]int {
	t.Helper()
	got := NewGoAST().Detect(scan.File{Path: "pq.go", Content: []byte(src)})
	out := map[string]int{}
	for _, f := range got {
		out[f.Asset.Algorithm]++
	}
	return out
}

// Go's standard library ships ML-DSA (crypto/mldsa) and ML-KEM (crypto/mlkem).
// A detector table without them reports a service that signs with ML-DSA-65 as
// having no post-quantum key at all, which is the opposite of the truth.
func TestGoASTReportsStdlibMLDSAByParameterSet(t *testing.T) {
	got := algos(t, `package x

import (
	"crypto/mldsa"
	"crypto/rand"
)

func f(b, msg, sig []byte) {
	k, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	_, _ = k.Sign(rand.Reader, msg, nil)
	pk, _ := mldsa.NewPublicKey(mldsa.MLDSA87(), b)
	_ = mldsa.Verify(pk, msg, sig, &mldsa.Options{})
}
`)
	if got["ML-DSA-65"] == 0 || got["ML-DSA-87"] == 0 {
		t.Fatalf("want ML-DSA-65 and ML-DSA-87, got %v", got)
	}
	// The file states its sizes, so a sizeless "ML-DSA" beside them would be a
	// finding the CNSA report can only call unreadable.
	if got["ML-DSA"] != 0 {
		t.Errorf("a file that names its parameter sets reported a sizeless ML-DSA too: %v", got)
	}
}

func TestGoASTReportsStdlibMLKEMByParameterSet(t *testing.T) {
	got := algos(t, `package x

import "crypto/mlkem"

var held *mlkem.DecapsulationKey768

func f(b []byte) {
	dk, _ := mlkem.GenerateKey768()
	_, _ = mlkem.NewEncapsulationKey1024(b)
	_ = dk
}
`)
	if got["ML-KEM-768"] == 0 || got["ML-KEM-1024"] == 0 {
		t.Fatalf("want ML-KEM-768 and ML-KEM-1024, got %v", got)
	}
	if got["ML-KEM"] != 0 {
		t.Errorf("a file that names its parameter sets reported a sizeless ML-KEM too: %v", got)
	}

	// A file that only names a constant states no size: the family is reported,
	// so the asset is inventoried and graded as unreadable rather than missing.
	bare := algos(t, `package x

import "crypto/mlkem"

const n = mlkem.SharedKeySize
`)
	if bare["ML-KEM"] != 1 {
		t.Errorf("a sizeless use must still be reported once as ML-KEM, got %v", bare)
	}
}

// crypto/hpke is a scheme, not an algorithm: only its KEM constructors say what
// protects the key, and the hybrids are named as the TLS probe names them, so
// one asset is one node whichever source saw it.
func TestGoASTReportsHPKEKeyEncapsulation(t *testing.T) {
	got := algos(t, `package x

import (
	"crypto/ecdh"
	"crypto/hpke"
)

func f(pk hpke.PublicKey, msg []byte) {
	_ = hpke.MLKEM768X25519()
	_ = hpke.MLKEM768P256()
	_ = hpke.MLKEM1024P384()
	_ = hpke.MLKEM768()
	_ = hpke.DHKEM(ecdh.X25519())
	_, _ = hpke.Seal(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), nil, msg)
}
`)
	for _, want := range []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "ML-KEM-768"} {
		if got[want] != 1 {
			t.Errorf("want one %s, got %v", want, got)
		}
	}
	// DHKEM is classical key agreement; ecdh.X25519 already reports ECDH too.
	if got["ECDH"] < 2 {
		t.Errorf("want DHKEM reported as classical ECDH, got %v", got)
	}
	// Seal, the KDF and the AEAD are not key encapsulation and say nothing about
	// quantum risk: no finding may carry the scheme's own name.
	if got["HPKE"] != 0 {
		t.Errorf("hpke selectors that are not KEMs must not be findings, got %v", got)
	}
}

func TestGoASTReportsSHA3BySize(t *testing.T) {
	got := algos(t, `package x

import "crypto/sha3"

func f(b []byte) {
	_ = sha3.Sum256(b)
	_ = sha3.New384()
	_ = sha3.SumSHAKE256(b, 64)
}
`)
	for _, want := range []string{"SHA3-256", "SHA3-384", "SHAKE256"} {
		if got[want] != 1 {
			t.Errorf("want one %s, got %v", want, got)
		}
	}
}

// A file that names ML-DSA only through its size constants still states its
// parameter set, and a sized constant beside a sized constructor must not be
// dropped as if it were the sizeless family name.
func TestGoASTReadsMLDSASizeConstantsAsTheParameterSet(t *testing.T) {
	got := algos(t, `package x

import "crypto/mldsa"

var sig [mldsa.MLDSA87SignatureSize]byte

func f() { _, _ = mldsa.GenerateKey(mldsa.MLDSA44()); _ = mldsa.MLDSA65PublicKeySize }
`)
	for _, want := range []string{"ML-DSA-87", "ML-DSA-44", "ML-DSA-65"} {
		if got[want] == 0 {
			t.Errorf("want %s, got %v", want, got)
		}
	}
	if got["ML-DSA"] != 0 {
		t.Errorf("a size constant read as the sizeless family: %v", got)
	}
}
