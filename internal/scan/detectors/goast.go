package detectors

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/TAIPANBOX/qryx/internal/model"
	"github.com/TAIPANBOX/qryx/internal/risk"
	"github.com/TAIPANBOX/qryx/internal/scan"
)

// goPkg is the asset implied by importing a standard-library crypto package.
type goPkg struct {
	algo string
	prim model.Primitive
}

// goCryptoPkgs maps a crypto import path to the asset it implies. Unlike regex
// matching, resolving real imports and call sites ignores comments, docs and
// string literals that merely mention "crypto/rsa".
var goCryptoPkgs = map[string]goPkg{
	"crypto/md5":     {"MD5", model.PrimitiveHash},
	"crypto/sha1":    {"SHA-1", model.PrimitiveHash},
	"crypto/sha256":  {"SHA-256", model.PrimitiveHash},
	"crypto/sha512":  {"SHA-512", model.PrimitiveHash},
	"crypto/des":     {"DES", model.PrimitiveEncryption},
	"crypto/rc4":     {"RC4", model.PrimitiveEncryption},
	"crypto/aes":     {"AES", model.PrimitiveEncryption},
	"crypto/rsa":     {"RSA", model.PrimitiveSignature},
	"crypto/ecdsa":   {"ECDSA", model.PrimitiveSignature},
	"crypto/ed25519": {"Ed25519", model.PrimitiveSignature},
	"crypto/dsa":     {"DSA", model.PrimitiveSignature},
	"crypto/ecdh":    {"ECDH", model.PrimitiveKeyExch},
	// The post-quantum half of the standard library, and the scheme that
	// carries it. Their assets are named per selector (goSelectorAlgo), because
	// the package alone states no parameter set and CNSA 2.0 grades by one.
	"crypto/mlkem": {"ML-KEM", model.PrimitiveKeyExch},
	"crypto/mldsa": {"ML-DSA", model.PrimitiveSignature},
	"crypto/hpke":  {"HPKE", model.PrimitiveKeyExch},
	"crypto/sha3":  {"SHA3", model.PrimitiveHash},
}

// hpkeKEMs names the asset each crypto/hpke KEM constructor stands for. The
// hybrids take the names the TLS probe gives the same pairing, so one asset is
// one node whichever source saw it. Every other hpke selector (Seal, the KDFs,
// the AEADs) is not key encapsulation and is not a finding.
var hpkeKEMs = map[string]goPkg{
	"MLKEM768X25519": {"X25519MLKEM768", model.PrimitiveKeyExch},
	"MLKEM768P256":   {"SecP256r1MLKEM768", model.PrimitiveKeyExch},
	"MLKEM1024P384":  {"SecP384r1MLKEM1024", model.PrimitiveKeyExch},
	"MLKEM768":       {"ML-KEM-768", model.PrimitiveKeyExch},
	"MLKEM1024":      {"ML-KEM-1024", model.PrimitiveKeyExch},
	"DHKEM":          {"ECDH", model.PrimitiveKeyExch},
}

// goSelectorAlgo names the asset one selector on a crypto package stands for,
// or reports false when that selector is not a finding at all. Packages whose
// one name says everything keep it.
func goSelectorAlgo(meta goPkg, sel string) (goPkg, bool) {
	switch meta.algo {
	case "HPKE":
		m, ok := hpkeKEMs[sel]
		return m, ok
	case "ML-DSA":
		for _, set := range []string{"44", "65", "87"} {
			// MLDSA65() and the MLDSA65SignatureSize / MLDSA65PublicKeySize
			// constants all name the set.
			if strings.HasPrefix(sel, "MLDSA"+set) {
				return goPkg{"ML-DSA-" + set, meta.prim}, true
			}
		}
	case "ML-KEM":
		for _, set := range []string{"1024", "768"} {
			if strings.Contains(sel, set) {
				return goPkg{"ML-KEM-" + set, meta.prim}, true
			}
		}
	case "SHA3":
		for _, size := range []string{"224", "256", "384", "512"} {
			if sel == "Sum"+size || sel == "New"+size {
				return goPkg{"SHA3-" + size, meta.prim}, true
			}
		}
		for _, size := range []string{"128", "256"} {
			if strings.HasSuffix(sel, "SHAKE"+size) {
				return goPkg{"SHAKE" + size, meta.prim}, true
			}
		}
	}
	return meta, true
}

// GoAST detects cryptographic usage in Go source via the standard go/ast
// parser: it resolves imported crypto packages and reports each call site,
// extracting the RSA key size from rsa.GenerateKey when it is a literal.
type GoAST struct {
	// unparsed counts files this detector was handed and could not parse. It
	// returns no findings for them, which reads exactly like finding nothing,
	// so the count is what lets the walker say which one happened.
	unparsed int
}

func NewGoAST() *GoAST { return &GoAST{} }

func (g *GoAST) Name() string { return "goast" }

func (g *GoAST) Wants(path string) bool { return filepath.Ext(path) == ".go" }

// Unparsed implements scan.UnparsedReporter.
func (g *GoAST) Unparsed() int { return g.unparsed }

func (g *GoAST) Detect(f scan.File) []model.Finding {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, f.Path, f.Content, 0)
	if err != nil {
		// A parse error in one file must not break the scan, but it must not
		// pass for a clean file either.
		g.unparsed++
		return nil
	}

	// Resolve local import alias -> crypto package metadata.
	aliases := map[string]goPkg{}
	for _, imp := range file.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		meta, ok := goCryptoPkgs[p]
		if !ok {
			continue
		}
		name := pkgName(p)
		if imp.Name != nil {
			name = imp.Name.Name
		}
		aliases[name] = meta
	}
	if len(aliases) == 0 {
		return nil
	}

	// Single walk. A selector on a crypto package (md5.New, rsa.PublicKey) is
	// real usage whether called, passed as a value (hmac.New(md5.New, ...)), or
	// referenced as a type. When the selector IS a call's function, we record
	// its position so the selector visit does not double-emit, and we extract
	// the RSA key size from rsa.GenerateKey(rand, bits) onto that one finding.
	var out []model.Finding
	handled := map[token.Pos]bool{}
	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			sel, meta, ok := cryptoSelector(node.Fun, aliases)
			if !ok {
				return true
			}
			handled[sel.Pos()] = true
			meta, ok = goSelectorAlgo(meta, sel.Sel.Name)
			if !ok {
				return true
			}
			asset := model.Asset{Type: model.TypeAlgorithm, Algorithm: meta.algo, Primitive: meta.prim}
			if meta.algo == "RSA" {
				asset.KeySize = rsaKeyBits(sel.Sel.Name, node)
			}
			out = append(out, finding(f.Path, fset, sel, asset, g.Name(), "(...)"))
		case *ast.SelectorExpr:
			if handled[node.Pos()] {
				return true
			}
			_, meta, ok := cryptoSelector(node, aliases)
			if !ok {
				return true
			}
			meta, ok = goSelectorAlgo(meta, node.Sel.Name)
			if !ok {
				return true
			}
			asset := model.Asset{Type: model.TypeAlgorithm, Algorithm: meta.algo, Primitive: meta.prim}
			out = append(out, finding(f.Path, fset, node, asset, g.Name(), ""))
		}
		return true
	})
	return dropSizelessPQ(out)
}

// dropSizelessPQ removes the family-only ML-KEM or ML-DSA findings of a file
// that also names that family's parameter set. mldsa.Verify beside
// mldsa.MLDSA65() is one ML-DSA-65 asset, not that plus an "ML-DSA" the CNSA
// report could only grade as unreadable; a file that names no size keeps its
// family finding, so the asset is still inventoried. The same rule as the Rust
// detector's.
func dropSizelessPQ(in []model.Finding) []model.Finding {
	sized := map[string]bool{}
	for _, f := range in {
		if pq, ok := risk.ParsePQIdentifier(f.Asset.Algorithm); ok && pq.Set != "" && pq.Name() == f.Asset.Algorithm {
			sized[pq.Family] = true
		}
	}
	if len(sized) == 0 {
		return in
	}
	out := in[:0]
	for _, f := range in {
		if sized[f.Asset.Algorithm] {
			continue
		}
		out = append(out, f)
	}
	return out
}

// cryptoSelector reports whether expr is a selector on an imported crypto
// package, returning the selector and its package metadata.
func cryptoSelector(expr ast.Expr, aliases map[string]goPkg) (*ast.SelectorExpr, goPkg, bool) {
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return nil, goPkg{}, false
	}
	pkgIdent, ok := sel.X.(*ast.Ident)
	if !ok {
		return nil, goPkg{}, false
	}
	meta, ok := aliases[pkgIdent.Name]
	return sel, meta, ok
}

func finding(path string, fset *token.FileSet, sel *ast.SelectorExpr, asset model.Asset, source, suffix string) model.Finding {
	pkgIdent := sel.X.(*ast.Ident)
	return model.Finding{
		Asset:    asset,
		Location: model.Location{File: path, Line: fset.Position(sel.Pos()).Line},
		Evidence: pkgIdent.Name + "." + sel.Sel.Name + suffix,
		Source:   source,
	}
}

// rsaKeyBits extracts the bit size from rsa.GenerateKey(rand, bits); 0 when the
// size is not an integer literal.
func rsaKeyBits(fn string, call *ast.CallExpr) int {
	if fn != "GenerateKey" || len(call.Args) < 2 {
		return 0
	}
	lit, ok := call.Args[1].(*ast.BasicLit)
	if !ok || lit.Kind != token.INT {
		return 0
	}
	n, err := strconv.Atoi(lit.Value)
	if err != nil {
		return 0
	}
	return n
}

// pkgName returns the default package identifier for an import path.
func pkgName(importPath string) string {
	return filepath.Base(importPath)
}
