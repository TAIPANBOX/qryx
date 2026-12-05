package risk

import (
	"regexp"
	"strings"
)

// PQ is a post-quantum algorithm read from a name: its family and, when the
// name carries one qryx recognises, its FIPS parameter set.
//
// The parameter set is not detail. CNSA 2.0 approves ML-KEM-1024 and
// ML-DSA-87 and nothing smaller, so "ML-KEM" is not a gradeable name; it is
// the question "which one?". Set is empty when the name does not answer it,
// and an empty Set is a fact the grader has to report, not a default to fill.
type PQ struct {
	Family string // "ML-KEM", "ML-DSA" or "SLH-DSA"
	Set    string // "512"|"768"|"1024", "44"|"65"|"87", "SHA2-128s"..., or ""
}

var (
	reMLKEMSet  = regexp.MustCompile(`^(1024|512|768)$`)
	reMLDSASet  = regexp.MustCompile(`^(44|65|87)$`)
	reSLHDSASet = regexp.MustCompile(`^(SHA2|SHAKE)(128|192|256)([SF])$`)

	// The same sets, but only required to start the text: a source identifier
	// such as MlKem768Params names its size and then carries a suffix.
	reMLKEMLead  = regexp.MustCompile(`^(1024|512|768)`)
	reMLDSALead  = regexp.MustCompile(`^(44|65|87)`)
	reSLHDSALead = regexp.MustCompile(`^(SHA2|SHAKE)(128|192|256)([SF])`)
)

// Compact upper-cases a name and drops every separator, so ML-KEM-768,
// ml_kem_768 and MLKEM768 are one spelling. Hybrid group names compact the
// same way (X25519MLKEM768, mlkem768x25519-sha256), which is what lets one
// grader read them all.
func Compact(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(raw) {
		switch r {
		case '-', '_', ' ', '.':
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// ParsePQ reads a pure ML-KEM, ML-DSA or SLH-DSA name. A hybrid group name is
// not one: "X25519MLKEM768" names a classical half as well, and is graded by
// the key-exchange rules, so it is refused here rather than half-read.
func ParsePQ(raw string) (PQ, bool) { return parsePQ(raw, true) }

// ParsePQIdentifier is ParsePQ for a source identifier that names its
// parameter set and then carries more (MlKem768Params, ML_DSA_87_PRIVATE_KEY).
// It reads only what the identifier begins with and never guesses past it.
func ParsePQIdentifier(raw string) (PQ, bool) { return parsePQ(raw, false) }

func parsePQ(raw string, whole bool) (PQ, bool) {
	kem, dsa, slh := reMLKEMLead, reMLDSALead, reSLHDSALead
	if whole {
		kem, dsa, slh = reMLKEMSet, reMLDSASet, reSLHDSASet
	}
	c := Compact(raw)
	switch {
	case strings.HasPrefix(c, "MLKEM"):
		return PQ{Family: "ML-KEM", Set: matchSet(kem, strings.TrimPrefix(c, "MLKEM"))}, true
	case strings.HasPrefix(c, "MLDSA"):
		return PQ{Family: "ML-DSA", Set: matchSet(dsa, strings.TrimPrefix(c, "MLDSA"))}, true
	case strings.HasPrefix(c, "SLHDSA"):
		rest := strings.TrimPrefix(c, "SLHDSA")
		if m := slh.FindStringSubmatch(rest); m != nil {
			// FIPS 205 spells the variant in lower case: SLH-DSA-SHA2-128s.
			return PQ{Family: "SLH-DSA", Set: m[1] + "-" + m[2] + strings.ToLower(m[3])}, true
		}
		return PQ{Family: "SLH-DSA"}, true
	}
	return PQ{}, false
}

func matchSet(re *regexp.Regexp, s string) string {
	return re.FindString(s)
}

// Name is the canonical spelling: ML-KEM-768, ML-DSA-87, SLH-DSA-SHA2-128s, or
// the bare family when no parameter set was read.
func (p PQ) Name() string {
	if p.Set == "" {
		return p.Family
	}
	return p.Family + "-" + p.Set
}

// IdentityAlgorithm is the algorithm half of an asset's identity. It is
// NormalizeAlgorithm with one exception: a post-quantum name keeps its
// parameter set. NormalizeAlgorithm folds ML-KEM-768 into ML-KEM because the
// baseline table is keyed by family, and that is right for a risk lookup and
// wrong for identity: two parameter sets of one family are two assets, and
// merging them made a report grade whichever came first for both.
func IdentityAlgorithm(raw string) string {
	if pq, ok := ParsePQ(raw); ok && pq.Set != "" {
		return pq.Name()
	}
	return NormalizeAlgorithm(raw)
}
