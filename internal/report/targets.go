package report

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/TAIPANBOX/qryx/internal/graph"
	"github.com/TAIPANBOX/qryx/internal/model"
	"github.com/TAIPANBOX/qryx/internal/risk"
	"github.com/TAIPANBOX/qryx/internal/scan"
)

// pqVerdict is what one asset says about its column.
type pqVerdict int

const (
	pqYes pqVerdict = iota
	pqUnknown
	pqNo
)

// targetRow is what one target (a probed host:port, or a scanned file) showed.
type targetRow struct {
	kex, auth, other, weakKex []string
	kexV, authV               []pqVerdict
}

// Targets writes one row per target: the key exchange it agreed or offered and
// whether that is post-quantum, the authentication it presented (certificate or
// host key) and whether that is post-quantum, and every other risk seen there.
// The human table answers "which algorithms"; a probe run over many endpoints
// asks "which endpoint is still classical", and this is that view of the same
// graph.
//
// A column is "yes" only when everything in it is post-quantum: a classical
// key beside a post-quantum one is still what an attacker records or forges.
// It is "unknown" when nothing in it is classical but something could not be
// named, because no risk on an unnamed algorithm means nothing graded it, not
// that it is safe (invariant 21).
func Targets(w io.Writer, res *scan.Result) {
	nodes := graph.Build(res.Findings)
	rows := map[string]*targetRow{}
	get := func(t string) *targetRow {
		if t == "" {
			t = "(no location)"
		}
		if rows[t] == nil {
			rows[t] = &targetRow{}
		}
		return rows[t]
	}

	for _, n := range nodes {
		name := n.Asset.Algorithm
		if n.Asset.KeySize > 0 {
			name = fmt.Sprintf("%s-%d", name, n.Asset.KeySize)
		}
		class := n.Risk.Class
		if class == "" {
			class = model.RiskNone
		}
		for _, o := range n.Occurrences {
			r := get(o.Location.File)
			prim := o.Primitive
			if prim == "" {
				prim = n.Asset.Primitive
			}
			isAuth := n.Asset.Type == model.TypeCertificate || prim == model.PrimitiveSignature
			switch {
			case class != model.RiskNone && class != model.RiskQuantumVulnerable && class != model.RiskWeak:
				r.other = appendOnce(r.other, riskLabel(name, class))
			case class == model.RiskWeak && prim == model.PrimitiveKeyExch:
				// A weak group the server still offers beside the one it agreed
				// is a risk, not the agreed exchange; it fills the column only
				// when nothing else was seen (below).
				r.weakKex = appendOnce(r.weakKex, name)
				r.other = appendOnce(r.other, riskLabel(name, class))
			case prim == model.PrimitiveKeyExch:
				if !contains(r.kex, name) {
					r.kex = append(r.kex, name)
					r.kexV = append(r.kexV, verdict(class, name, isPQKeyExchange))
				}
			case isAuth:
				if name == "" {
					name = "X509"
				}
				if !contains(r.auth, name) {
					r.auth = append(r.auth, name)
					r.authV = append(r.authV, verdict(class, name, isPQSignature))
				}
				if class == model.RiskWeak {
					r.other = appendOnce(r.other, riskLabel(name, class))
				}
			case class == model.RiskWeak:
				r.other = appendOnce(r.other, riskLabel(name, class))
				// Anything else (the TLS or SSH protocol marker, a sound hash) says
				// nothing about either column and is not a risk: the target keeps
				// its row and nothing more.
			}
		}
	}

	fmt.Fprintf(w, "qryx targets: %s\n", res.Root)
	if len(rows) == 0 {
		fmt.Fprintln(w, "No targets with cryptographic assets.")
		return
	}

	targets := make([]string, 0, len(rows))
	for t := range rows {
		targets = append(targets, t)
	}
	sort.Strings(targets)

	var pqKex, pqAuth, unseen int
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "TARGET\tKEY EXCHANGE\tPQ\tAUTHENTICATION\tPQ\tOTHER RISKS")
	for _, t := range targets {
		r := rows[t]
		if len(r.kex) == 0 && len(r.weakKex) > 0 {
			for _, k := range r.weakKex {
				r.kex = append(r.kex, k)
				r.kexV = append(r.kexV, pqNo)
			}
		}
		kexPQ, authPQ := column(r.kexV), column(r.authV)
		if kexPQ == "yes" {
			pqKex++
		}
		if authPQ == "yes" {
			pqAuth++
		}
		if len(r.kex) == 0 {
			unseen++
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", t, dash(r.kex), kexPQ, dash(r.auth), authPQ, dash(r.other))
	}
	_ = tw.Flush()

	fmt.Fprintln(w)
	fmt.Fprintf(w, "%d targets: %d with post-quantum key exchange, %d with post-quantum authentication", len(targets), pqKex, pqAuth)
	if unseen > 0 {
		fmt.Fprintf(w, ", %d with no key exchange seen", unseen)
	}
	fmt.Fprintln(w)
}

// verdict rates one asset: any risk is classical, a recognised post-quantum
// name is post-quantum, and anything else is unknown.
func verdict(class model.RiskClass, name string, isPQ func(string) bool) pqVerdict {
	switch {
	case class != model.RiskNone:
		return pqNo
	case isPQ(name):
		return pqYes
	}
	return pqUnknown
}

// column folds a column's verdicts: the worst one wins.
func column(vs []pqVerdict) string {
	if len(vs) == 0 {
		return "-"
	}
	worst := pqYes
	for _, v := range vs {
		if v > worst {
			worst = v
		}
	}
	switch worst {
	case pqNo:
		return "no"
	case pqUnknown:
		return "unknown"
	}
	return "yes"
}

// isPQKeyExchange reports an ML-KEM, NTRU Prime or Kyber name, alone or inside
// a hybrid (X25519MLKEM768, mlkem768x25519-sha256, sntrup761x25519-sha512).
func isPQKeyExchange(name string) bool {
	c := risk.Compact(name)
	return strings.Contains(c, "MLKEM") || strings.Contains(c, "SNTRUP") || strings.Contains(c, "KYBER")
}

// isPQSignature reports a post-quantum signature name, alone or inside a
// composite: ML-DSA, SLH-DSA and their pre-standard names, and the stateful
// hash-based schemes CNSA 2.0 approves for firmware (LMS, HSS, XMSS).
func isPQSignature(name string) bool {
	c := risk.Compact(name)
	for _, fam := range []string{"MLDSA", "SLHDSA", "DILITHIUM", "SPHINCS", "FALCON", "FNDSA"} {
		if strings.Contains(c, fam) {
			return true
		}
	}
	for _, fam := range []string{"LMS", "HSS", "XMSS"} {
		if strings.HasPrefix(c, fam) {
			return true
		}
	}
	return false
}

// riskLabel names the risk beside the algorithm it is about, so "expired" is
// read as expired and not as one more algorithm name.
func riskLabel(name string, class model.RiskClass) string {
	return fmt.Sprintf("%s(%s)", name, class)
}

func dash(xs []string) string {
	if len(xs) == 0 {
		return "-"
	}
	s := append([]string(nil), xs...)
	sort.Strings(s)
	return strings.Join(s, ",")
}

func contains(xs []string, x string) bool {
	for _, have := range xs {
		if have == x {
			return true
		}
	}
	return false
}

func appendOnce(xs []string, x string) []string {
	if contains(xs, x) {
		return xs
	}
	return append(xs, x)
}
