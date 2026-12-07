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

// targetRow is what one target (a probed host:port, or a scanned file) showed.
type targetRow struct {
	kex, auth, other []string
	kexPQ, authPQ    bool
}

// Targets writes one row per target: the key exchange it agreed or offered and
// whether that is post-quantum, the authentication it presented (certificate or
// host key) and whether that is post-quantum, and every other risk seen there.
// The human table answers "which algorithms"; a probe run over many endpoints
// asks "which endpoint is still classical", and this is that view of the same
// graph.
func Targets(w io.Writer, res *scan.Result) {
	nodes := graph.Build(res.Findings)
	rows := map[string]*targetRow{}
	get := func(t string) *targetRow {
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
			switch {
			case class != model.RiskNone && class != model.RiskQuantumVulnerable && class != model.RiskWeak,
				class == model.RiskWeak && prim == model.PrimitiveKeyExch:
				r.other = appendOnce(r.other, name)
			case prim == model.PrimitiveKeyExch:
				r.kex = appendOnce(r.kex, name)
				// The probe that saw a key exchange sets its verdict (invariant
				// 21): no risk on a key exchange means a post-quantum one.
				if class == model.RiskNone {
					r.kexPQ = true
				}
			case n.Asset.Type == model.TypeCertificate || prim == model.PrimitiveSignature:
				r.auth = appendOnce(r.auth, name)
				if class == model.RiskWeak {
					r.other = appendOnce(r.other, name)
				}
			case class == model.RiskWeak:
				r.other = appendOnce(r.other, name)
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
		// Authentication is post-quantum only when everything presented is: a
		// classical key beside a post-quantum one is still forgeable.
		r.authPQ = len(r.auth) > 0
		for _, a := range r.auth {
			if !isPQSignature(a) {
				r.authPQ = false
			}
		}
		kexPQ, authPQ := yesNo(r.kexPQ, len(r.kex)), yesNo(r.authPQ, len(r.auth))
		if r.kexPQ {
			pqKex++
		}
		if r.authPQ {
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

// isPQSignature reports an ML-DSA or SLH-DSA name, alone or inside a composite.
func isPQSignature(name string) bool {
	c := risk.Compact(name)
	return strings.Contains(c, "MLDSA") || strings.Contains(c, "SLHDSA")
}

func yesNo(v bool, n int) string {
	switch {
	case n == 0:
		return "-"
	case v:
		return "yes"
	}
	return "no"
}

func dash(xs []string) string {
	if len(xs) == 0 {
		return "-"
	}
	s := append([]string(nil), xs...)
	sort.Strings(s)
	return strings.Join(s, ",")
}

func appendOnce(xs []string, x string) []string {
	for _, have := range xs {
		if have == x {
			return xs
		}
	}
	return append(xs, x)
}
