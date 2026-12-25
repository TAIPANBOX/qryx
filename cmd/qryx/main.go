// Command qryx scans a target for cryptographic assets and reports risk.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/TAIPANBOX/qryx/internal/agentstack"
	"github.com/TAIPANBOX/qryx/internal/attest"
	"github.com/TAIPANBOX/qryx/internal/binscan"
	awscloud "github.com/TAIPANBOX/qryx/internal/cloud/aws"
	azurecloud "github.com/TAIPANBOX/qryx/internal/cloud/azure"
	gcpcloud "github.com/TAIPANBOX/qryx/internal/cloud/gcp"
	"github.com/TAIPANBOX/qryx/internal/exporter"
	"github.com/TAIPANBOX/qryx/internal/graph"
	"github.com/TAIPANBOX/qryx/internal/imagescan"
	"github.com/TAIPANBOX/qryx/internal/model"
	"github.com/TAIPANBOX/qryx/internal/policy"
	"github.com/TAIPANBOX/qryx/internal/probe"
	"github.com/TAIPANBOX/qryx/internal/remediate"
	"github.com/TAIPANBOX/qryx/internal/report"
	"github.com/TAIPANBOX/qryx/internal/risk"
	"github.com/TAIPANBOX/qryx/internal/scan"
	"github.com/TAIPANBOX/qryx/internal/scan/detectors"
	"github.com/TAIPANBOX/qryx/internal/store"
)

// version is overridden at build time via -ldflags.
var version = "dev"

func main() {
	os.Exit(exitStatus(run(os.Args[1:]), os.Stderr))
}

// exitStatus maps what run returned to the process exit status. A bare
// exitCode is silent; an error that wraps one is printed and keeps its status;
// any other error is printed and exits 1.
func exitStatus(err error, stderr io.Writer) int {
	if err == nil {
		return 0
	}
	if code, bare := err.(exitCode); bare {
		return int(code)
	}
	fmt.Fprintln(stderr, "qryx:", err)
	var code exitCode
	if errors.As(err, &code) {
		return int(code)
	}
	return 1
}

// exitSignerUnchecked is verify-evidence without --signer: nobody was named, so
// who signed was not checked. It is neither 0 (verified) nor 1 (the document or
// its signature is refused).
const exitSignerUnchecked exitCode = 4

// refusal is an error with a reason to print and an exit status of its own.
type refusal struct {
	code exitCode
	why  string
}

func (r refusal) Error() string { return r.why }
func (r refusal) Unwrap() error { return r.code }

// exitCode is a verdict rather than a failure: a gate that fired (--fail-on,
// --fail-on-new, a policy violation, a trend regression). main exits with it
// and prints nothing, exactly as the gate always behaved; returning it instead
// of calling os.Exit in place lets deferred work such as closing the event log
// run first, and lets the verdict be tested.
type exitCode int

func (e exitCode) Error() string { return fmt.Sprintf("exit status %d", int(e)) }

func run(args []string) error {
	return runWith(args, os.Stdout, os.Stderr)
}

// runWith is the whole command line, writing its report to stdout and its
// operator notes to stderr.
func runWith(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("qryx", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		format    = fs.String("format", "human", "output format: human|targets|cbom|html|cnsa|cnsa-html|migration|evidence|dashboard|ncsc|ncsc-html|ai-inventory")
		failOn    = fs.String("fail-on", "", "exit 2 if any finding is at or above this severity: low|medium|high|critical")
		failOnNew = fs.String("fail-on-new", "", "exit 2 if a NEW asset (vs --baseline) is at or above this severity")
		timeout   = fs.Duration("timeout", 5*time.Second, "per-endpoint connect timeout (tls, ssh)")
		save      = fs.String("save", "", "write the asset graph as a snapshot to this file")
		baseline  = fs.String("baseline", "", "compare the asset graph against this snapshot and report drift")
		region    = fs.String("region", "", "AWS region (aws)")
		profile   = fs.String("profile", "", "AWS shared-config profile (aws)")
		project   = fs.String("project", "", "GCP project ID (gcp)")
		location  = fs.String("location", gcpcloud.AllLocations, "GCP KMS location, or - for every location the caller can see (gcp)")
		vaultURL  = fs.String("vault-url", "", "Azure Key Vault URL, e.g. https://myvault.vault.azure.net/ (azure)")
		signer    = fs.String("signer", "", "pin the key fingerprint that must have signed, e.g. sha256:0123456789abcdef (verify-evidence); without it the signer is not checked: exit 4, never VERIFIED")
		ciMode    = fs.Bool("ci", false, "verify-evidence in CI: without --signer refuse before reading the document (exit 4), so a re-signed forgery cannot pass (other subcommands ignore it)")
		write     = fs.Bool("write", false, "apply fixes in place (fix); default prints a unified diff")
		minRSA    = fs.Int("min-rsa-bits", 3072, "raise RSA keys below this size when fixing (fix)")
		openPR    = fs.Bool("open-pr", false, "apply fixes and open a GitHub PR via git+gh (fix)")
		branch    = fs.String("branch", "", "branch name for --open-pr (default qryx/fix-<rule>-<timestamp>)")
		policyArg = fs.String("policy", "", "evaluate against a policy (builtin name e.g. cnsa, or a JSON file); exit 3 on violation")
		policyNew = fs.Bool("policy-new-only", false, "with --policy and --baseline, fail only on NEW violations vs the baseline")
		saveEvid  = fs.String("save-evidence", "", "append a compliance evidence record to this trail file (JSON Lines)")
		signKey   = fs.String("sign-key", "", "sign --format evidence with this PKCS#8 PEM key (ed25519, ECDSA P-256, or ML-DSA -- for ML-DSA, generate with: openssl genpkey -algorithm ML-DSA-44 -provparam ml-dsa.output_formats=seed-only)")
		failRegr  = fs.Bool("fail-on-regression", false, "with trend: exit 3 if the latest compliance score is below the previous (CI)")
		htmlOut   = fs.Bool("html", false, "with trend: render a self-contained HTML chart instead of a text table")
		eventsArg = fs.String("events", "", "append findings/drift/violations/signed-evidence as agent-event NDJSON to this file, for subjects with a real agent_id (agents source only; see agent-passport SPEC.md §6)")
		allowNoBL = fs.Bool("allow-missing-baseline", false, "treat a missing --baseline as a pass for the drift gates: the legitimate first run. Without it, --fail-on-new and --policy --policy-new-only are an error when the baseline is not there, rather than a gate that passes without comparing anything")
		withTests = fs.Bool("include-tests", false, "count crypto found in test code (_test.go, testdata/, conftest.py, ...) as part of the production inventory; by default it is reported on stderr and excluded from the graph, the verdict and every format")
	)
	fs.Usage = func() {
		fmt.Fprintf(stderr, "usage:\n  qryx scan [flags] <path>\n  qryx fix [--write] [--open-pr [--branch NAME]] [--min-rsa-bits N] <path>\n  qryx trend <evidence-trail.jsonl>\n  qryx verify-evidence [--ci] [--signer sha256:...] <evidence.json>\n  qryx tls [flags] <host:port>...\n  qryx ssh [flags] <host:port>...\n  qryx bin [flags] <file|dir>...\n  qryx image [flags] <image.tar>...\n  qryx aws [flags]\n  qryx gcp --project <id> [flags]\n  qryx azure --vault-url <url> [flags]\n  qryx agents [flags] <path>\n  qryx version\n\nflags:\n")
		fs.PrintDefaults()
	}

	if len(args) == 0 {
		fs.Usage()
		return fmt.Errorf("no command given")
	}
	cmd := args[0]

	// version prints the tag this binary was built from, and it is answered here,
	// before the flag set is parsed, because asking a tool what it is should not
	// depend on the rest of its command line being valid.
	//
	// It exists because the release assets are named WITHOUT a version, so that
	// releases/latest/download/<name> is a permanent address that it-rat.com and
	// anybody else can link to. That trade is only honest if the binary can say
	// which build it is: the version moves out of the filename, which anyone
	// between us and the reader can change, and into the bytes, which they
	// cannot. Until 2026-08-05 this binary could not say. `version` was stamped
	// by -ldflags and had no way out, and the README told people to run a command
	// that exited 1.
	if cmd == "version" {
		fmt.Fprintf(stdout, "qryx %s\n", version)
		return nil
	}

	if cmd != "scan" && cmd != "fix" && cmd != "trend" && cmd != "verify-evidence" && cmd != "tls" && cmd != "ssh" && cmd != "bin" && cmd != "image" && cmd != "aws" && cmd != "gcp" && cmd != "azure" && cmd != "agents" {
		fs.Usage()
		return fmt.Errorf("unknown command %q", cmd)
	}
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	// trend reads an evidence trail instead of scanning a target.
	if cmd == "trend" {
		if fs.NArg() != 1 {
			fs.Usage()
			return fmt.Errorf("trend requires exactly one evidence-trail file")
		}
		records, err := openTrail(fs.Arg(0)).History()
		if err != nil {
			return err
		}
		// Not naming the argument: a database trail's carries a password.
		if *failRegr && len(records) == 0 {
			return errors.New("trend --fail-on-regression: the trail is missing or holds no record, so nothing was compared")
		}
		if *htmlOut {
			if err := report.TrendHTML(stdout, records); err != nil {
				return err
			}
		} else {
			report.Trend(stdout, records)
		}
		if *failRegr && len(records) >= 2 &&
			records[len(records)-1].ScorePct < records[len(records)-2].ScorePct {
			return exitCode(3)
		}
		return nil
	}

	// verify-evidence checks a signed evidence document instead of scanning.
	if cmd == "verify-evidence" {
		if fs.NArg() != 1 {
			fs.Usage()
			return fmt.Errorf("verify-evidence requires exactly one evidence file")
		}
		if *ciMode && *signer == "" {
			return verifyEvidence(stdout, nil, "", true) // no file can change this answer
		}
		data, err := os.ReadFile(fs.Arg(0))
		if err != nil {
			return err
		}
		return verifyEvidence(stdout, data, *signer, *ciMode)
	}

	var (
		res *scan.Result
		err error
	)
	switch cmd {
	case "scan":
		if fs.NArg() != 1 {
			fs.Usage()
			return fmt.Errorf("scan requires exactly one path")
		}
		res, err = runScan(fs.Arg(0))
	case "fix":
		if fs.NArg() != 1 {
			fs.Usage()
			return fmt.Errorf("fix requires exactly one path")
		}
		res, err = runScan(fs.Arg(0))
	case "tls":
		if fs.NArg() == 0 {
			fs.Usage()
			return fmt.Errorf("tls requires at least one host:port target")
		}
		res, err = runTLS(stderr, fs.Args(), *timeout)
	case "ssh":
		if fs.NArg() == 0 {
			fs.Usage()
			return fmt.Errorf("ssh requires at least one host:port target")
		}
		res, err = runSSH(stderr, fs.Args(), *timeout)
	case "bin":
		if fs.NArg() == 0 {
			fs.Usage()
			return fmt.Errorf("bin requires at least one file or directory")
		}
		res, err = runBin(fs.Args())
	case "image":
		if fs.NArg() == 0 {
			fs.Usage()
			return fmt.Errorf("image requires at least one image tarball")
		}
		res, err = runImage(fs.Args())
	case "aws":
		res, err = runAWS(stderr, *region, *profile)
	case "gcp":
		if *project == "" {
			fs.Usage()
			return fmt.Errorf("gcp requires --project")
		}
		res, err = runGCP(stderr, *project, *location)
	case "azure":
		if *vaultURL == "" {
			fs.Usage()
			return fmt.Errorf("azure requires --vault-url")
		}
		res, err = runAzure(stderr, *vaultURL)
	case "agents":
		if fs.NArg() != 1 {
			fs.Usage()
			return fmt.Errorf("agents requires exactly one path")
		}
		res, err = runAgents(fs.Arg(0))
	}
	if err != nil {
		return err
	}

	if cmd == "fix" {
		return runFix(stdout, stderr, res, fixOptions{minRSABits: *minRSA, write: *write, openPR: *openPR, branch: *branch})
	}

	// Split test code out ONCE, here, before anything downstream reads
	// res.Findings: the --save snapshot, --events, the policy gate, the
	// compliance verdict and every --format then agree on what production
	// means, instead of each reporter deciding for itself. A baseline that
	// included fixtures would also make --fail-on-new fire on a new test, which
	// is not what a drift gate is for.
	//
	// Never silently: findings set aside are counted and named on stderr, so
	// nothing disappears without the operator being told where it went, and
	// stdout stays clean for the machine formats.
	if !*withTests {
		var setAside []model.Finding
		res.Findings, setAside = scan.PartitionTests(res.Findings)
		reportSetAside(stderr, setAside, res.Findings)
	}

	// Same principle, one step earlier: what the scan could not look at at all.
	reportUnexamined(stderr, res)

	// Opt-in agent-event emission: only ever fires for findings/nodes/
	// violations carrying a real agent_id, which today means the agents
	// source (internal/agentstack); every other source's Tags has no
	// agent concept, so events.EmitFindings et al. correctly emit nothing
	// for a code/tls/bin/image/cloud scan even with --events set.
	var events *exporter.Exporter
	if *eventsArg != "" {
		events, err = exporter.Open(*eventsArg)
		if err != nil {
			return fmt.Errorf("open events log: %w", err)
		}
		defer events.Close()
		if resumed := events.ResumedFrom(); resumed != "" {
			fmt.Fprintf(stderr, "qryx: resumed the event chain in %s from %s\n", *eventsArg, exporter.ChainPreview(resumed))
		} else {
			fmt.Fprintf(stderr, "qryx: starting a fresh event chain in %s\n", *eventsArg)
		}
		if err := events.EmitFindings(res.Findings); err != nil {
			return err
		}
	}

	if *save != "" {
		if err := openStore(*save).Save(store.Snap(res)); err != nil {
			return fmt.Errorf("save snapshot: %w", err)
		}
	}

	// Compute drift against the baseline, if one is given and exists.
	//
	// A baseline that is not there is not the same result as a baseline with no
	// drift against it, and until 2026-08-05 this could not tell them apart:
	// both produced an empty delta, --fail-on-new iterated nothing and passed,
	// and --policy --policy-new-only gated an empty node set and exited 0. A
	// typo in a CI path, a cache miss, or a first run on a new branch turned a
	// blocking gate into a green build, and the only thing that said so was the
	// warning below, which no CI system reads.
	//
	// So a missing baseline is now an error whenever a gate depends on the
	// comparison, and --allow-missing-baseline is how an operator says the first
	// run is genuinely the first run. Without a gate flag, --baseline only
	// reports drift and nothing fails open, so the warning is still the right
	// answer there.
	var delta store.Delta
	// ncscBase hands the same loaded baseline to the NCSC report, whose 2031
	// migrated count is measured from it and is explicitly not measured
	// without it.
	var ncscBase report.NCSCBaseline
	if *baseline != "" {
		base, err := openStore(*baseline).Load()
		switch {
		case errors.Is(err, store.ErrNotFound):
			if gate := driftGate(*failOnNew, *policyArg, *policyNew); gate != "" && !*allowNoBL {
				return fmt.Errorf("baseline %s not found, and %s gates on the comparison against it: pass --allow-missing-baseline if this is genuinely the first run", *baseline, gate)
			}
			fmt.Fprintf(stderr, "qryx: baseline %s not found; skipping drift\n", *baseline)
			ncscBase.NotFound = true
		case err != nil:
			return fmt.Errorf("load baseline: %w", err)
		default:
			delta = store.Diff(base, store.Snap(res))
			ncscBase.Snapshot = &base
		}
	}
	if events != nil && !delta.Empty() {
		if err := events.EmitDrift(delta.Added); err != nil {
			return err
		}
	}

	switch *format {
	case "human":
		report.Human(stdout, res)
		if *baseline != "" {
			report.Drift(stdout, delta)
		}
	case "targets":
		report.Targets(stdout, res)
	case "cbom":
		if err := report.CBOM(stdout, res, version); err != nil {
			return err
		}
	case "html":
		if err := report.HTML(stdout, res); err != nil {
			return err
		}
	case "cnsa":
		if err := report.CNSA(stdout, res); err != nil {
			return err
		}
	case "cnsa-html":
		if err := report.CNSAHTML(stdout, res); err != nil {
			return err
		}
	case "migration":
		if err := report.Migration(stdout, res); err != nil {
			return err
		}
	case "evidence":
		var signer *attest.Signer
		if *signKey != "" {
			signer, err = attest.LoadSigner(*signKey)
			if err != nil {
				return fmt.Errorf("load sign key: %w", err)
			}
		}
		sig, err := report.Evidence(stdout, res, version, signer)
		if err != nil {
			return err
		}
		if events != nil && sig != nil {
			if err := events.EmitEvidenceSigned(res.Findings, sig.Alg, attest.Fingerprint(*sig)); err != nil {
				return err
			}
		}
	case "ai-inventory":
		// The AI-usage findings are excluded from cbom, cnsa and ncsc, each
		// correctly: those are cryptographic documents and an inventory fact
		// riding in one would be mislabelled. This is the format that carries
		// them, and the only machine-readable one that does.
		if err := report.AIInventory(stdout, res, version); err != nil {
			return err
		}
	case "dashboard":
		if err := report.Dashboard(stdout, res, version); err != nil {
			return err
		}
	case "ncsc":
		if err := report.NCSC(stdout, res, ncscBase); err != nil {
			return err
		}
	case "ncsc-html":
		if err := report.NCSCHTML(stdout, res, ncscBase); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown format %q", *format)
	}

	if *saveEvid != "" {
		att, err := report.Attest(res, version)
		if err != nil {
			return err
		}
		rec := store.EvidenceRecord{
			CreatedAt:    time.Now().UTC(),
			Root:         res.Root,
			Version:      version,
			ScorePct:     att.ScorePct,
			Compliant:    att.Compliant,
			NonCompliant: att.NonCompliant,
			Issues:       att.Issues,
			NotAssessed:  att.NotAssessed,
			Total:        att.Total,
			Digest:       att.Digest,
		}
		if err := openTrail(*saveEvid).Append(rec); err != nil {
			return fmt.Errorf("save evidence: %w", err)
		}
	}

	if *policyArg != "" {
		pol, err := policy.Load(*policyArg)
		if err != nil {
			return err
		}
		nodes := graph.Build(res.Findings)
		label := policyName(*policyArg, pol)
		if *policyNew {
			if *baseline == "" {
				return fmt.Errorf("--policy-new-only requires --baseline")
			}
			// delta.Added is empty when nothing changed since the baseline, so
			// only genuinely new assets are gated. A baseline that could not be
			// loaded produces the same empty set and is refused above, unless
			// --allow-missing-baseline said the first run is the first run.
			nodes = delta.Added
			label += " (new vs baseline)"
		}
		violations := policy.Evaluate(pol, nodes)
		report.Violations(stderr, label, violations)
		if events != nil {
			// Before the exit status below, so the violations are in the
			// log whatever the verdict.
			if err := events.EmitViolations(violations); err != nil {
				return err
			}
		}
		if len(violations) > 0 {
			return exitCode(3)
		}
	}

	if *failOn != "" {
		threshold, ok := parseSeverity(*failOn)
		if !ok {
			return fmt.Errorf("invalid --fail-on value %q", *failOn)
		}
		for _, f := range res.Findings {
			if f.Risk.Severity >= threshold && f.Risk.Class != model.RiskNone {
				return exitCode(2)
			}
		}
	}
	if *failOnNew != "" {
		threshold, ok := parseSeverity(*failOnNew)
		if !ok {
			return fmt.Errorf("invalid --fail-on-new value %q", *failOnNew)
		}
		for _, n := range delta.Added {
			if n.Risk.Severity >= threshold && n.Risk.Class != model.RiskNone {
				return exitCode(2)
			}
		}
	}
	return nil
}

type fixOptions struct {
	minRSABits int
	write      bool
	openPR     bool
	branch     string
}

// runFix derives safe source patches from a scan. By default it prints unified
// diffs; --write applies them in place; --open-pr applies them and opens a
// GitHub PR via git+gh.
func runFix(stdout, stderr io.Writer, res *scan.Result, opts fixOptions) error {
	if opts.minRSABits < 2048 {
		return fmt.Errorf("--min-rsa-bits must be >= 2048")
	}
	patches, err := remediate.Plan(res, opts.minRSABits)
	if err != nil {
		return err
	}
	if len(patches) == 0 {
		fmt.Fprintln(stderr, "qryx: no safe automatic fixes found")
		return nil
	}

	// --open-pr writes via OpenPR (on a fresh branch, after a clean-tree check),
	// so it must not pre-write here.
	if opts.openPR {
		url, err := remediate.OpenPR(res.Root, patches, remediate.PROptions{Branch: opts.branch}, remediate.GitCLI{})
		if err != nil {
			return err
		}
		fmt.Fprintf(stderr, "qryx: changed %d file(s); opened PR %s\n", len(patches), url)
		return nil
	}

	if !opts.write {
		for _, p := range patches {
			fmt.Fprint(stdout, p.Diff)
		}
		fmt.Fprintf(stderr, "qryx: would change %d file(s)\n", len(patches))
		return nil
	}
	for _, p := range patches {
		if err := os.WriteFile(filepath.Join(res.Root, p.File), []byte(p.NewContent), 0o600); err != nil {
			return fmt.Errorf("write %s: %w", p.File, err)
		}
		fmt.Fprintf(stderr, "fixed %s (%s)\n", p.File, p.Rule)
	}
	fmt.Fprintf(stderr, "qryx: changed %d file(s)\n", len(patches))
	return nil
}

// runBin scans each path for ELF binaries and aggregates their crypto findings.
func runBin(paths []string) (*scan.Result, error) {
	findings, err := binscan.Scan(paths)
	if err != nil {
		return nil, err
	}
	res := &scan.Result{Root: "bin://" + strings.Join(paths, ","), FilesWalked: len(paths)}
	res.Findings = risk.Apply(findings)
	return res, nil
}

// openStore selects a snapshot backend by target: a postgres:// or postgresql://
// URL uses Postgres, anything else is treated as a JSON file path.
// reportSetAside tells the operator, on stderr, what was excluded as test code
// and how much of it exists nowhere else.
//
// The "only in test code" count is the one that changes a decision: an asset
// that also appears in production is still on the migration list and merely had
// its occurrence count corrected, whereas one that exists ONLY in fixtures was
// never production crypto debt at all and would have been inflating the number
// an operator is trying to drive to zero.
//
// Identity comes from graph.AssetKey, never a locally invented key: that
// identity deliberately includes risk class, and a hand-rolled one that omitted
// it would fold two distinct assets into one and undercount.
func reportSetAside(w io.Writer, setAside, production []model.Finding) {
	if len(setAside) == 0 {
		return
	}
	inProduction := map[string]bool{}
	for _, n := range graph.Build(production) {
		inProduction[graph.AssetKey(n.Asset, n.Risk.Class)] = true
	}
	onlyTest := 0
	for _, n := range graph.Build(setAside) {
		if !inProduction[graph.AssetKey(n.Asset, n.Risk.Class)] {
			onlyTest++
		}
	}
	fmt.Fprintf(w, "qryx: %d finding(s) in test code excluded from the production inventory", len(setAside))
	if onlyTest > 0 {
		fmt.Fprintf(w, "; %d asset(s) exist only there", onlyTest)
	}
	fmt.Fprintln(w, ". Pass --include-tests to count them.")
}

// reportUnexamined tells the operator, on stderr, how much of the target the
// scan could not look at: entries it could not read, files past the size cap,
// files a detector could not parse.
//
// It is the same rule as the test-code line above it. A file qryx could not
// open produces no findings, and so does a file with no cryptography in it: on
// stdout the two results are identical. This line is the only thing that makes
// a scan which walked files and examined none look different from a clean one,
// which matters most where nobody is reading, in CI.
//
// Silent on a scan that read everything: a counter that prints zeros teaches
// the reader to skip the line that will one day be non-zero.
func reportUnexamined(w io.Writer, res *scan.Result) {
	total := res.Unreadable + res.Oversize + res.Unparsed
	if total == 0 {
		return
	}
	var parts []string
	if res.Unreadable > 0 {
		parts = append(parts, fmt.Sprintf("%d unreadable", res.Unreadable))
	}
	if res.Oversize > 0 {
		parts = append(parts, fmt.Sprintf("%d over the %d-byte size cap", res.Oversize, int64(scan.MaxFileSize)))
	}
	if res.Unparsed > 0 {
		parts = append(parts, fmt.Sprintf("%d unparsable", res.Unparsed))
	}
	fmt.Fprintf(w, "qryx: %d file(s) were not examined: %s. This scan says nothing about them.\n",
		total, strings.Join(parts, ", "))
}

func openStore(target string) store.Store {
	if strings.HasPrefix(target, "postgres://") || strings.HasPrefix(target, "postgresql://") {
		return store.PostgresStore{ConnString: target}
	}
	return store.JSONStore{Path: target}
}

// openTrail selects an evidence-trail backend by target: a postgres:// URL uses
// Postgres, anything else is a JSON Lines file path.
func openTrail(target string) store.Trail {
	if strings.HasPrefix(target, "postgres://") || strings.HasPrefix(target, "postgresql://") {
		return store.PostgresTrail{ConnString: target}
	}
	return store.JSONLTrail{Path: target}
}

func runScan(root string) (*scan.Result, error) {
	return scan.New(detectors.Default()...).Scan(root)
}

// The cloud connectors' entry points, as variables so the CLI's handling of
// what they return (the root it names, the partial-inventory line, an error)
// can be tested without an account.
var (
	awsScan   = awscloud.Scan
	azureScan = azurecloud.Scan
	gcpScan   = gcpcloud.Scan
)

// runAWS inventories KMS keys and ACM certificates in an AWS account.
func runAWS(stderr io.Writer, region, profile string) (*scan.Result, error) {
	findings, skipped, err := awsScan(context.Background(), region, profile)
	if err != nil {
		return nil, err
	}
	reportPartialInventory(stderr, "aws", skipped)
	root := "aws://" + region
	if region == "" {
		root = "aws://default"
	}
	res := &scan.Result{Root: root, FilesWalked: 1}
	res.Findings = risk.Apply(findings)
	return res, nil
}

// runAzure inventories keys in an Azure Key Vault.
func runAzure(stderr io.Writer, vaultURL string) (*scan.Result, error) {
	findings, skipped, err := azureScan(context.Background(), vaultURL)
	if err != nil {
		return nil, err
	}
	reportPartialInventory(stderr, "azure", skipped)
	res := &scan.Result{Root: "azure://" + vaultURL, FilesWalked: 1}
	res.Findings = risk.Apply(findings)
	return res, nil
}

// runGCP inventories Cloud KMS key versions in a GCP project/location.
func runGCP(stderr io.Writer, project, location string) (*scan.Result, error) {
	findings, skipped, err := gcpScan(context.Background(), project, location)
	if err != nil {
		return nil, err
	}
	reportPartialInventory(stderr, "gcp", skipped)
	res := &scan.Result{Root: fmt.Sprintf("gcp://%s/%s", project, location), FilesWalked: 1}
	res.Findings = risk.Apply(findings)
	return res, nil
}

// maxNamedSkips caps how many unreadable resources are named on the line
// below. The count is always exact; the list is a sample, because a vault with
// four hundred forbidden keys should say so in a sentence rather than in four
// hundred lines nobody reads to the end of.
const maxNamedSkips = 3

// reportPartialInventory tells the operator, on stderr, which cloud resources
// the connector could not read.
//
// It is the same rule as reportUnexamined above it, one source further out. A
// KMS key a policy would not let qryx describe produces no finding, and so
// does an account with no such key: on stdout the two results are identical.
// The connectors used to end the whole inventory on the first such error,
// which at least failed loudly; skipping the resource is better behaviour and
// a worse silence, because now nine keys out of ten come back looking like all
// of them. This line is what keeps that from reading as a clean inventory.
//
// Silent when nothing was skipped, for the same reason as the other one: a
// counter that prints zeros teaches the reader to skip the line that will one
// day be non-zero.
func reportPartialInventory(w io.Writer, source string, skipped []string) {
	if len(skipped) == 0 {
		return
	}
	named := skipped
	if len(named) > maxNamedSkips {
		named = named[:maxNamedSkips]
	}
	fmt.Fprintf(w, "qryx: %s: %d resource(s) could not be read and are missing from this inventory: %s",
		source, len(skipped), strings.Join(named, "; "))
	if rest := len(skipped) - len(named); rest > 0 {
		fmt.Fprintf(w, "; and %d more", rest)
	}
	fmt.Fprintln(w, ". This inventory is partial, not a clean one.")
}

// runAgents inventories the cryptography of AI-agent infrastructure: Agent
// Passport attestation methods and agent-event NDJSON hash-chain integrity, so
// the agent-governance stack's own trust surface lands in the same asset graph
// as everything else. path is a directory (walked recursively), a glob
// pattern, or a single file.
func runAgents(path string) (*scan.Result, error) {
	findings, err := agentstack.Scan(path)
	if err != nil {
		return nil, err
	}
	res := &scan.Result{Root: "agents://" + path, FilesWalked: 1}
	res.Findings = risk.Apply(findings)
	return res, nil
}

// runImage extracts each container image tarball and scans its layers.
func runImage(tars []string) (*scan.Result, error) {
	findings, err := imagescan.Scan(tars)
	if err != nil {
		return nil, err
	}
	res := &scan.Result{Root: "image://" + strings.Join(tars, ","), FilesWalked: len(tars)}
	res.Findings = risk.Apply(findings)
	return res, nil
}

// runTLS probes each target endpoint and aggregates the findings into a single
// Result. A failed dial to one target is reported to stderr but does not abort
// the others.
func runTLS(stderr io.Writer, targets []string, timeout time.Duration) (*scan.Result, error) {
	res := &scan.Result{Root: "tls://" + strings.Join(targets, ",")}
	for _, t := range targets {
		findings, err := probe.Endpoint(t, timeout)
		if err != nil {
			fmt.Fprintf(stderr, "qryx: %s: %v\n", t, err)
			continue
		}
		res.FilesWalked++
		res.Findings = append(res.Findings, findings...)
	}
	res.Findings = risk.Apply(res.Findings)
	return res, nil
}

// runSSH reads what each target SSH server announces before authentication
// (its identification and KEXINIT) and aggregates the findings into a single
// Result. A failed dial to one target is reported to stderr but does not abort
// the others.
func runSSH(stderr io.Writer, targets []string, timeout time.Duration) (*scan.Result, error) {
	res := &scan.Result{Root: "ssh://" + strings.Join(targets, ",")}
	for _, t := range targets {
		findings, err := probe.SSHEndpoint(t, timeout, version)
		if err != nil {
			fmt.Fprintf(stderr, "qryx: %s: %v\n", t, err)
			continue
		}
		res.FilesWalked++
		res.Findings = append(res.Findings, findings...)
	}
	res.Findings = risk.Apply(res.Findings)
	return res, nil
}

// driftGate names the flag whose verdict is read out of the baseline
// comparison, or "" when nothing is gated on it. Only these two ever consume
// delta.Added, so only these two can pass by comparing against a baseline that
// was never loaded; --baseline on its own merely reports drift.
func driftGate(failOnNew, policyArg string, policyNewOnly bool) string {
	switch {
	case failOnNew != "":
		return "--fail-on-new"
	case policyArg != "" && policyNewOnly:
		return "--policy with --policy-new-only"
	}
	return ""
}

// policyName is the label shown in the violations report: the policy's own name
// when set, otherwise the file/builtin argument.
func policyName(arg string, p policy.Policy) string {
	if p.Name != "" {
		return p.Name
	}
	return arg
}

func parseSeverity(s string) (model.Severity, bool) {
	switch s {
	case "low":
		return model.SeverityLow, true
	case "medium":
		return model.SeverityMedium, true
	case "high":
		return model.SeverityHigh, true
	case "critical":
		return model.SeverityCritical, true
	default:
		return model.SeverityNone, false
	}
}

// verifyEvidence is the verify-evidence subcommand's body. Consistency is all
// an unpinned check establishes: the key travels inside the document, so a
// forger who rewrote it and signed again with their own key produces a
// document that passes. A pin (--signer) is what makes the check answer WHO
// signed. In CI mode (--ci) an unpinned check is refused before any verdict is
// printed, because a CI step that cannot fail on a forgery is not a check.
// Outside CI mode an unpinned check still runs, is reported as not verified,
// and never prints VERIFIED. Both unpinned forms end in exitSignerUnchecked,
// because a caller that reads only the status reads 0 as verified.
func verifyEvidence(out io.Writer, data []byte, pin string, ci bool) error {
	if ci && pin == "" {
		return refusal{exitSignerUnchecked, "verify-evidence --ci: no signer pinned, so nothing was verified; " +
			"pass --signer sha256:... with the key you expect the document to be signed by"}
	}
	alg, fp, err := report.VerifyEvidence(data, pin)
	if err != nil {
		return fmt.Errorf("verify-evidence: %w", err)
	}
	if pin == "" {
		fmt.Fprintf(out,
			"evidence: not verified: no signer pinned. The signature matches the key inside the document "+
				"(%s, key %s), which shows the document is consistent, not who signed it. "+
				"Re-run with --signer %s once you have confirmed that key is the one you expect.\n",
			alg, fp, fp)
		return exitSignerUnchecked
	}
	fmt.Fprintf(out, "evidence: VERIFIED (%s, signed by the expected key %s)\n", alg, fp)
	return nil
}
