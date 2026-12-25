// Package agentstack is a connector that inventories the cryptography of
// AI-agent infrastructure itself: the trust surface of the agent-governance
// stack, not just the systems it governs. It reads Agent Passport identity
// documents and agent-event NDJSON streams (see
// https://github.com/TAIPANBOX/agent-passport, SPEC.md §4 and §6) and turns
// them into two kinds of finding, strictly on the crypto-hygiene axis:
//
//   - Attestation crypto: what cryptographic binding, if any, the agent's
//     passport DECLARES as backing its identity (attestation.method). qryx
//     does not verify the declaration: no certificate, SVID or enclave key
//     is read, so every finding text says "declares" and "not verified".
//   - Event-stream integrity: whether the agent-event NDJSON streams a
//     product emits are hash-chained (tamper-evident) or not. A cheap
//     structural pass (every event carries a well-formed, non-repeated
//     sha256 prev_hash) gates a cryptographic one: agent-stack-go's
//     event.VerifyChain recomputes the RFC 8785 (JCS) canonical hash SPEC.md
//     6.5 actually defines prev_hash to be. See eventStreamFindings.
//
// Identity and privilege (who an agent is, what it can do, whether its
// privilege is excessive) are Idryx's job; this package does not duplicate
// that. It only asks: is there crypto here, and is it sound?
//
// A passport document and an agent-event stream are distinguished by content
// (the "schema" field), not file extension or location, so a directory mixing
// both is handled correctly. Malformed files and malformed lines within an
// otherwise-recognized stream are counted, logged, and skipped: never fatal.
//
// This increment does not probe agent endpoints: nothing in a Passport
// document names a network address today. Once passports (or a future SPEC
// revision) carry an endpoint, a --probe extension that dials the workload
// behind an mtls-cert/spiffe-svid attestation is the natural next step,
// mirroring how internal/probe already inspects live TLS posture.
package agentstack

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/TAIPANBOX/agent-stack-go/v2/event"
	sharedpassport "github.com/TAIPANBOX/agent-stack-go/v2/passport"
	"github.com/TAIPANBOX/qryx/internal/model"
)

const (
	passportSchema    = "taipanbox.dev/agent-passport/v0.1" // #nosec G101 -- schema identifier string ("Passport" substring), not a credential
	passportSchemaV10 = "taipanbox.dev/agent-passport/v1.0" // #nosec G101 -- schema identifier string, not a credential
	eventSchema       = "taipanbox.dev/agent-event/v0.1"
	eventSchemaV02    = "taipanbox.dev/agent-event/v0.2"
	eventSchemaV10    = "taipanbox.dev/agent-event/v1.0"
	eventSchemaV03    = "taipanbox.dev/agent-event/v0.3" // claimed subjects only

	// claimedPrefix marks a subject a process claimed about itself (SPEC.md
	// §3.3). This connector has no meaning for such a subject, so it takes no
	// identity from it, whatever version stamped it (SPEC.md §6.4.1).
	claimedPrefix = "claimed:"
)

// passport is the subset of the Agent Passport document (SPEC.md §4) this
// connector needs: the agent identity for evidence text, the owner for the
// shared owner-mapping mechanism, and the attestation method that drives the
// crypto-hygiene judgment.
type passport struct {
	Schema      string `json:"schema"`
	ID          string `json:"id"`
	Owner       string `json:"owner"`
	Attestation struct {
		Method string `json:"method"`
		Detail string `json:"detail"`
	} `json:"attestation"`
}

// agentEvent is the subset of the agent-event envelope (SPEC.md §6) this
// connector needs: whether the event carries a tamper-evidence link.
type agentEvent struct {
	Schema   string `json:"schema"`
	AgentID  string `json:"agent_id"`
	PrevHash string `json:"prev_hash"`
}

// Scan reads every file under path, which may be a single file, a directory
// (walked recursively), or a glob pattern, and returns crypto findings for
// each Agent Passport document and agent-event NDJSON stream it recognizes.
// Files that are neither are logged and skipped; malformed passports/event
// lines within a recognized file are counted, logged, and skipped. No input
// ever makes Scan return an error on its own account: only a filesystem
// failure (e.g. path does not exist) does.
func Scan(path string) ([]model.Finding, error) {
	files, err := listFiles(path)
	if err != nil {
		return nil, err
	}
	var out []model.Finding
	for _, f := range files {
		content, err := os.ReadFile(f) // #nosec G304 -- operator-supplied scan path or a file discovered under it
		if err != nil {
			fmt.Fprintf(os.Stderr, "qryx: agentstack: %s: %v\n", f, err)
			continue
		}
		out = append(out, scanFile(f, content)...)
	}
	return out, nil
}

// listFiles resolves path to a flat list of regular files: a glob pattern
// expands (directories among the matches are walked), a directory is walked
// recursively, and a plain file is returned as-is.
func listFiles(path string) ([]string, error) {
	if strings.ContainsAny(path, "*?[") {
		matches, err := filepath.Glob(path)
		if err != nil {
			return nil, err
		}
		var out []string
		for _, m := range matches {
			info, err := os.Stat(m)
			if err != nil {
				continue
			}
			if info.IsDir() {
				sub, err := walkDir(m)
				if err != nil {
					continue
				}
				out = append(out, sub...)
				continue
			}
			out = append(out, m)
		}
		return out, nil
	}

	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return walkDir(path)
	}
	return []string{path}, nil
}

func walkDir(root string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		out = append(out, p)
		return nil
	})
	return out, err
}

// scanFile classifies one file by content and maps it to findings. A passport
// is exactly one JSON document for the whole file; anything else is tried as
// an NDJSON agent-event stream (one JSON object per line). A file that is
// neither is logged and skipped.
func scanFile(path string, content []byte) []model.Finding {
	trimmed := bytes.TrimSpace(content)
	if len(trimmed) == 0 {
		return nil
	}

	var p passport
	if err := json.Unmarshal(trimmed, &p); err == nil {
		// A passport is an established identity; agent_id comes out of it.
		if (p.Schema == passportSchema || p.Schema == passportSchemaV10) && claimsSubject(trimmed, "id") {
			fmt.Fprintf(os.Stderr, "qryx: agentstack: %s: refused: the passport id is a claimed: subject\n", path)
			return nil
		}
		switch p.Schema {
		case passportSchema:
			return passportFindings(path, p)
		case passportSchemaV10:
			// v1.0 closes the document's top level (SPEC.md §6.4.1);
			// agent-stack-go holds that rule.
			if _, err := sharedpassport.Parse(trimmed); err != nil {
				fmt.Fprintf(os.Stderr, "qryx: agentstack: %s: skipped: %v\n", path, err)
				return nil
			}
			return passportFindings(path, p)
		}
	}

	events, malformed, claimed, other := parseEvents(trimmed)
	if claimed > 0 {
		fmt.Fprintf(os.Stderr, "qryx: agentstack: %s: refused %d event(s) with a claimed: subject\n", path, claimed)
	}
	if other > 0 {
		fmt.Fprintf(os.Stderr, "qryx: agentstack: %s: skipped %d event line(s) of a version this does not read\n", path, other)
	}
	if len(events) > 0 {
		if malformed > 0 {
			fmt.Fprintf(os.Stderr, "qryx: agentstack: %s: skipped %d malformed event line(s)\n", path, malformed)
		}
		return countRefusals(eventStreamFindings(path, events, trimmed), path, claimed)
	}

	fmt.Fprintf(os.Stderr, "qryx: agentstack: %s: not a recognized passport or event stream, skipping\n", path)
	return nil
}

// parseEvents reads content as NDJSON, one agent-event object per line. v0.1,
// v0.2 and v1.0 are accepted, as SPEC.md §6.4.1 requires: they differ in the
// source field and in the forms agent_id may take, and the fields agentEvent
// reads are the same in all three.
//
// An event with a claimed: subject is refused as an identity and counted, and
// stays among events: the hash chain is a property of the file, judged over
// every line, and dropping its links would report an honest stream as
// unchained. That includes v0.3, the version stamped only on such a subject.
// Lines of any other version are counted in other, unparsable ones in
// malformed; neither aborts the stream.
func parseEvents(content []byte) (events []agentEvent, malformed, claimed, other int) {
	sc := bufio.NewScanner(bytes.NewReader(content))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var e agentEvent
		if err := json.Unmarshal(line, &e); err != nil {
			malformed++
			continue
		}
		read := e.Schema == eventSchema || e.Schema == eventSchemaV02 || e.Schema == eventSchemaV10
		switch {
		case (read || e.Schema == eventSchemaV03) && claimsSubject(line, "agent_id"):
			claimed++
		case !read:
			other++
			continue
		}
		events = append(events, e)
	}
	return events, malformed, claimed, other
}

// claimsSubject reports whether any member of the object named name, in any
// letter case and however often it is repeated, holds a claimed: subject. A
// decoder keeps one spelling of a repeated member; another reader may keep the
// other.
func claimsSubject(object []byte, name string) bool {
	dec := json.NewDecoder(bytes.NewReader(object))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return false
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return false
		}
		var value any
		if err := dec.Decode(&value); err != nil {
			return false
		}
		k, _ := key.(string)
		v, _ := value.(string)
		if strings.EqualFold(k, name) && strings.HasPrefix(strings.ToLower(strings.TrimSpace(v)), claimedPrefix) {
			return true
		}
	}
	return false
}

// countRefusals states on each stream finding how many claimed: subjects were
// refused. The tag is what reaches the signed evidence document, which keeps a
// finding's tags and not its text; it is keyed by file, because assets of one
// algorithm merge their tags.
func countRefusals(findings []model.Finding, path string, claimed int) []model.Finding {
	if claimed == 0 {
		return findings
	}
	for i := range findings {
		findings[i].Evidence += fmt.Sprintf("; %d event(s) carry a claimed: subject, refused as identities (SPEC.md §6.4.1)", claimed)
		findings[i].Tags = map[string]string{"qryx.claimed_subjects_refused:" + path: strconv.Itoa(claimed)}
	}
	return findings
}

// passportFindings maps one passport's DECLARED attestation method to the
// crypto asset it would imply. The method is the passport's own string and is
// never checked here, so each Evidence text says it is declared and not
// verified. mtls-cert/spiffe-svid inventory an x509-based identity binding
// with an unknown algorithm (the document alone can't say more); enclave-key
// declares a hardware-backed key, the safe end of the spectrum if the
// declaration holds; oidc declares token-based identity with no key material
// visible; none/absent is a misconfig: the identity declares no cryptographic
// attestation at all.
func passportFindings(path string, p passport) []model.Finding {
	loc := model.Location{File: path}
	tags := findingTags(p)

	switch p.Attestation.Method {
	case "mtls-cert", "spiffe-svid":
		return []model.Finding{{
			Asset:    model.Asset{Type: model.TypeCertificate, Algorithm: "X509", Primitive: model.PrimitiveUnknown},
			Location: loc,
			Evidence: fmt.Sprintf("agent %s declares attestation method %s (%s); the declaration is not verified", p.ID, p.Attestation.Method, p.Attestation.Detail),
			Source:   "agentstack",
			Tags:     tags,
		}}
	case "enclave-key":
		return []model.Finding{{
			Asset:    model.Asset{Type: model.TypeKey, Algorithm: "enclave-key", Primitive: model.PrimitiveUnknown},
			Location: loc,
			Evidence: fmt.Sprintf("agent %s declares a hardware enclave key attestation (%s); not verified", p.ID, p.Attestation.Detail),
			Source:   "agentstack",
			Risk:     model.Risk{Class: model.RiskNone, Severity: model.SeverityNone, Reason: "declared hardware-backed enclave key attestation, not verified"},
			Tags:     tags,
		}}
	case "oidc":
		return []model.Finding{{
			Asset:    model.Asset{Type: model.TypeProtocol, Algorithm: "OIDC", Primitive: model.PrimitiveUnknown},
			Location: loc,
			Evidence: fmt.Sprintf("agent %s declares an OIDC token attestation (%s); not verified; no key material visible in the passport", p.ID, p.Attestation.Detail),
			Source:   "agentstack",
			Tags:     tags,
		}}
	default: // "none" or absent
		return []model.Finding{{
			Asset:    model.Asset{Type: model.TypeProtocol, Algorithm: "no-attestation", Primitive: model.PrimitiveUnknown},
			Location: loc,
			Evidence: fmt.Sprintf("agent %s declares no attestation method", p.ID),
			Source:   "agentstack",
			Risk:     model.Risk{Class: model.RiskMisconfig, Severity: model.SeverityMedium, Reason: "agent identity has no cryptographic attestation"},
			Tags:     tags,
		}}
	}
}

// findingTags builds a passport finding's Tags: always "agent_id" (p.ID --
// a passport document's id is schema-required, so this is never empty for
// a recognized passport), plus "owner" when set, in the shape the shared
// owner-mapping mechanism expects (report.ownerHint checks Owner/owner/
// team/Team/service/Service), mirroring how the cloud connectors map
// owners via tags/labels. "agent_id" is package exporter's only source of
// a real subject to emit a passport finding as an agent-event for (see
// exporter.agentIDFromTags) -- it is not overloaded onto Source or
// Evidence, both of which stay human-readable text, not a stable key.
func findingTags(p passport) map[string]string {
	tags := map[string]string{"agent_id": p.ID}
	if p.Owner != "" {
		tags["owner"] = p.Owner
	}
	return tags
}

// eventStreamFindings judges one NDJSON stream's tamper-evidence in two
// passes.
//
// Pass 1, cheap and structural: classifies every event as a HEAD (no
// prev_hash at all -- agent-passport SPEC.md §6.5 keeps the field optional
// precisely so a chain can legitimately restart: line one is the expected
// head, and a later head is a legal restart, e.g. a rotated log segment or a
// process that could not resume), a CHAIN LINK (a well-formed sha256:-shaped
// prev_hash), or MALFORMED (a prev_hash that is present but not even
// sha256:-shaped -- not a head, since something is there, and not a
// candidate link either). A stream can only be tamper-evident when every
// non-head event is a chain link (a 1000-event stream with a single chained
// event is not tamper-evident, it just has one chained event), nothing is
// malformed, and the chain-link hashes are not all the same fixed value (a
// real chain links each event to a different predecessor, so a repeated hash
// is the signature of a dummy/placeholder value rather than a genuine one).
// This alone does not prove a chain is real: a stream of well-formed,
// mutually distinct, but fabricated hashes passes it too, which is exactly
// what makes it cheap -- it never reads past the prev_hash field itself.
//
// Pass 2, cryptographic: only reached once pass 1 passes (there is no point
// recomputing hashes for a stream that is not even structurally chained).
// event.VerifyChain (agent-stack-go, per agent-passport SPEC.md §6.5)
// independently reparses the raw stream and recomputes each event's RFC 8785
// (JCS) canonical serialization and its sha256 digest, so it catches exactly
// the fabricated-hash gap pass 1 cannot: prev_hash values that are
// well-formed and distinct but do not actually equal hash(prev). Its report
// sorts into three outcomes:
//
//   - verified: no genuine break, and no malformed line poisoned any part of
//     the check. A stream can contain more than one head (each one after the
//     first is a restart, legal per SPEC.md §6.5, not a sign of tampering),
//     so the finding names how many heads VerifyChain actually saw: 1 means
//     one continuous chain, more than 1 means that many separate chains
//     concatenated, so a reader is never left assuming "verified" means "one
//     unbroken history" when it does not.
//   - broken: VerifyChain found at least one event whose prev_hash does not
//     match the hash of the event before it -- a genuine mismatch, not an
//     artifact of parsing. Severity matches or exceeds the no-hash-chain
//     case below, because a stream that presents fabricated evidence of
//     integrity is at least as concerning as one that presents none.
//   - unverifiable: no genuine break, but a malformed line elsewhere in the
//     stream poisoned verification of the event that followed it, so part of
//     the chain could not be checked either way.
func eventStreamFindings(path string, events []agentEvent, content []byte) []model.Finding {
	chained, heads, malformed := 0, 0, 0
	seen := map[string]bool{}
	duplicate := false
	for _, e := range events {
		switch {
		case e.PrevHash == "":
			heads++
		case strings.HasPrefix(e.PrevHash, "sha256:"):
			chained++
			if seen[e.PrevHash] {
				duplicate = true
			}
			seen[e.PrevHash] = true
		default:
			malformed++
		}
	}

	if !(len(events) > 0 && malformed == 0 && chained > 0 && !duplicate) {
		reason := "agent event stream is not tamper-evident (no hash chain)"
		switch {
		case malformed > 0:
			reason = "agent event stream has a prev_hash value that is not sha256:-shaped on a non-head event"
		case duplicate:
			reason = "agent event stream reuses the same prev_hash value across multiple events (not a genuine per-event chain)"
		}
		return []model.Finding{{
			Asset:    model.Asset{Type: model.TypeProtocol, Algorithm: "no-hash-chain", Primitive: model.PrimitiveHash},
			Location: model.Location{File: path},
			Evidence: fmt.Sprintf("event stream hash-chain covers %d/%d event(s), %d head(s): %s", chained, len(events), heads, reason),
			Source:   "agentstack",
			Risk:     model.Risk{Class: model.RiskMisconfig, Severity: model.SeverityLow, Reason: reason},
		}}
	}

	report, err := event.VerifyChain(bytes.NewReader(content))
	if err != nil {
		return []model.Finding{{
			Asset:    model.Asset{Type: model.TypeProtocol, Algorithm: "hash-chain-unverifiable", Primitive: model.PrimitiveHash},
			Location: model.Location{File: path},
			Evidence: fmt.Sprintf("event stream hash-chain could not be checked cryptographically (agent-stack-go event.VerifyChain): %v", err),
			Source:   "agentstack",
			Risk:     model.Risk{Class: model.RiskMisconfig, Severity: model.SeverityLow, Reason: "cryptographic chain verification did not complete"},
		}}
	}

	switch {
	case len(report.Breaks) > 0:
		first := report.Breaks[0]
		reason := fmt.Sprintf("agent event stream fails cryptographic chain verification: prev_hash at line %d does not match the hash of the event before it", first.Line)
		return []model.Finding{{
			Asset:    model.Asset{Type: model.TypeProtocol, Algorithm: "hash-chain-broken", Primitive: model.PrimitiveHash},
			Location: model.Location{File: path},
			Evidence: fmt.Sprintf("event stream hash-chain checked cryptographically (agent-stack-go event.VerifyChain): %d break(s), first at line %d; %d/%d event(s) genuinely chained across %d head(s)", len(report.Breaks), first.Line, report.Chained, report.Lines, len(report.HeadLines)),
			Source:   "agentstack",
			Risk:     model.Risk{Class: model.RiskMisconfig, Severity: model.SeverityMedium, Reason: reason},
		}}
	case report.Malformed > 0:
		return []model.Finding{{
			Asset:    model.Asset{Type: model.TypeProtocol, Algorithm: "hash-chain-unverifiable", Primitive: model.PrimitiveHash},
			Location: model.Location{File: path},
			Evidence: fmt.Sprintf("event stream hash-chain checked cryptographically (agent-stack-go event.VerifyChain): %d malformed line(s) left %d event(s) unverifiable; %d/%d event(s) genuinely chained across %d head(s), no genuine break found", report.Malformed, len(report.Unverifiable), report.Chained, report.Lines, len(report.HeadLines)),
			Source:   "agentstack",
			Risk:     model.Risk{Class: model.RiskMisconfig, Severity: model.SeverityLow, Reason: "malformed line(s) in the stream prevented full cryptographic chain verification"},
		}}
	default:
		heads := len(report.HeadLines)
		var headNote string
		switch heads {
		case 0:
			headNote = "0 heads: this file opens already mid-chain, continuing a segment written elsewhere"
		case 1:
			headNote = "1 head: one continuous chain"
		default:
			headNote = fmt.Sprintf("%d heads: %d separate chains (a restart partway through the stream, legal per SPEC.md §6.5)", heads, heads)
		}
		return []model.Finding{{
			Asset:    model.Asset{Type: model.TypeAlgorithm, Algorithm: "SHA-256", Primitive: model.PrimitiveHash},
			Location: model.Location{File: path},
			Evidence: fmt.Sprintf("event stream is tamper-evident: %d/%d event(s) form a cryptographically verified sha256 prev_hash chain (agent-stack-go event.VerifyChain); %s", report.Chained, report.Lines, headNote),
			Source:   "agentstack",
		}}
	}
}
