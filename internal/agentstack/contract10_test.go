package agentstack

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TAIPANBOX/agent-stack-go/v2/event"
	"github.com/TAIPANBOX/qryx/internal/model"
)

// chainedStream writes a genuinely chained stream, one event per agent id.
func chainedStream(t *testing.T, schema string, agentIDs ...string) string {
	t.Helper()
	var b strings.Builder
	prev := ""
	for i, id := range agentIDs {
		link := ""
		if prev != "" {
			link = fmt.Sprintf(`,"prev_hash":%q`, prev)
		}
		line := fmt.Sprintf(`{"schema":%q,"ts":"2026-12-25T10:00:0%dZ","source":"typryx","type":"tool_call","agent_id":%q%s}`, schema, i, id, link)
		h, err := event.ChainHashRaw([]byte(line))
		if err != nil {
			t.Fatal(err)
		}
		prev = h
		b.WriteString(line + "\n")
	}
	return b.String()
}

func scanText(t *testing.T, content string) []string {
	t.Helper()
	var out []string
	for _, f := range scanFindings(t, content) {
		out = append(out, f.Asset.Algorithm+": "+f.Evidence)
	}
	return out
}

func scanFindings(t *testing.T, content string) []model.Finding {
	t.Helper()
	p := filepath.Join(t.TempDir(), "in")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	findings, err := Scan(p)
	if err != nil {
		t.Fatal(err)
	}
	return findings
}

// TestContract10EventStreamIsRead: agent-passport SPEC 6.4.1, a consumer MUST
// accept agent-event v1.0.
func TestContract10EventStreamIsRead(t *testing.T) {
	got := scanText(t, chainedStream(t, "taipanbox.dev/agent-event/v1.0",
		"agent://acme.example/a", "agent://acme.example/b"))
	if len(got) != 1 || !strings.HasPrefix(got[0], "SHA-256: ") {
		t.Fatalf("a chained v1.0 stream: got %q, want one verified finding", got)
	}
}

// TestContract10PassportIsRead: the same for the passport document, whose v1.0
// top level is closed.
func TestContract10PassportIsRead(t *testing.T) {
	const doc = `{"schema":"taipanbox.dev/agent-passport/v1.0","id":"agent://acme.example/a","owner":"user://acme.example/o","attestation":{"method":"none"}%s}`
	got := scanText(t, fmt.Sprintf(doc, ""))
	if len(got) != 1 || !strings.HasPrefix(got[0], "no-attestation: ") {
		t.Fatalf("a v1.0 passport: got %q, want one finding", got)
	}
	if got := scanText(t, fmt.Sprintf(doc, `,"agent_id":"agent://acme.example/a"`)); len(got) != 0 {
		t.Errorf("a v1.0 passport with a key the schema never named was read: %q", got)
	}
}

// TestContract10ClaimedSubjectIsRefused: a consumer with no meaning for a
// claimed subject refuses it and counts it, whatever version stamped the event.
// The chain is a property of the file, so it is still judged over every line:
// an honest head followed by claimed links is not an unchained stream.
func TestContract10ClaimedSubjectIsRefused(t *testing.T) {
	const claimed = "claimed:agent://acme.example/a"
	for _, schema := range []string{"v0.2", "v0.3", "v1.0"} {
		schema = "taipanbox.dev/agent-event/" + schema
		for name, ids := range map[string][]string{
			"head and claimed links": {"agent://acme.example/h", claimed, claimed},
			"claimed only":           {claimed, claimed, claimed},
		} {
			if schema == "taipanbox.dev/agent-event/v0.3" && name != "claimed only" {
				continue // v0.3 is stamped only on a claimed subject
			}
			n := strings.Count(strings.Join(ids, " "), "claimed:")
			findings := scanFindings(t, chainedStream(t, schema, ids...))
			if len(findings) != 1 || findings[0].Asset.Algorithm != "SHA-256" {
				t.Fatalf("%s %s: got %+v, want one verified chain", schema, name, findings)
			}
			if want := fmt.Sprintf("%d event(s) carry a claimed: subject", n); !strings.Contains(findings[0].Evidence, want) {
				t.Errorf("%s %s: the finding does not count the refusals: %q", schema, name, findings[0].Evidence)
			}
			// The count travels in the tags, which the signed evidence keeps.
			total := ""
			for k, v := range findings[0].Tags {
				if strings.HasPrefix(k, "qryx.claimed_subjects_refused:") {
					total = v
				}
			}
			if total != fmt.Sprint(n) || findings[0].Tags["agent_id"] != "" {
				t.Errorf("%s %s: tags %v, want %d refused and no agent_id", schema, name, findings[0].Tags, n)
			}
		}
	}
}

// TestContract10ClaimedSubjectSpellings: a second member, another case or
// leading space does not turn a claimed subject into an established one.
func TestContract10ClaimedSubjectSpellings(t *testing.T) {
	for name, member := range map[string]string{
		"repeated":             `"agent_id":"claimed:agent://a.example/x","agent_id":"agent://a.example/x"`,
		"other case":           `"agent_id":"claimed:agent://a.example/x","Agent_ID":"agent://a.example/x"`,
		"under the other case": `"agent_id":"agent://a.example/x","Agent_ID":"claimed:agent://a.example/x"`,
		"capital":              `"agent_id":"Claimed:agent://a.example/x"`,
		"space":                `"agent_id":" claimed:agent://a.example/x"`,
	} {
		_, _, claimed, _ := parseEvents([]byte(`{"schema":"taipanbox.dev/agent-event/v1.0",` + member + `}`))
		if claimed != 1 {
			t.Errorf("%s: counted %d claimed, want 1", name, claimed)
		}
	}
}

// TestClaimedPassportIsRefused: a passport is an established identity, so a
// claimed id is refused under v0.1 too.
func TestClaimedPassportIsRefused(t *testing.T) {
	for _, v := range []string{"v0.1", "v1.0"} {
		doc := `{"schema":"taipanbox.dev/agent-passport/` + v + `","id":"claimed:agent://a.example/x","owner":"user://a.example/o"}`
		if got := scanText(t, doc); len(got) != 0 {
			t.Errorf("%s: a claimed passport was read: %q", v, got)
		}
	}
}

// TestOtherVersionIsNotCalledMalformed: a well-formed line of a version qryx
// does not read is skipped for its version, and said so.
func TestOtherVersionIsNotCalledMalformed(t *testing.T) {
	events, malformed, claimed, other := parseEvents([]byte(`{"schema":"taipanbox.dev/agent-event/v2.0","agent_id":"agent://a.example/x"}
not json`))
	if len(events) != 0 || malformed != 1 || claimed != 0 || other != 1 {
		t.Errorf("events=%d malformed=%d claimed=%d other=%d, want 0, 1, 0, 1", len(events), malformed, claimed, other)
	}
}

// TestUnsupportedContractVersionIsStillSkipped: accepting 1.0 must not turn
// into accepting any version string.
func TestUnsupportedContractVersionIsStillSkipped(t *testing.T) {
	for _, content := range []string{
		chainedStream(t, "taipanbox.dev/agent-event/v2.0", "agent://acme.example/a", "agent://acme.example/b"),
		`{"schema":"taipanbox.dev/agent-passport/v2.0","id":"agent://acme.example/a","owner":"user://acme.example/o"}`,
	} {
		if got := scanText(t, content); len(got) != 0 {
			t.Errorf("unsupported version was read: %q", got)
		}
	}
}
