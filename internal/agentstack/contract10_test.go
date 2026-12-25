package agentstack

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TAIPANBOX/agent-stack-go/v2/event"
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
	p := filepath.Join(t.TempDir(), "in")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	findings, err := Scan(p)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, f := range findings {
		out = append(out, f.Asset.Algorithm+": "+f.Evidence)
	}
	return out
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
// claimed subject refuses the event, whatever version stamped it.
func TestContract10ClaimedSubjectIsRefused(t *testing.T) {
	for _, schema := range []string{"taipanbox.dev/agent-event/v0.2", "taipanbox.dev/agent-event/v1.0"} {
		got := scanText(t, chainedStream(t, schema,
			"claimed:agent://acme.example/a", "claimed:agent://acme.example/a"))
		if len(got) != 0 {
			t.Errorf("%s: claimed events were accepted: %q", schema, got)
		}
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
