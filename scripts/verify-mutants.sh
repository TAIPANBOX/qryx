#!/usr/bin/env bash
# Named mutants of the three checks whose wrong answer is silent: what
# verify-evidence accepts, what exit status it ends with, and which contract
# documents `qryx agents` reads. Each mutant is planted alone and must be
# caught by its named test failing, not by a build error.
#
# MUTANTS="M1 M4" runs a subset.
#
# The sources are restored from memory after every mutant, and on an interrupt.

set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1

python3 - <<'PY'
import os, signal, subprocess, sys

E, M, A = "internal/report/evidence.go", "cmd/qryx/main.go", "internal/agentstack/agentstack.go"
REFUSES = ("./internal/report", "TestVerifyEvidenceRefusesAnythingQryxDidNotWrite")
ENDINGS = ("./internal/report", "TestVerifyEvidenceAcceptsLineEndingDamageOnly")
STATUS = ("./cmd/qryx", "TestVerifyEvidenceWithoutASignerHasItsOwnExitStatus")
COMPARE = "bytes.Equal(got, want) || bytes.Equal(got, bytes.TrimSuffix(want, []byte(\"\\n\")))"

mutants = [
    ("M1", E, "if err := checkWrittenForm(data, rep); err != nil {", "if err := checkWrittenForm(data, rep); err != nil && false {", REFUSES),
    ("M2", E, COMPARE, "bytes.HasPrefix(got, want) || bytes.Equal(got, bytes.TrimSuffix(want, []byte(\"\\n\")))", REFUSES),
    ("M3", E, COMPARE, "bytes.Equal(bytes.TrimSpace(got), bytes.TrimSpace(want))", REFUSES),
    ("M4", E, "[]byte(\"\\r\\n\"), []byte(\"\\n\")", "[]byte(\"\\r\\r\"), []byte(\"\\n\")", ENDINGS),
    ("M5", E, COMPARE, "bytes.Equal(got, want)", ENDINGS),
    ("M6", M, "\t\treturn exitSignerUnchecked\n", "\t\treturn nil\n", STATUS),
    ("M7", M, "const exitSignerUnchecked exitCode = 4", "const exitSignerUnchecked exitCode = 1", STATUS),
    ("M8", M, "signed by (%w)\", exitSignerUnchecked)", "signed by (%v)\", exitSignerUnchecked)", STATUS),
    ("M9", M, "return int(code)\n\t}\n\treturn 1", "return 1 + 0*int(code)\n\t}\n\treturn 1", ("./cmd/qryx", "TestExitStatus")),
    ("M10", A, "&& e.Schema != eventSchemaV10)", "&& e.Schema != eventSchemaV10+\"x\")", ("./internal/agentstack", "TestContract10EventStreamIsRead")),
    ("M11", A, "if strings.HasPrefix(e.AgentID, claimedPrefix) {", "if strings.HasPrefix(e.AgentID, claimedPrefix) && false {", ("./internal/agentstack", "TestContract10ClaimedSubjectIsRefused")),
    ("M12", A, "if _, err := sharedpassport.Parse(trimmed); err != nil {", "if _, err := sharedpassport.Parse(trimmed); err != nil && false {", ("./internal/agentstack", "TestContract10PassportIsRead")),
    ("M13", A, "case passportSchemaV10:", "case passportSchemaV10 + \"x\":", ("./internal/agentstack", "TestContract10PassportIsRead")),
]

wanted = os.environ.get("MUTANTS", "").split()
unknown = set(wanted) - {m[0] for m in mutants}
if unknown:
    sys.exit("unknown mutant id(s): %s, so nothing was measured" % " ".join(sorted(unknown)))
chosen = [m for m in mutants if not wanted or m[0] in wanted]

def go(*args):
    return subprocess.run(["go", "test", "-count=1", *args], capture_output=True, text=True, timeout=600)

def stop(*_):
    raise KeyboardInterrupt
signal.signal(signal.SIGTERM, stop)

for pkg, test in sorted({m[4] for m in chosen}):
    r = go("-v", "-run", "^%s$" % test, pkg)
    if r.returncode != 0 or "--- PASS: %s " % test not in r.stdout:
        sys.exit("%s does not pass on the unchanged tree, so it cannot judge a mutant" % test)

bad = 0
for ident, path, old, new, (pkg, test) in chosen:
    with open(path) as f:
        source = f.read()
    if source.count(old) != 1:
        print("%s STALE: its anchor stands %d times in %s" % (ident, source.count(old), path))
        bad += 1
        continue
    try:
        with open(path, "w") as f:
            f.write(source.replace(old, new))
        build = go("-vet=off", "-run", "^$", pkg)
        r = None if build.returncode else go("-vet=off", "-run", "^%s$" % test, pkg)
    finally:
        with open(path, "w") as f:
            f.write(source)
    if r is None:
        print("%s DID NOT BUILD:\n%s" % (ident, build.stdout + build.stderr))
        bad += 1
    elif r.returncode == 0 or "--- FAIL: %s " % test not in r.stdout:
        print("%s SURVIVED %s" % (ident, test))
        bad += 1
    else:
        print("%s killed by %s" % (ident, test))

print("%d of %d mutants killed" % (len(chosen) - bad, len(chosen)))
sys.exit(1 if bad else 0)
PY
