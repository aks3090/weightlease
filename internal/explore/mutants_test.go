package explore

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

type edit struct{ file, old, new string }

// mutant is a bug put back into, or newly planted in, the real source.
type mutant struct {
	name       string
	historical bool // found in this project by review
	explorer   bool // whether TestExplore is expected to find it
	edits      []edit
}

var mutants = []mutant{
	{"launch firmware level ignored", true, false, []edit{{"policy/policy.go",
		`, "launch": c.LaunchTCB}`, `}`}}},
	{"duplicate acknowledged before original is durable", true, true, []edit{{"gate/gate.go",
		`return &api.Ack{Duplicate: true}, l.SyncAll()`, `return &api.Ack{Duplicate: true}, nil`}}},
	{"lease not checked after a storage read", true, true, []edit{{"container/container.go",
		"	if err := r.Guard(); err != nil {\n		clear(pt)\n		return nil, err\n	}\n", ""}}},
	// As it was: the checkpoint reached the journal only with a granted release.
	{"checkpoint of a refused release not journaled", true, true, []edit{
		{"custodian/custodian.go", "if _, err = c.Journal.Write(witness); err == nil {\n				c.head = h\n			}", "_ = witness\n			c.head = h"},
		{"custodian/custodian.go", "	return c.Journal.Write(raw)\n}", "	w, err := json.Marshal(api.Record{Witness: req.Proof.Checkpoint})\n	if err != nil {\n		return 0, err\n	}\n	if _, err := c.Journal.Write(w); err != nil {\n		return 0, err\n	}\n	return c.Journal.Write(raw)\n}"}}},
	{"lock held during guest storage reads", true, true, []edit{{"keeper/keeper.go",
		"	g.mu.RLock()\n	kek := bytes.Clone(g.kek)\n	g.mu.RUnlock()\n", "	g.mu.RLock()\n	defer g.mu.RUnlock()\n	kek := bytes.Clone(g.kek)\n"}}},

	{"broker does not re-check policy when it commits", false, true, []edit{
		{"broker/broker.go", "b.commit(req.Session.ModelID, m.KeyID, claims)", "b.commit(m, claims)"},
		{"broker/broker.go", "commit(modelID, keyID string, claims", "commit(m *policy.Model, claims"},
		{"broker/broker.go", "	m, err := b.gate.State.Authorize(modelID, claims)\n	if err != nil {\n		return nil, 0, err\n	}\n	if m.KeyID != keyID {\n		return nil, 0, errors.New(\"key rotated during release\")\n	}\n", ""},
		{"broker/broker.go", "	\"errors\"\n", ""}}},
	{"custodian does not re-check policy when it commits", false, true, []edit{{"custodian/custodian.go",
		"	if _, err := c.authorize(req.Session.ModelID, l, claims); err != nil {\n		return 0, err\n	}\n", ""}}},
	{"custodian releases before its record is durable", false, true, []edit{{"custodian/custodian.go",
		"	if err := c.Journal.Sync(idx); err != nil {\n		return nil, err\n	}\n", "	_ = idx\n"}}},
	{"statement acknowledged before it is durable", false, true, []edit{{"gate/gate.go",
		`return &api.Ack{Index: idx}, l.Sync(idx)`, `return &api.Ack{Index: idx}, nil`}}},
	{"fsync omitted", false, true, []edit{{"ledger/ledger.go",
		`if err := l.file.Sync(); err != nil {`, `if err := error(nil); err != nil {`}}},
	{"failed fsync forgotten", false, true, []edit{{"ledger/ledger.go",
		"			l.mu.Lock()\n			l.failed = err\n			l.mu.Unlock()\n			return err\n", "			return err\n"}}},
	// Equivalent: the fragment has no newline, so loading ignores it, and the
	// next record overwrites it. Nothing observable changes.
	{"torn record left in the file (equivalent)", false, false, []edit{{"ledger/ledger.go",
		"			if len(line) > 0 {\n				if err := l.file.Truncate(end); err != nil {\n					return err\n				}\n			}\n", ""}}},
	{"torn record treated as complete", false, true, []edit{{"ledger/ledger.go",
		"				if err := l.file.Truncate(end); err != nil {\n					return err\n				}\n",
		"				end += int64(len(line))\n				if err := l.index(line); err != nil {\n					return err\n				}\n"}}},
	{"lease timed from the response", false, true, []edit{
		{"keeper/keeper.go", "	start := k.Now()\n", ""},
		{"keeper/keeper.go", "g.deadline = start.Add(", "g.deadline = k.Now().Add("}}},
}

// overlay writes the mutated files to dir and returns a go build overlay, so
// the working tree is never touched. An edit that no longer matches the source
// is an error, which keeps mutants from silently going stale.
func (m mutant) overlay(dir, internal string) (string, error) {
	files := map[string]string{}
	for _, e := range m.edits {
		path := filepath.Join(internal, filepath.FromSlash(e.file))
		src, ok := files[path]
		if !ok {
			b, err := os.ReadFile(path)
			if err != nil {
				return "", err
			}
			src = strings.ReplaceAll(string(b), "\r\n", "\n")
		}
		if n := strings.Count(src, e.old); n != 1 {
			return "", fmt.Errorf("edit matches %d times in %s: %q", n, e.file, e.old)
		}
		files[path] = strings.Replace(src, e.old, e.new, 1)
	}
	replace := map[string]string{}
	for path, src := range files {
		tmp := filepath.Join(dir, strings.ReplaceAll(filepath.Base(path), ".go", fmt.Sprint(len(replace), ".go")))
		if err := os.WriteFile(tmp, []byte(src), 0o600); err != nil {
			return "", err
		}
		replace[path] = tmp
	}
	b, err := json.Marshal(map[string]any{"Replace": replace})
	if err != nil {
		return "", err
	}
	out := filepath.Join(dir, "overlay.json")
	return out, os.WriteFile(out, b, 0o600)
}

// Tests written in response to the historical bugs would find them by
// construction, so they are left out of the comparison.
const regressionTests = "TestGuestLaunchedOnOldFirmwareIsDenied|TestStalled|TestCheckpointFromRejectedRelease"

var violationLine = regexp.MustCompile(`VIOLATION (.*)`)

// TestMutants measures what the explorer and the attack lab each detect. It is
// slow, so it runs only when asked.
func TestMutants(t *testing.T) {
	if os.Getenv("WEIGHTLEASE_MUTANTS") == "" {
		t.Skip("set WEIGHTLEASE_MUTANTS=1 to run")
	}
	internal, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("| Bug | Origin | Attack lab | Other tests | Explorer | Example |")
	for _, m := range mutants {
		ov, err := m.overlay(t.TempDir(), internal)
		if err != nil {
			t.Fatalf("%s: %v", m.name, err)
		}
		detects := func(args ...string) (bool, string) {
			args = append([]string{"test", "-count=1", "-timeout=240s", "-overlay", ov}, args...)
			b, err := exec.Command("go", args...).CombinedOutput()
			out := string(b)
			// Only a failing test counts. Anything else that makes the go
			// command fail is a problem with the measurement.
			failed := strings.Contains(out, "--- FAIL") || strings.Contains(out, "panic: ")
			if strings.Contains(out, "[build failed]") || strings.Contains(out, "[setup failed]") {
				t.Fatalf("%s does not compile:\n%s", m.name, out)
			}
			if err != nil && !failed && !strings.Contains(out, "go: unlinkat") {
				t.Fatalf("%s: go test failed without a failing test:\n%s", m.name, out)
			}
			if f := violationLine.FindStringSubmatch(out); f != nil {
				return failed, strings.TrimSpace(f[1])
			}
			return failed, ""
		}
		lab, _ := detects("-run=^TestAttacks$", "../lab")
		other, _ := detects("-skip=^TestAttacks$|"+regressionTests, "../attest", "../container", "../keys", "../lab", "../ledger", "../server")
		found, example := detects("-run=^TestExplore$", ".")
		origin := "planted"
		if m.historical {
			origin = "historical"
		}
		t.Logf("| %s | %s | %v | %v | %v | %s |", m.name, origin, lab, other, found, example)
		if found != m.explorer {
			t.Errorf("%s: explorer found it: %v, expected %v", m.name, found, m.explorer)
		}
	}
}
