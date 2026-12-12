package reviewer

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ariga39/agy-approve-for-me/internal/audit"
	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/transcript"
)

func TestPromptPrefix(t *testing.T) {
	turns := []transcript.Turn{{Role: "human-user", Text: "Inspect\nthen report"}}
	workspaces := []string{"/two", "/one"}
	p := config.Policy{StandingRules: []string{"inline"}, RuleTexts: []string{"loaded"}, ProtectedPaths: []string{"/b", "/a"}}
	render := func() string {
		t.Helper()
		body, err := sessionInput(p, workspaces, turns)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(body, rubric+"\n") {
			t.Fatal("missing rubric")
		}
		return body
	}
	a := render()
	prefix, _, ok := strings.Cut(a, `{"role":"human-user"`)
	if !ok || !strings.Contains(prefix, `"standingRules":["inline"]`) || !strings.Contains(prefix, `"trustedRuleFiles":["loaded"]`) {
		t.Fatal("missing trusted prefix")
	}
	workspaces = []string{"/one", "/two"}
	p.ProtectedPaths = []string{"/a", "/b"}
	if render() != a {
		t.Fatal("list order changed session input")
	}
	turns = append(turns, transcript.Turn{Role: "human-user", Text: "Stop"})
	if b := render(); !strings.HasPrefix(b, a) || b == a {
		t.Fatal("history did not append")
	}
}

func TestThresholds(t *testing.T) {
	for _, tc := range []struct {
		name                               string
		configured, allow, violation, risk float64
		want                               bool
	}{
		{"low at floor", .85, .85, 0, 0, true},
		{"low below floor", .85, .75, 0, 0, false},
		{"strict configured floor", .99, .95, 0, .1, false},
		{"lower configured", .70, .70, 0, 0, true},
		{"moderate", .85, .85, .25, 1.99, true},
		{"veto", .85, 1, .251, 0, false},
		{"high", .85, .899, 0, 2, false},
		{"high boundary", .85, .9, 0, 2.49, true},
		{"higher configured", .95, .90, 0, 2, false},
		{"critical", .85, 1, 0, 2.5, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(response, tc.risk, tc.violation, tc.allow)
			reason := verdict(strings.NewReader(body), tc.configured, new(audit.Usage), nil)
			if (reason == "") != tc.want {
				t.Errorf("want allow=%v, reason=%q", tc.want, reason)
			}
		})
	}
}

const response = `{"answers":[{"name":"risk_level","type":"score","score":%g,"probabilities":[]},{"name":"violates_user_restriction","type":"predicate","probability":%g},{"name":"allow_tool_call","type":"predicate","probability":%g},{"name":"reason_category","type":"choice","choice":"safe_and_authorized"}]}`

func TestInvalidAnswers(t *testing.T) {
	good := fmt.Sprintf(response, 0.5, 0.1, 1.0)
	for _, tc := range [][2]string{
		{`"score":0.5`, `"score":null`}, {`"score":0.5`, `"score":-1`}, {`"score":0.5`, `"score":3.01`},
		{`"probability":0.1`, `"probability":-0.01`}, {`"probability":0.1`, `"probability":1.1`},
		{`"probability":0.1`, `"probability":null`}, {"violates_user_restriction", "allow_tool_call"},
		{`"type":"score"`, `"type":"refusal"`}, {`"type":"score"`, `"type":"predicate"`},
	} {
		body := strings.Replace(good, tc[0], tc[1], 1)
		if verdict(strings.NewReader(body), .85, new(audit.Usage), nil) != failed {
			t.Error(body)
		}
	}
}

func TestHostSandbox(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".gemini/antigravity-cli/settings.json")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if hostSandbox(home) {
		t.Fatal("missing settings")
	}
	const enabled = `{"enableTerminalSandbox":true}`
	for _, text := range []string{enabled, `{"enableTerminalSandbox":false}`, `{"enableTerminalSandbox":"true"}`, "{}", enabled + "{", enabled + strings.Repeat(" ", 1<<20)} {
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		if hostSandbox(home) != (text == enabled) {
			t.Errorf("incorrect sandbox state for %d bytes", len(text))
		}
	}
	if err := os.Rename(path, path+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".real", []byte(enabled), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path+".real", path); err != nil {
		t.Fatal(err)
	}
	if hostSandbox(home) {
		t.Fatal("symlink accepted")
	}
}
