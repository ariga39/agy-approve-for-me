package reviewer

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ariga39/agy-approve-for-me/internal/audit"
	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/transcript"
)

func TestPromptPrefix(t *testing.T) {
	turns := []transcript.Turn{{Role: "human-user", Text: "Inspect\nthen report"}}
	workspaces := []string{"/two", "/one"}
	p := config.Policy{ProtectedPaths: []string{"/b", "/a"}}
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
		sandboxed, want                    bool
	}{
		{"low boundary", .85, .75, .15, 1, true, true},
		{"below low", .85, .749, .15, 1, true, false},
		{"lower configured", .70, .70, 0, 0, true, true},
		{"above low violation", .85, .75, .151, 1, true, false},
		{"above low risk", .85, .75, 0, 1.01, true, false},
		{"unsandboxed", .85, .75, 0, 0, false, false},
		{"moderate", .85, .85, .25, 1.99, false, true},
		{"veto", .85, 1, .251, 0, true, false},
		{"high", .85, .899, 0, 2, false, false},
		{"high boundary", .85, .9, 0, 2.49, false, true},
		{"higher configured", .95, .90, 0, 2, false, false},
		{"critical", .85, 1, 0, 2.5, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(response, tc.risk, tc.violation, tc.allow)
			reason := verdict(strings.NewReader(body), tc.configured, tc.sandboxed, new(audit.Usage))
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
		if verdict(strings.NewReader(body), .85, true, new(audit.Usage)) != failed {
			t.Error(body)
		}
	}
}
