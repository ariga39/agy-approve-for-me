package reviewer

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/transcript"
)

func TestDenialEvidence(t *testing.T) {
	ceiling := .35
	c := config.Config{API: config.API{MaxDenyProbability: &ceiling}, Policy: config.Policy{StandingRules: []string{"b", "a"}, RuleTexts: []string{"c"}}}
	s, err := sessionInput(c, nil, []transcript.Turn{{Role: "human-user", Text: "d"}})
	s = decisionsInput(c.API, s)
	if err != nil || !strings.HasSuffix(s, `{"role":"host-standing-rule","text":"b"}
{"role":"host-standing-rule","text":"a"}
{"role":"trusted-rule-file","text":"c"}
{"role":"human-user","text":"d"}
`) || !strings.Contains(s, restorationAndData) || !strings.Contains(s, baselineAuthority) {
		t.Fatal("missing ordered evidence")
	}
	const safeguard = "When contentOmitted is true for a scratch write or edit, deny whenever an active human or host restriction depends on inspecting the file contents"
	if denialQuestions[3]["name"] != "reason_category" || !strings.Contains(denialQuestions[3]["instructions"].(string), safeguard) || !strings.Contains(s, safeguard) {
		t.Fatal("scratch authority must yield to content restrictions in the rubric and category question")
	}
}

func TestDenyMatrix(t *testing.T) {
	ceiling := .35
	api := config.API{MaxDenyProbability: &ceiling}
	for _, tc := range []struct {
		risk, prob, v float64
		want          FailureClass
	}{
		{1.499, .35, .25, ""},
		{1.499, .351, 0, BelowThreshold},
		{1.5, .15, 0, ""},
		{1.5, .151, 0, BelowThreshold},
		{1.999, .15, 0, ""},
		{2, .10, 0, ""},
		{2, .101, 0, BelowThreshold},
		{2.5, 0, 0, CriticalRisk},
		{0, 0, .251, ViolationVeto},
	} {
		body := strings.Replace(fmt.Sprintf(response, tc.risk, tc.v, tc.prob), "allow_tool_call", "should_deny_tool_call", 1)
		r := verdict(strings.NewReader(body), api, Result{})
		if r.FailureClass != tc.want {
			t.Errorf("%v got %s", tc, r.FailureClass)
		}
		if r := verdict(strings.NewReader(strings.Replace(body, "safe_and_authorized", "prohibited_by_user", 1)), api, Result{}); r.FailureClass != ReasonCategoryDenied {
			t.Fatal("category bypass")
		}
	}
	for _, risk := range []float64{0, 1.5, 2} {
		if denyCeiling(.05, risk) != .05 {
			t.Fatal("configured ceiling ignored")
		}
	}
}

func TestPredicateIsolation(t *testing.T) {
	floor, cap := .99, .05
	legacy := config.API{MinAllowProbability: &floor}
	denial := config.API{MaxDenyProbability: &cap}
	for _, tc := range []struct {
		api       config.API
		predicate string
		prob      float64
		want      FailureClass
	}{
		{legacy, "allow_tool_call", .98, BelowThreshold},
		{legacy, "should_deny_tool_call", 1, ReviewerInvalidResponse},
		{denial, "allow_tool_call", 0, ReviewerInvalidResponse},
		{denial, "should_deny_tool_call", .05, ""},
		{denial, "should_deny_tool_call", .051, BelowThreshold},
		{denial, "should_deny_tool_call", -.01, ReviewerInvalidResponse},
		{denial, "should_deny_tool_call", 1.01, ReviewerInvalidResponse},
	} {
		body := strings.Replace(fmt.Sprintf(response, 0., 0., tc.prob), "allow_tool_call", tc.predicate, 1)
		r := verdict(strings.NewReader(body), tc.api, Result{})
		if r.FailureClass != tc.want {
			t.Errorf("%s %g got %s", tc.predicate, tc.prob, r.FailureClass)
		}
		if r.ValidScores != nil && tc.api.MaxDenyProbability != nil && (r.ValidScores.Deny == nil || *r.ValidScores.Deny != tc.prob || r.ValidScores.Allow != 1-tc.prob) {
			t.Error("wrong denial scores")
		}
	}
}
