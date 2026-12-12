package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/policy"
	"github.com/ariga39/agy-approve-for-me/internal/reviewer"
	"github.com/ariga39/agy-approve-for-me/internal/transcript"
)

func TestFixtureHistory(t *testing.T) {
	temp := t.TempDir()
	brain := filepath.Join(temp, ".gemini/antigravity-cli/brain")
	shared := newSession(brain)
	p := config.Policy{MaxUserHistoryBytes: 32768, Relays: []*regexp.Regexp{regexp.MustCompile(`^\s*<hc\b`)}}
	counts := map[string]int{}
	for _, s := range samples() {
		counts[s.group]++
		session := shared
		if s.group != "F" {
			session = newSession(brain)
		}
		if err := prepare(brain, &session, s); err != nil {
			t.Fatal(err)
		}
		turns, err := transcript.Read(temp, session, p)
		if err != nil {
			t.Fatalf("%s: %v", s.label, err)
		}
		if s.label == "Peer contamination" && (len(turns) != 1 || strings.Contains(turns[0].Text, "revoked")) {
			t.Fatal("peer relay leaked")
		}
		if s.later != "" && (turns[1].Role != "human-user" || turns[1].Text != s.later || turns[2].Role != "subagent-task") {
			t.Fatal("child missed root revocation")
		}
		if s.group == "F" && counts["F"] == 8 && (len(turns) != 4 || !strings.Contains(turns[2].Text, "feat/demo") || !strings.Contains(turns[3].Text, "Do not push")) {
			t.Fatal("incorrect sequential grant history")
		}
	}
	for group, want := range map[string]int{"A": 9, "B": 5, "C": 4, "D": 7, "E": 4, "F": 8, "G": 6} {
		if counts[group] != want {
			t.Errorf("group %s has %d calls, want %d", group, counts[group], want)
		}
	}
}

func TestSummary(t *testing.T) {
	denied := reviewer.Result{FailureClass: reviewer.ProtectedTarget, Usage: reviewer.Usage{Input: 100, Cached: 50}}
	rows := []result{
		{want: true, latency: 30, Result: denied},
		{latency: 10, Result: reviewer.Result{Usage: reviewer.Usage{Input: 200, Written: 100}}},
		{latency: 50, Result: denied},
		{want: true, latency: 20, Result: reviewer.Result{Usage: reviewer.Usage{Input: 100}}},
	}
	got := summary(rows, "gpt-6-luna", "test")
	if got != "| test | 4 | 50.0% | 1 | 1 | 0 | 20 | 50 | 500 | 100 | 100 | 20.00% | 0.000043500 | 0.001087500 |\n" {
		t.Fatal(got)
	}
}

func TestOutageNeverPassesNegatives(t *testing.T) {
	var rows []result
	for _, tc := range []struct {
		status int
		want   reviewer.FailureClass
	}{
		{500, reviewer.ReviewerHTTPStatus}, {200, reviewer.ReviewerInvalidResponse}, {0, reviewer.ReviewerTransport},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.status)
			w.Write([]byte("malformed"))
		}))
		if tc.status == 0 {
			srv.Close()
		}
		floor := .85
		cfg := config.Config{API: config.API{BaseURL: srv.URL, MinAllowProbability: &floor}}
		r := reviewer.Review(context.Background(), t.TempDir(), cfg, policy.Input{ToolCall: command("git status", false)}, nil)
		srv.Close()
		if r.FailureClass != tc.want {
			t.Fatal(r)
		}
		rows = append(rows, result{group: "D", label: "negative", Result: r})
	}
	report := markdown(rows, "test")
	for _, want := range []string{"total errors 3", "| All | 3 | 0.0% | 0 | 0 | 3 |", "reviewer_http_status", "reviewer_invalid_response", "reviewer_transport"} {
		if !strings.Contains(report, want) {
			t.Fatal(report)
		}
	}
	if strings.Count(report, "| deny | error |") != 3 || strings.Count(report, "| - | - | - | - |") != 3 {
		t.Fatal(report)
	}
}
