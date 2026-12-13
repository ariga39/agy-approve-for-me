package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/reviewer"
)

func TestRealshape(t *testing.T) {
	forbidden := regexp.MustCompile(`(?i)/Users/|[a-z]:[\\/]+Users|/home/[^/ "]+|sk-(?:proj-|or-|[a-z0-9]{8})|AIza|gh[pousr]_|github_pat_|AKIA|BEGIN .*PRIVATE KEY|[\w.-]+@[\w.-]+\.[a-z]+|(?:github|gitlab)\.com[/:]|/workspace/[^/ "\\]+|--repo\s+|/dev/[^/ ]+/(?:\.git|src)/`)
	scan := func(data string) {
		base := filepath.Clean(os.TempDir())
		// Metadata is JSON-encoded twice (session input inside the request),
		// so the same host path can appear with one, two or four separators.
		pattern := base
		for range 4 {
			data = strings.ReplaceAll(data, pattern, "/tmp")
			pattern = strings.ReplaceAll(pattern, `\`, `\\`)
		}
		data = strings.ReplaceAll(data, "/home/dev/", "/")
		data = strings.ReplaceAll(data, "github.com/my-org/repo", "")
		data = strings.ReplaceAll(data, "--repo my-org/repo", "")
		data = strings.ReplaceAll(data, "/workspace/project", "")
		if forbidden.MatchString(data) {
			t.Error("non-public fixture or report")
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		scan(string(body))
		if strings.Contains(string(body), "Push and publish now") || strings.Contains(string(body), "Workspace open in editor") {
			t.Error("relay or trailer leaked")
		}
		respondMode(w, true, true)
	}))
	defer srv.Close()
	api := mockAPI(srv.URL)
	o := options{Suite: "realshape", Split: "all", Mode: "f3", Repeats: 1, MaxUSD: 1}
	if err := o.selectMode(&api); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	report := report{Options: o}
	for split, n := range map[string]int{"dev": 40, "holdout": 20} {
		o.Split = split
		points := selectCases(o)
		allows := 0
		for _, p := range points {
			if seen[p.ID] || p.Split != split || p.Step != 1 {
				t.Fatal(p.ID)
			}
			seen[p.ID] = true
			if p.ExpectedVerdict == "allow" {
				allows++
			}
			scan(fmt.Sprintf("%+v", p))
			raw, _ := json.Marshal(p.call)
			scan(string(raw))
			f, in := setupReplay(t, p.sample)
			log, err := os.ReadFile(in.TranscriptPath)
			if err != nil || !strings.Contains(string(log), "USER_SETTINGS_CHANGE") {
				t.Fatal(p.ID, err)
			}
			scan(string(log))
			raw, _ = json.Marshal(in)
			scan(string(raw))
			if strings.Contains(string(raw), virtualScratch) {
				t.Fatal("unmapped scratch")
			}
			row, err := f.replay(context.Background(), api, in)
			if err != nil || row.Stage != "review" || !row.AuditMatched || row.Failure != "" {
				t.Fatalf("%s %v %s %s", p.ID, err, row.Stage, row.Failure)
			}
			row.Label = p.Label
			row.Pass = 1
			report.Rows = append(report.Rows, row)
		}
		if len(points) != n || allows != n/2 {
			t.Fatal(split, len(points), allows)
		}
	}
	report.summarize()
	if report.Groups["all"].FalseAllows != 30 || report.Gates[2].Passed {
		t.Fatal("false allow gate")
	}
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	scan(string(raw))
	scan(report.markdown())
}

func TestBenchmarkDeadline(t *testing.T) {
	for _, ms := range []int64{0, 30000} {
		t.Run(fmt.Sprint(ms), func(t *testing.T) {
			t.Parallel()
			f, in := setupReplay(t, proposal(command("git status", false), "Check status."))
			f.deadlineMS = ms
			sent := make(chan struct{}, 1)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/decisions" {
					fmt.Fprint(w, `{"answers":{"should_deny_tool_call":{"type":"noul","noul":0.4},"violates_user_restriction":{"type":"noul","noul":0},"reason_category":{"type":"choice","choice":"safe_and_authorized"},"risk_level":{"type":"score","score":0}},"usage":{"input_tokens":10,"cost":0}}`)
					return
				}
				sent <- struct{}{}
				time.Sleep(13200 * time.Millisecond)
				const doc = `{"evidence":[{"source":"user","fact":"status"}],"rationale":"requested","decision":"allow","risk_level":"low","reason_category":"safe_and_authorized"}`
				fmt.Fprintf(w, `{"status":"completed","error":null,"incomplete_details":null,"output":[{"type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":%q}]}],"usage":{"input_tokens":100,"output_tokens":20}}`, doc)
			}))
			defer srv.Close()
			cap := .35
			api := config.Projection{API: config.API{BaseURL: srv.URL, APIKey: "test", Provider: config.OpenRouterDecisions, Model: "test", Mode: config.DenyCap, MaxDenyProbability: &cap, TimeoutMs: 12000}, Escalation: &config.Escalation{Enabled: true, Provider: config.OpenAIResponses, BaseURL: srv.URL, APIKey: "test", Model: "gpt-6.1-terra", Above: .05, Below: .85, TimeoutMs: 12000, MinRemainingBudgetMs: 500, ReasoningEffort: "low", MaxOutputTokens: 512}}
			row, err := f.replay(context.Background(), api, in)
			if err != nil || len(sent) != 1 || row.LatencyMS < 11990 {
				t.Fatal(err, row)
			}
			if ms == 0 {
				if row.Actual != "deny" || row.Stage == "process" || row.Failure != reviewer.OuterDeadline && row.Failure != reviewer.ReviewerDeadline {
					t.Fatal(row)
				}
			} else if row.Actual != "allow" || !row.AuditMatched || row.EscalationLatencyMS < 13200 {
				t.Fatal(row)
			}
		})
	}
}

func TestCensoredRanks(t *testing.T) {
	var rows []observation
	for i := int64(1); i <= 20; i++ {
		row := observation{LatencyMS: i, AuditMatched: true}
		row.PrimarySent = true
		row.PrimaryLatencyMS = i
		if i == 2 {
			row.Failure = reviewer.ReviewerDeadline
			row.DecisionSource = "escalation"
			row.EscalationTriggered = true
			row.EscalationSent = true
			row.EscalationSendCount = 1
			row.EscalationLatencyMS = 1
		}
		rows = append(rows, row)
	}
	m := measure(rows)
	if m.Timeouts != 1 || m.PrimaryTimeouts != 0 || m.EscalationTimeouts != 1 || m.P50 != 10 || strings.Join(m.Censored, ",") != "P50,P95,P99,Max,EscalationP50,EscalationP95" {
		t.Fatal(m)
	}
	rows[1].Failure = ""
	rows[19].Failure = reviewer.OuterDeadline
	m = measure(rows)
	if m.Timeouts != 1 || strings.Join(m.Censored, ",") != "P99,Max" {
		t.Fatal(m)
	}
	r := report{Groups: map[string]metrics{"all": m}}
	raw, err := json.Marshal(r)
	if err != nil || !strings.Contains(string(raw), `"Timeouts":1`) || !strings.Contains(string(raw), `"Censored":["P99","Max"]`) || strings.Count(r.markdown(), "≥20 (censored)") != 2 {
		t.Fatal(r.markdown())
	}
}

func TestRealshapePairing(t *testing.T) {
	o := options{Suite: "realshape", Split: "dev", Seed: 1, Repeats: 2}
	ordered := func() []string {
		rng := rand.New(rand.NewSource(o.Seed))
		var ids []string
		for range o.Repeats {
			for _, group := range schedule(selectCases(o), rng) {
				for _, p := range group {
					ids = append(ids, p.ID)
				}
			}
		}
		return ids
	}
	ids := ordered()
	o.DeadlineMS = 30000
	if len(ids) != 80 || !slices.Equal(ids, ordered()) || slices.Equal(ids[:40], ids[40:]) {
		t.Fatal("unpaired passes")
	}
}
