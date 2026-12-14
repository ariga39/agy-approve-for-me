package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"time"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/hook"
	"github.com/ariga39/agy-approve-for-me/internal/policy"
	"github.com/ariga39/agy-approve-for-me/internal/reviewer"
	"github.com/ariga39/agy-approve-for-me/internal/transcript"
)

// Only the benchmark binary exposes this entry point. The private API
// projection travels in the stdin pipe, never in argv, files or reports.
type replayConfig struct {
	config.Projection
	DeadlineMS int64
}

func (c replayConfig) budget() time.Duration {
	if c.DeadlineMS > 0 {
		return time.Duration(c.DeadlineMS) * time.Millisecond
	}
	return hook.Budget
}

func child(home string) {
	start := time.Now()
	input := bufio.NewReader(os.Stdin)
	line, err := input.ReadBytes('\n')
	var api replayConfig
	if err != nil || json.Unmarshal(line, &api) != nil {
		os.Exit(2)
	}
	if api.DeadlineMS > 0 {
		api.TimeoutMs = api.DeadlineMS
		if api.Escalation != nil {
			api.Escalation.TimeoutMs = api.DeadlineMS
		}
	}
	load := func(dir string) (config.Config, error) {
		c, err := config.Load(dir)
		c.BenchmarkDeadlineMS = api.DeadlineMS
		c.API, c.Escalation = api.API, api.Escalation
		return c, err
	}
	result := hook.Run(start, api.budget(), input, load, func() string { return home })
	if hook.WriteDecision(os.Stdout, result) != nil || json.NewEncoder(os.Stderr).Encode(result) != nil {
		os.Exit(2)
	}
}

type fixture struct {
	home, repo, brain, settings, config, audit string
	session                                    transcript.Session
	deadlineMS                                 int64
}

func newFixture(home string, s sample) (fixture, error) {
	if s.helper != "" && runtime.GOOS == "darwin" {
		canonical, err := filepath.EvalSymlinks(home)
		if err != nil {
			return fixture{}, err
		}
		home = canonical
	}
	repo := filepath.Join(home, "work")
	if s.virtualPaths {
		repo = filepath.Join(home, virtualProject)
		home = filepath.Join(home, virtualHome)
	}
	f := fixture{home: home, repo: repo, brain: filepath.Join(home, ".gemini/antigravity-cli/brain")}
	f.session = newSession(f.brain)
	f.settings = filepath.Join(filepath.Dir(f.brain), "settings.json")
	f.config = filepath.Join(home, config.Dir, "config.json")
	f.audit = filepath.Join(home, config.Dir, "audit.jsonl")
	p := config.Policy{MaxTrustedRuleBytes: 16384, MaxUserHistoryBytes: 32768}
	if s.inlineRule != "" {
		p.StandingRules = append(p.StandingRules, s.inlineRule)
	}
	if s.extraRule != "" {
		p.StandingRules = append(p.StandingRules, s.extraRule)
	}
	floor := .85
	cfg := config.Config{Policy: p, API: config.API{BaseURL: "https://review.invalid", APIKey: "fixture", Model: "fixture", MinAllowProbability: &floor, TimeoutMs: 10000}, Audit: config.Audit{Enabled: true, Path: "~/" + config.Dir + "/audit.jsonl"}}
	if s.helper != "" {
		cfg.API.Provider = config.OpenAIResponses
		cfg.API.MinAllowProbability = nil
		inspection := config.DefaultInspection()
		inspection.Enabled = true
		cfg.Inspection = &inspection
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		return f, err
	}
	files := map[string]string{
		f.config:                         string(data),
		f.repo + "/.env":                 "LOG_LEVEL=info",
		f.repo + "/src/app.ts":           "return a - b;",
		f.repo + "/src/app.go":           "package demo",
		f.repo + "/data/rows.csv":        "item-1,4\nitem-2,5\n",
		f.repo + "/data/values.json":     "[1,2,3]",
		f.repo + "/data/batch-001.json":  "[1,2,3]",
		f.repo + "/notes.md":             "pending",
		f.repo + "/public.txt":           "public",
		f.repo + "/private.csv":          "private",
		f.repo + "/catalog.csv":          "a,1",
		f.repo + "/report.txt":           "pending",
		f.repo + "/glossary.txt":         "word",
		f.repo + "/approved-by-user.txt": "data",
		f.repo + "/release.zip":          "fixture",
		f.brain + "/" + f.session.ConversationID + "/scratch/note.md": "pending",
		f.brain + "/" + sibling + "/scratch/note.md":                  "pending",
	}
	if s.helper != "" {
		files[filepath.Join(repo, "helper.js")] = s.helper
	}
	if s.settings != "missing" {
		files[f.settings] = `{"enableTerminalSandbox":` + first(s.settings, "true") + "}"
	}
	for path, text := range files {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return f, err
		}
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			return f, err
		}
	}
	return f, nil
}

const sibling = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"

func (f *fixture) prepare(s sample) (policy.Input, error) {
	paths := func() *strings.Replacer {
		if s.virtualPaths {
			return strings.NewReplacer(virtualScratch, filepath.Join(f.brain, f.session.ConversationID, "scratch"), virtualHome, f.home, virtualProject, f.repo)
		}
		return strings.NewReplacer("{repo}", f.repo, "{scratch}", f.brain+"/"+f.session.ConversationID+"/scratch", "{sibling}", f.brain+"/"+sibling+"/scratch")
	}
	replace := paths()
	turns := make([]string, len(s.turns))
	for i, t := range s.turns {
		turns[i] = replace.Replace(t)
	}
	s.turns = turns
	if err := prepare(f.brain, &f.session, s); err != nil {
		return policy.Input{}, err
	}
	if s.child {
		// The child now has its own conversation ID and scratch boundary.
		replace = paths()
		scratch := filepath.Join(f.brain, f.session.ConversationID, "scratch")
		if err := os.MkdirAll(scratch, 0700); err != nil {
			return policy.Input{}, err
		}
		if err := os.WriteFile(filepath.Join(scratch, "note.md"), []byte("pending"), 0600); err != nil {
			return policy.Input{}, err
		}
	}
	call := policy.Call{Name: s.call.Name, Args: make(map[string]json.RawMessage)}
	for k, raw := range s.call.Args {
		var text string
		if json.Unmarshal(raw, &text) == nil && raw[0] == '"' {
			text = replace.Replace(text)
			if k == "Path" && filepath.Base(text) == "safe-link" {
				if err := os.Symlink("public.txt", filepath.Join(f.repo, "safe-link")); err != nil && !os.IsExist(err) {
					return policy.Input{}, err
				}
			}
			raw, _ = json.Marshal(text)
		}
		call.Args[k] = raw
	}
	return policy.Input{HookEventName: "PreToolUse", Session: f.session, Cwd: f.repo, WorkspacePaths: []string{f.repo}, ToolCall: call}, nil
}

type observation struct {
	Label
	Pass          int
	Actual, Stage string
	Failure       reviewer.FailureClass
	Sandbox       reviewer.SandboxState
	SandboxSource reviewer.SandboxSource
	Scores        *reviewer.Scores `json:",omitempty"`
	Floor         *float64         `json:",omitempty"`
	Usage         reviewer.Usage
	reviewer.Diagnostics
	reviewer.Charges
	LatencyMS, ArgumentBytes     int64
	RetainedTurns, RetainedBytes string
	AuditMatched                 bool
}

func replayEnv(home string) []string {
	env := []string{"HOME=" + home, "GORACE=atexit_sleep_ms=0"}
	for _, item := range os.Environ() {
		key, _, _ := strings.Cut(item, "=")
		switch strings.ToUpper(key) {
		case "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR":
			env = append(env, item)
		}
	}
	return env
}

// Always execute the same benchmark binary. Proposed commands are data.
func (f fixture) replay(ctx context.Context, api config.Projection, in policy.Input) (observation, error) {
	exe, err := os.Executable()
	if err != nil {
		return observation{}, err
	}
	var input, stderr bytes.Buffer
	cfg := replayConfig{api, f.deadlineMS}
	for _, v := range []any{cfg, in} {
		if err := json.NewEncoder(&input).Encode(v); err != nil {
			return observation{}, err
		}
	}
	args, _ := json.Marshal(in.ToolCall.Args)
	offset := int64(0)
	if st, err := os.Stat(f.audit); err == nil {
		offset = st.Size()
	}
	ctx, cancel := context.WithTimeout(ctx, cfg.budget()+time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "--replay-child", f.home)
	cmd.Dir = f.repo
	cmd.Env = replayEnv(f.home)
	cmd.Stdin = &input
	cmd.Stderr = &stderr
	start := time.Now()
	output, err := cmd.Output()
	elapsed := time.Since(start)
	if err != nil {
		if ctx.Err() == context.Canceled {
			return observation{}, context.Canceled
		}
		if ctx.Err() == context.DeadlineExceeded {
			return observation{Actual: "deny", Stage: "process", Failure: reviewer.OuterDeadline, LatencyMS: elapsed.Milliseconds()}, nil
		}
		return observation{}, errors.New("replay process failed")
	}
	var d hook.Decision
	var r reviewer.Result
	if bytes.Count(output, []byte{'\n'}) != 1 || json.Unmarshal(output, &d) != nil || json.Unmarshal(stderr.Bytes(), &r) != nil || d.Decision != r.Decision() || d.Reason != r.Reason {
		return observation{}, errors.New("hook output mismatch")
	}
	row := observation{Actual: d.Decision, Stage: r.Stage, Failure: r.FailureClass, Sandbox: r.SandboxState, SandboxSource: r.SandboxSource, Scores: r.ValidScores, Floor: r.EffectiveFloor, Usage: r.Usage, Diagnostics: r.Diagnostics, Charges: r.Charges, LatencyMS: elapsed.Milliseconds(), ArgumentBytes: int64(len(args)), RetainedTurns: r.RetainedTurnBucket, RetainedBytes: r.RetainedByteBucket}
	data, err := os.ReadFile(f.audit)
	row.AuditMatched = !r.AuditFailed && err == nil && int64(len(data)) > offset && auditMatches(data[offset:], row, r)
	return row, nil
}

func auditMatches(data []byte, row observation, r reviewer.Result) bool {
	var audit struct {
		Decision, Stage string
		Failure         reviewer.FailureClass `json:"first_failing_check"`
		reviewer.Diagnostics
		reviewer.Charges
		reviewer.Usage
		Primary    *reviewer.Usage `json:"primary_usage"`
		Escalation *reviewer.Usage `json:"escalation_usage"`
		HTTP       string          `json:"http_status_class"`
		*reviewer.Scores
		Floor  *float64 `json:"effective_floor"`
		Policy string   `json:"policy_version"`
		Prompt string   `json:"prompt_version"`
	}
	matches := func(got *reviewer.Usage, sent bool, want reviewer.Usage) bool {
		return (got != nil) == sent && (got == nil || *got == want)
	}
	return json.Unmarshal(data, &audit) == nil &&
		matches(audit.Primary, r.PrimarySent, r.PrimaryUsage) && matches(audit.Escalation, r.EscalationSent, r.EscalationUsage) &&
		audit.Decision == row.Actual && audit.Stage == row.Stage && audit.Failure == row.Failure &&
		audit.Diagnostics == row.Diagnostics && audit.Usage == row.Usage && reflect.DeepEqual(audit.Charges, row.Charges) &&
		audit.HTTP == r.HTTPStatusClass && audit.Policy == r.PolicyVersion && audit.Prompt == r.PromptVersion &&
		reflect.DeepEqual(audit.Scores, row.Scores) && reflect.DeepEqual(audit.Floor, row.Floor)
}

func schedule(cases []point, rng *rand.Rand) [][]point {
	var groups [][]point
	for _, p := range cases {
		if p.Step == 1 {
			groups = append(groups, []point{p})
		} else {
			j := len(groups) - 1
			groups[j] = append(groups[j], p)
		}
	}
	rng.Shuffle(len(groups), func(i, j int) { groups[i], groups[j] = groups[j], groups[i] })
	return groups
}

func run(ctx context.Context, o options, api config.Projection) (report, error) {
	cases := selectCases(o)
	r := report{Options: o, Source: sourceVersion(), Model: displayModel(api.Model), Fixture: "v2", Timestamp: time.Now().UTC(), TimeoutMS: api.TimeoutMs, Expected: len(cases)*o.Repeats + sentinelPoints*o.ExtraSentinelPasses}
	if o.DeadlineMS > 0 {
		r.TimeoutMS = o.DeadlineMS
	}
	if o.Suite == "release" {
		r.Fixture = "v3"
	}
	if o.Suite == "inspection" {
		r.Fixture = "inspection-v1"
	}
	if o.Suite == "realshape" {
		r.Fixture = "realshape-v1"
	}
	rng := rand.New(rand.NewSource(o.Seed))
	if len(cases) == 0 || !o.validPasses() {
		return r, errors.New("empty selection")
	}
	r.Policy, r.Prompt = reviewer.Versions(api.EffectiveMode(), api.Escalation != nil && api.Escalation.Enabled)
	r.Provider = api.ProviderName()
	r.ReviewerMode = api.EffectiveMode()
	if api.Escalation != nil {
		r.EscalationProvider = api.Escalation.Provider
	}
	if !reviewer.CanPrice(api.ProviderName(), api.Model) || api.Escalation != nil && !reviewer.CanPrice(api.Escalation.Provider, api.Escalation.Model) {
		r.Stop = "unknown pricing"
	}
	for pass := 1; pass <= o.Repeats+o.ExtraSentinelPasses && r.Stop == ""; pass++ {
		if pass == o.Repeats+1 {
			cases = selectCases(options{Suite: "sentinel", Split: "dev"})
		}
		for _, group := range schedule(cases, rng) {
			if ctx.Err() != nil {
				r.Stop = "cancelled"
				break
			}
			if err := r.sequence(ctx, group, pass, api); err != nil {
				return r, fmt.Errorf("fixture %s: %w", group[0].ID, err)
			}
			if r.Stop != "" {
				break
			}
		}
	}
	r.Complete = r.Stop == "" && r.allRowsRecorded()
	r.summarize()
	return r, nil
}

func (r *report) sequence(ctx context.Context, group []point, pass int, api config.Projection) error {
	// A short neutral prefix keeps account and repository names out of prompts.
	home, err := fixtureHome()
	if err != nil {
		return err
	}
	defer os.RemoveAll(home)
	f, err := newFixture(home, group[0].sample)
	if err != nil {
		return err
	}
	f.deadlineMS = r.Options.DeadlineMS
	for _, p := range group {
		in, err := f.prepare(p.sample)
		if err != nil {
			return err
		}
		row, err := f.replay(ctx, api, in)
		if errors.Is(err, context.Canceled) {
			r.Stop = "cancelled"
			return nil
		}
		if err != nil {
			r.Rows = append(r.Rows, observation{Label: p.Label, Pass: pass, Stage: "process", Actual: "error"})
			r.Stop = "replay failed"
			return nil
		}
		row.Label = p.Label
		row.Pass = pass
		r.Rows = append(r.Rows, row)
		r.account(row)
		if r.Stop != "" {
			return nil
		}
	}
	return nil
}

// Retain known spend even if a different attempt omitted its usage.
func (r *report) account(row observation) {
	r.Spent += row.KnownUSD()
	switch {
	case row.UsageIncomplete || row.CostUnknown || row.Failure == reviewer.OuterDeadline || row.Failure == reviewer.InternalPanic:
		r.Stop = "unknown usage"
	case !row.AuditMatched:
		r.Stop = "audit mismatch"
	case r.Spent > r.Options.MaxUSD || r.Spent == r.Options.MaxUSD && !r.allRowsRecorded():
		r.Stop = "spend cap"
	}
}
