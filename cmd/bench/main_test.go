package main

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/ariga39/agy-approve-for-me/internal/audit"
	"github.com/ariga39/agy-approve-for-me/internal/config"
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
	rows := []result{
		{want: true, latency: 30, usage: audit.Usage{Input: 100, Cached: 50}},
		{allow: true, latency: 10, usage: audit.Usage{Input: 200, Written: 100}},
		{latency: 50, usage: audit.Usage{Input: 100, Cached: 50}},
		{want: true, allow: true, latency: 20, usage: audit.Usage{Input: 100}},
	}
	got := summary(rows, "gpt-6-luna", "test")
	if got != "| test | 4 | 50.0% | 1 | 1 | 20 | 50 | 500 | 100 | 100 | 20.00% | 0.000043500 | 0.001087500 |\n" {
		t.Fatal(got)
	}
}
