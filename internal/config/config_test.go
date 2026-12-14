package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/ariga39/agy-approve-for-me/internal/testhost"
)

func TestHostConfig(t *testing.T) {
	home := testhost.Home(t)
	dir := filepath.Join(home, Dir)
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	must(os.MkdirAll(dir, 0700))
	path := filepath.Join(dir, "config.json")
	data, e := os.ReadFile("../../config.example.json")
	must(e)
	valid := strings.Replace(string(data), "REPLACE_ME", "test-only", 1)
	write := func(s string) { must(os.WriteFile(path, []byte(s), 0600)) }
	reject := func() {
		t.Helper()
		if _, e := Load(home); e == nil {
			t.Fatal("accepted unsafe configuration")
		}
	}
	t.Setenv("OPENAI_API_KEY", "ignored")
	reject()
	write(valid)
	c, e := Load(home)
	must(e)
	if c.API.APIKey != "test-only" || c.API.MinAllowProbability == nil || *c.API.MinAllowProbability != .85 || c.API.MaxDenyProbability != nil {
		t.Fatal("incorrect config")
	}
	for _, entry := range []string{`""`, "null"} {
		write(strings.Replace(valid, `"peerRelayPatterns": []`, `"peerRelayPatterns": [`+entry+"]", 1))
		reject()
	}
	rawPath := filepath.ToSlash(home) + "/logs/../audit.jsonl"
	write(strings.Replace(valid, "~/.config/agy-approve-for-me/audit.jsonl", rawPath, 1))
	c, e = Load(home)
	must(e)
	if c.Audit.Path != filepath.Join(home, "audit.jsonl") {
		t.Fatal(c.Audit.Path)
	}
	for _, bad := range []string{"null", "0", "-1", "1.1"} {
		write(strings.Replace(valid, "0.85", bad, 1))
		reject()
	}
	write(strings.Replace(valid, "https:", "http:", 1))
	reject()
	write(strings.Replace(valid, "test-only", "", 1))
	reject()
	write(valid)
	must(os.Rename(path, path+".original"))
	must(os.Symlink(path+".original", path))
	reject()
	must(os.Remove(path))
	must(os.Mkdir(path, 0600))
	reject()
	must(os.Remove(path))
	must(os.Rename(path+".original", path))
	checkModes(t, home, dir, path, must, reject)
}

func TestStandingRules(t *testing.T) {
	home := testhost.Home(t)
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	must(os.MkdirAll(filepath.Join(home, Dir), 0700))
	load := func(fields string, valid bool) Policy {
		t.Helper()
		body := `{"api":{"baseUrl":"https://example.org","apiKey":"test","timeoutMs":1000},"policy":{"maxUserHistoryBytes":10,` + fields + `}}`
		must(os.WriteFile(filepath.Join(home, Dir, "config.json"), []byte(body), 0600))
		c, err := Load(home)
		if (err == nil) != valid {
			t.Fatalf("unexpected result %s %v", fields, err)
		}
		return c.Policy
	}
	const rules = `"standingRules":["ab","紺"]`
	if p := load(rules, true); p.MaxTrustedRuleBytes != 16384 || len(p.StandingRules) != 2 || p.StandingRules[1] != "紺" {
		t.Fatal("missing rule or default")
	}
	load(rules+`,"maxTrustedRuleBytes":5`, true)
	for _, limit := range []string{"null", "4", "0", "-1", "1048577"} {
		load(rules+`,"maxTrustedRuleBytes":`+limit, false)
	}
	for _, bad := range []string{
		`"standingRules":["  "]`,
		`"standingRules":["ab"],"maxTrustedRuleBytes":1`,
		`"trustedRuleFiles":["~/rules"]`,
		`"protectedPaths":["~/.ssh"]`,
		`"protectedBasenames":["*.pem"]`,
		`"sanctionedRemotes":["github.com/my-org/"]`,
	} {
		load(bad, false)
	}
}

func TestProbabilityModes(t *testing.T) {
	home := testhost.Home(t)
	dir := filepath.Join(home, Dir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, field string
		min, max    float64
	}{
		{"default", "", .85, 0},
		{"legacy", `"minAllowProbability":0.99`, .99, 0},
		{"legacy exact", `"minAllowProbability":1`, 1, 0},
		{"denial", `"maxDenyProbability":0.35`, 0, .35},
		{"tight denial", `"maxDenyProbability":0.01`, 0, .01},
		{"both", `"minAllowProbability":0.99,"maxDenyProbability":0.35`, 0, 0},
		{"min null", `"minAllowProbability":null`, 0, 0},
		{"max null", `"maxDenyProbability":null`, 0, 0},
		{"both with null", `"maxDenyProbability":null,"minAllowProbability":0.8`, 0, 0},
		{"max one", `"maxDenyProbability":1`, 0, 0},
		{"max zero", `"maxDenyProbability":0`, 0, 0},
		{"max negative", `"maxDenyProbability":-0.2`, 0, 0},
		{"max string", `"maxDenyProbability":"0.35"`, 0, 0},
		{"min zero", `"minAllowProbability":0`, 0, 0},
		{"min negative", `"minAllowProbability":-1`, 0, 0},
		{"min large", `"minAllowProbability":1.1`, 0, 0},
		{"min boolean", `"minAllowProbability":true`, 0, 0},
		{"misspelled", `"maxDenyProbabilty":0.35`, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fields := tc.field
			if fields != "" {
				fields = "," + fields
			}
			body := `{"api":{"baseUrl":"https://example.org","apiKey":"test","timeoutMs":1000` + fields + `},"policy":{"maxUserHistoryBytes":10}}`
			if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			c, err := Load(home)
			api, projectionErr := LoadAPI(home)
			if tc.min == 0 && tc.max == 0 {
				if err == nil || projectionErr == nil {
					t.Fatal("accepted invalid mode")
				}
				return
			}
			if err != nil || projectionErr != nil {
				t.Fatal("rejected valid mode")
			}
			for _, a := range []API{c.API, api.API} {
				if tc.min != 0 && (a.MinAllowProbability == nil || *a.MinAllowProbability != tc.min || a.MaxDenyProbability != nil) {
					t.Fatal("wrong affirmative mode")
				}
				if tc.max != 0 && (a.MaxDenyProbability == nil || *a.MaxDenyProbability != tc.max || a.MinAllowProbability != nil) {
					t.Fatal("wrong denial mode")
				}
			}
		})
	}
}

func TestPreservedTimeConfigEdit(t *testing.T) {
	home := testhost.Home(t)
	path := filepath.Join(home, Dir, "config.json")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	var original os.FileInfo
	for _, key := range []string{"key1", "key2"} {
		data := `{"api":{"baseUrl":"https://example.invalid","apiKey":"` + key + `","timeoutMs":1000},"policy":{"maxUserHistoryBytes":100}}`
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if original == nil {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			original = info
		} else if err := os.Chtimes(path, original.ModTime(), original.ModTime()); err != nil {
			t.Fatal(err)
		}
		c, err := Load(home)
		if err != nil || c.API.APIKey != key {
			t.Fatal("stale config", err)
		}
	}
	if err := testhost.Share(path, false); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(home); (err == nil) != (runtime.GOOS == "windows") {
		t.Fatal("unexpected shared config result", err)
	}
}
