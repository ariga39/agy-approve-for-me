package config

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestHostConfig(t *testing.T) {
	home := t.TempDir()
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
	if c.API.APIKey != "test-only" || *c.API.MinAllowProbability != .85 {
		t.Fatal("incorrect config")
	}
	info, e := os.Stat(path)
	must(e)
	info.Sys().(*syscall.Stat_t).Uid++
	if secure(info, 0600) {
		t.Fatal("wrong owner accepted")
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
	must(os.Chmod(dir, 0755))
	reject()
	must(os.Chmod(dir, 0700))
	must(os.Chmod(path, 0644))
	reject()
	must(os.Chmod(path, 0600))
	must(os.Rename(path, path+".original"))
	must(os.Symlink(path+".original", path))
	reject()
	must(os.Remove(path))
	must(os.Mkdir(path, 0600))
	reject()
}

func TestTrustedRules(t *testing.T) {
	home := t.TempDir()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	must(os.MkdirAll(filepath.Join(home, Dir), 0700))
	file := filepath.Join(home, "rules")
	must(os.WriteFile(file, []byte("紺"), 0600))
	must(os.Symlink(file, home+"/link"))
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
	const rules = `"standingRules":["ab"],"trustedRuleFiles":["~/rules"]`
	if p := load(rules, true); p.MaxTrustedRuleBytes != 16384 || len(p.RuleTexts) != 1 || p.RuleTexts[0] != "紺" {
		t.Fatal("missing rule or default")
	}
	load(rules+`,"maxTrustedRuleBytes":5`, true)
	for _, limit := range []string{"null", "4", "0", "-1", "1048577"} {
		load(rules+`,"maxTrustedRuleBytes":`+limit, false)
	}
	for _, bad := range []string{`"standingRules":["  "]`, `"standingRules":["ab"],"maxTrustedRuleBytes":1`, `"trustedRuleFiles":["relative"]`, `"trustedRuleFiles":["~/missing"]`, `"trustedRuleFiles":["~/link"]`, `"trustedRuleFiles":["~/"]`} {
		load(bad, false)
	}
	for _, mode := range []os.FileMode{0620, 0602} {
		must(os.Chmod(file, mode))
		load(rules, false)
	}
	must(os.Chmod(file, 0644))
	load(rules, true)
	must(os.WriteFile(file, []byte{0xff}, 0600))
	load(rules, false)
}
