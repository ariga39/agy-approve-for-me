package policy

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ariga39/agy-approve-for-me/internal/config"
)

func TestWindowsPaths(t *testing.T) {
	home := t.TempDir()
	work := filepath.Join(home, "work")
	if err := os.MkdirAll(filepath.Join(work, "sub"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"config.json", "hooks.json", "settings.json", "100%.txt", ".env.sample"} {
		if err := os.WriteFile(filepath.Join(work, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	alias := filepath.Join(home, "node_modules")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", alias, work).CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	c := config.Config{Policy: config.Policy{ProtectedBasenames: []string{"*.PEM"}}}
	in := Input{HookEventName: "PreToolUse", Cwd: alias, WorkspacePaths: []string{strings.ToUpper(alias)}}
	check := func(path string, result Result, grant BaselineGrant) {
		t.Helper()
		raw, _ := json.Marshal(path)
		in.ToolCall = Call{Name: "read_file", Args: map[string]json.RawMessage{"Path": raw}}
		got := Check(home+"\\", filepath.Join(alias, "hook.exe"), c, in)
		if got.Result != result || got.Grant != grant {
			t.Errorf("%q: %+v", path, got)
		}
	}
	for _, p := range []string{`sub/..\CONFIG.json`, `.\hooks.json`, "settings.json", "100%.txt", ".ENV.SAMPLE", `%userprofile%//work\config.json`, `~\\work//hooks.json`} {
		check(p, Review, WorkspaceRead)
	}
	for _, p := range []string{
		`\\server\share\file`, "//server/share", `\\?\C:\x`, `\\.\C:\x`, `\??\C:\x`, "C:foo", `\foo`, "/foo", "file:stream", "file::$DATA",
		".env.", ".env ", "sub./file", "sub /file", "CON", "nul.txt", "prn", "AUX", "com1", "LPT9.log", "sub/COM2/file",
		".ENV", ".ENV.LOCAL", "key.pem", "HOOK.EXE", `~\.CONFIG/agy-approve-for-me/CONFIG.json`, `%USERPROFILE%//.gemini/config/HOOKS.JSON`, `~//.GEMINI\antigravity-cli/settings.JSON`,
	} {
		check(p, Deny, NoGrant)
	}
	in.WorkspacePaths = []string{`C:work`, `\\server\share`, "missing"}
	check("config.json", Review, NoGrant)
}

func TestWindowsCommandsRemainOpaque(t *testing.T) {
	home := t.TempDir()
	c := config.Config{API: config.API{Mode: config.DenyCap}}
	for _, line := range []string{"Get-Content notes", "cat .env", "pwd", "rm -rf /"} {
		raw, _ := json.Marshal(line)
		in := Input{HookEventName: "PreToolUse", Cwd: home, ToolCall: Call{Name: "run_command", Args: map[string]json.RawMessage{"CommandLine": raw}}}
		if got := Check(home, home+"/gate", c, in); got.Result != Review || got.LiteralInspection || got.Grant != NoGrant {
			t.Fatal(line, got)
		}
	}
}
