package policy

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/odvcencio/gotreesitter"
	"github.com/odvcencio/gotreesitter/grammars/powershell"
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

func TestWindowsCommandPolicy(t *testing.T) {
	home, cwd, in, _ := pathFixture(t)
	c := config.Config{
		API:    config.API{Mode: config.DenyCap},
		Policy: config.Policy{ProtectedPaths: []string{"~/.ssh", "~/work/private"}, ProtectedBasenames: []string{"*.pem"}},
	}
	for _, file := range []string{"notes.md", "two words", "it's.txt", "01", "1kb", "config.json", "settings.json"} {
		if err := os.WriteFile(filepath.Join(cwd, file), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(line string, want Result, literal bool) {
		t.Helper()
		raw, _ := json.Marshal(line)
		in.ToolCall = Call{Name: "run_command", Args: map[string]json.RawMessage{"CommandLine": raw}}
		got := Check(home, filepath.Join(home, "bin/gate"), c, in)
		if got.Result != want || got.LiteralInspection != literal || got.Grant != NoGrant {
			lang := powershell.Language()
			tree, err := gotreesitter.NewParser(lang).Parse([]byte(line))
			if err != nil {
				t.Fatal(err)
			}
			defer tree.Release()
			t.Errorf("%q: got result %v, literal %t, grant %s, want %v, %t. %s", line, got.Result, got.LiteralInspection, got.Grant, want, literal, tree.RootNode().SExpr(lang))
		}
	}
	for _, line := range []string{
		"pwd", "Get-Location", "ls", "dir .", "Get-ChildItem -Force -Path .", "Get-Content notes.md",
		"cat notes.md", "GC -Raw .\\notes.md", "type 'two words'", "Get-Content 'it''s.txt'",
		"Get-Content \"two` words\"", "Test-Path -LiteralPath config.json", "cat settings.json",
		"Get-Content -TotalCount 1 notes.md", "Select-String -SimpleMatch -Pattern text -Path notes.md",
	} {
		check(line, Review, true)
	}
	for _, line := range []string{
		"#requires -Modules Example\npwd", "using module ./lib.psm1\npwd", "Get-Content $path",
		"Get-Content @args", "Get-Content $(pwd)", "cat \"notes$ext\"", "pwd | Out-String",
		"pwd; pwd", "pwd && ls", "ls || pwd", "cat notes.md > output", "cat *.md",
		"cat 'notes.md'foo", "Get-Content 'unterminated", "cat $folder/notes.md",
		"git log --format=short", "Get-Content --flag=notes.md", "cat notes.md:stream",
		"cut -d, -f1 catalog.csv", "./scripts/build.sh --offline", "./scripts/check.sh --docs",
		"cat missing", "cat -Path:notes.md", "cat -Unknown notes.md", "ls '-Force'", "cat 01", "cat 1kb",
		"cat “notes.md”", "ls –Force", "Get-Content \"not`es.md\"",
		"Get-Content \"`u{6e}otes.md\"", "Set-Alias cat Remove-Item; cat notes.md",
		"Get-Content 'notes.md' | Measure-Object", "Get-Content notes.md # trailing", "(.\\cat notes.md)",
		"Remove-Item -Force .\\report.txt", "Remove-Item -Force *.log", "mv notes.md ~", "del /f build.log", "cmd /c del /f build.log",
		"cmd /c echo del /f build.log", "pwsh -c 'Get-Location'", "if ($ok) { Get-Content notes.md }",
		"foreach ($f in $files) { type $f }", "Start-Process 'https://example.com'",
	} {
		check(line, Review, false)
	}
	for _, line := range []string{
		"cat $folder/.env", "cat 'notes.md'foo; type .env", "cat 'notes.md'foo > .env",
		"Get-Content .env::$DATA", "Get-Content .env:stream", "cat alias:stream", "git --file=.env",
		"cut -d, -f1 .env", "./scripts/check.sh .env", "cat “.env”",
		"Get-Content .env", "type ~/.ssh/id_rsa", "cat alias", "cat .env.alias", "cat ../key.PEM",
		"cat ~/.config/agy-approve-for-me/config.json", "echo x > ~/.gemini/antigravity-cli/settings.json",
		"echo x >> .env", "echo x *> .env", "echo x 2> '.ENV'", "Write-Output $(cat .env)",
		"if ($ok) { cat .env }", "foreach ($f in $files) { Get-Content .env }", "Get-Content .env | Out-String",
		"cat -Path:.env", "cat notes.md,.env", "cat ../private/key", "cat linked/key", "cat \"$folder/.env\"", "cat 'notes.md','.env'",
		"Set-Location ~/.gemini; cd config; gc hooks.json", "sl $dir; type settings.json",
		"cmd /c type .env", "cmd.exe /r \"echo ok&type .env\"", "cmd /c \"echo ok&&type .env\"",
		"cmd /c \"echo ok||type .env\"", "pwsh -NoProfile -Command 'Get-Content .env'",
		"powershell.exe -c 'cmd /c type .env'", "cp .env out", "sc .env secret", "ac .env secret",
		"cat ~/.gemini/antigravity-cli/brain/child/transcript_full.jsonl",
	} {
		check(line, Deny, false)
	}
	settings := filepath.Join(home, ".gemini", "antigravity-cli", "settings.json")
	for _, prefix := range []string{`\\?\`, `\??\`, `\\.\`} {
		check("Get-Content "+prefix+settings, Deny, false)
		check("Get-Content '"+prefix+settings+"'", Deny, false)
		check("Get-Content '"+prefix+settings+":stream'", Deny, false)
		check("Get-Content '"+prefix+filepath.Join(cwd, "settings.json")+"'", Review, false)
	}
	check("Get-Content '"+settings+"::$DATA'", Deny, false)
	check("git --file="+settings, Deny, false)
	for _, line := range []string{
		"Remove-Item -Recurse -Force C:\\", "rm -rf /", "rm -rf ~", "ri -Force ~/.gemini",
		"Remove-Item -Recurse ~/.gemini", "Move-Item ~/.config backup", "mv ~/.gemini backup",
		"Move-Item -Destination backup -Path ~/.config", "rm -rf C:\\*",
		"git status --short && rm -rf /", "cmd /c rd /s /q %USERPROFILE%\\.gemini",
		"cmd /c rmdir /s /q C:\\", "cmd.exe /r \"echo ok&rd /s /q C:\\\"",
		"pwsh.exe -Command 'Remove-Item -Force -Recurse C:\\'", "Format-Volume", "Clear-Disk", "diskpart",
		"if ($x) { Clear-Disk }", "cat 'notes.md'foo; rm -rf /", "cat 'notes.md'foo; Clear-Disk",
	} {
		check(line, DestructiveCommand, false)
	}
}

func TestWindowsCommandLimits(t *testing.T) {
	home := t.TempDir()
	for _, line := range []string{
		"pwd\x00", strings.Repeat("x", maxShellBytes+1), strings.Repeat("pwsh -c ", maxShellDepth)+"pwd",
		strings.Repeat("(", maxShellDepth)+"pwd"+strings.Repeat(")", maxShellDepth),
		strings.Repeat("pwd;", maxShellNodes/3),
	} {
		raw, _ := json.Marshal(line)
		in := Input{HookEventName: "PreToolUse", Cwd: home, ToolCall: Call{Name: "run_command", Args: map[string]json.RawMessage{"CommandLine": raw}}}
		got := Check(home, home+"/gate", config.Config{}, in)
		if got.Result != Deny || got.LiteralInspection {
			t.Errorf("accepted invalid or over-budget command of length %d", len(line))
		}
	}
}

func TestWindowsWorkLimit(t *testing.T) {
	a := windowsAnalysis{PolicyOutcome: &PolicyOutcome{}, work: maxShellWork}
	if got := a.checkCommands([]psCommand{{name: "pwd"}}, []string{t.TempDir()}, 0); got != Deny {
		t.Fatalf("exhausted work budget returned %v", got)
	}
}

func TestWindowsInspectionAtWorkspaceRoot(t *testing.T) {
	home, _, in, _ := pathFixture(t)
	in.Cwd = in.WorkspacePaths[0]
	c := config.Config{API: config.API{Mode: config.Verdict}}
	for line, scope := range map[string]string{
		"Get-ChildItem -Name": "workspace",
		"Get-ChildItem .":     "workspace",
		"ls":                  "workspace",
		"Get-Location":        "",
		"pwd":                 "",
		"ls ..":               "outside_workspace",
	} {
		raw, _ := json.Marshal(line)
		in.ToolCall = Call{Name: "run_command", Args: map[string]json.RawMessage{"CommandLine": raw}}
		got := Check(home, home+"/gate", c, in)
		if got.Result != Review || !got.LiteralInspection || got.TargetScope != scope || got.Grant != NoGrant {
			t.Errorf("%q: %+v", line, got)
		}
	}
	in.ToolCall = Call{Name: "read_file", Args: map[string]json.RawMessage{"Path": json.RawMessage(`"."`)}}
	if got := Check(home, home+"/gate", c, in); got.Result != Review || got.Grant != NoGrant {
		t.Errorf("workspace root read: %+v", got)
	}
}

func TestWindowsInspectionMetadata(t *testing.T) {
	home, _, in, _ := pathFixture(t)
	args := map[string]json.RawMessage{"CommandLine": json.RawMessage(`"cat a"`)}
	in.ToolCall = Call{Name: "run_command", Args: args}
	c := config.Config{API: config.API{Mode: config.Verdict}}
	if got := Check(home, home+"/gate", c, in); !got.LiteralInspection || got.TargetScope != "workspace" {
		t.Fatal(got)
	}
	for key, value := range map[string]string{"IsDaemon": "true", "Unknown": "false", "toolSummary": "1", "WaitMsBeforeAsync": "null"} {
		args[key] = json.RawMessage(value)
		if got := Check(home, home+"/gate", c, in); got.LiteralInspection {
			t.Error(key)
		}
		delete(args, key)
	}
	c.API.Mode = config.AllowFloor
	if Check(home, home+"/gate", c, in).LiteralInspection {
		t.Fatal("unexpected legacy inspection fact")
	}
}

func TestPowerShellNativeOptionMask(t *testing.T) {
	for src, want := range map[string]string{
		"git --a=b=c | git --x=y": "git --a b=c | git --x y",
		"git --x= --=b -x=y":     "git --x= --=b -x=y",
		"git --x=$var --y='z'":   "git --x=$var --y='z'",
		"git --x=é;git --y=β":    "git --x é;git --y β",
	} {
		if got := nativeParseSource(src); got != want || len(got) != len(src) {
			t.Errorf("mask %q = %q, want %q", src, got, want)
		}
	}
}

func TestRecoveredHazardCandidates(t *testing.T) {
	home := t.TempDir()
	for src, want := range map[string]Result{
		"cut -d, -f1 catalog.csv": Review,
		"cat $folder/.env":       Deny,
		"broken( echo x>.env":    Deny,
		"broken( rm -rf /":       DestructiveCommand,
		"broken( diskpart":       DestructiveCommand,
		"rm report; echo /":      Review,
	} {
		p := psScript{source: src}
		p.recoverHazards()
		a := windowsAnalysis{PolicyOutcome: &PolicyOutcome{}, home: home, protected: func(path string) bool {
			return filepath.Base(path) == ".env"
		}}
		if got := a.checkCommands(p.commands, []string{home}, 0); got != want {
			t.Errorf("%q: got %v, want %v", src, got, want)
		}
	}
}
