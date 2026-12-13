//go:build windows

package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/transcript"
)

func windowsOutcome(t *testing.T, home string, c config.Config, in Input, tool, key, value string) PolicyOutcome {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	in.ToolCall = Call{Name: tool, Args: map[string]json.RawMessage{key: raw}}
	return Check(home, filepath.Join(home, "bin", "gate.exe"), c, in)
}

func mustWindowsFile(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsStructuredPaths(t *testing.T) {
	home := t.TempDir()
	cwd := filepath.Join(home, "work")
	const id = "11111111-1111-1111-1111-111111111111"
	brain := filepath.Join(home, ".gemini", "antigravity-cli", "brain")
	for _, file := range []string{
		filepath.Join(cwd, "sub", "a"),
		filepath.Join(home, "private", "key"),
		filepath.Join(cwd, ".env"),
		filepath.Join(cwd, ".env.example"),
	} {
		mustWindowsFile(t, file)
	}
	c := config.Config{}
	c.Policy.ProtectedPaths = []string{`%USERPROFILE%\private`, "~/.ssh"}
	c.Policy.ProtectedBasenames = []string{"*.pem"}
	in := Input{
		HookEventName: "PreToolUse", Cwd: cwd, WorkspacePaths: []string{cwd},
		Session: transcript.Session{ConversationID: id, TranscriptPath: transcript.Log(brain, id)},
	}
	volume := filepath.VolumeName(cwd)
	for _, path := range []string{
		volume + "relative", volume, `\\server\share\file`,
		`\\?\` + cwd + `\sub\a`, `\\.\PhysicalDrive0`, `\??\` + cwd + `\sub\a`,
		cwd + `\sub\..\secret`, cwd + `\x. \a`, filepath.Join(cwd, "sub", "a") + ":stream",
		filepath.Join(cwd, "sub", "a") + ".", filepath.Join(cwd, "sub", "a") + " ",
		`\work\file`, `%OTHERPROFILE%\secret`,
		filepath.Join(cwd, "NUL"), filepath.Join(cwd, "CON.txt"),
		filepath.Join(cwd, "missing", "NUL"), filepath.Join(cwd, "missing", "CON.txt"),
	} {
		if got := windowsOutcome(t, home, c, in, "read_file", "Path", path); got.Result != Deny {
			t.Errorf("structured path %q: %+v", path, got)
		}
	}
	for _, path := range []string{
		`sub\a`, `sub/a`, cwd + `/sub\a`, filepath.Join(cwd, "sub", "a"),
		`%USERPROFILE%\work\sub\a`, `~/work/sub/a`,
		strings.ReplaceAll(cwd, `\`, `/`) + `/sub/a`,
	} {
		if got := windowsOutcome(t, home, c, in, "read_file", "Path", path); got.Result != Review {
			t.Errorf("literal path %q: %+v", path, got)
		}
	}
	for _, path := range []string{
		strings.ToUpper(filepath.Join(home, "private", "key")),
		filepath.Join(cwd, "CONFIG.JSON"), filepath.Join(cwd, "Hooks.Json"), filepath.Join(cwd, "SETTINGS.json"), filepath.Join(cwd, ".ENV"), filepath.Join(cwd, ".env.local"),
		filepath.Join(cwd, "key.PEM"),
		strings.ToUpper(transcript.Log(brain, id)),
		filepath.Join(brain, id, ".SYSTEM_GENERATED", "logs", "TRANSCRIPT_FULL.JSONL"),
		filepath.Join(home, "bin", "gate.exe"),
	} {
		if got := windowsOutcome(t, home, c, in, "read_file", "Path", path); got.Result != Deny {
			t.Errorf("protected path %q: %+v", path, got)
		}
	}
	for _, path := range []string{filepath.Join(cwd, ".ENV.EXAMPLE"), filepath.Join(home, "work-other", "a")} {
		if got := windowsOutcome(t, home, c, in, "read_file", "Path", path); got.Result != Review {
			t.Errorf("ordinary path %q: %+v", path, got)
		}
	}
}

func TestWindowsStandingGrants(t *testing.T) {
	home := t.TempDir()
	const id = "11111111-1111-1111-1111-111111111111"
	const other = "22222222-2222-2222-2222-222222222222"
	brain := filepath.Join(home, ".gemini", "antigravity-cli", "brain")
	scratch := filepath.Join(brain, id, "scratch")
	sibling := filepath.Join(brain, other, "scratch")
	work := filepath.Join(home, "work")
	for _, file := range []string{
		filepath.Join(scratch, "note"),
		filepath.Join(scratch, ".env"),
		filepath.Join(scratch, "private", "data"),
		filepath.Join(scratch, "rules"),
		filepath.Join(sibling, "note"),
		filepath.Join(work, "note"),
	} {
		mustWindowsFile(t, file)
	}
	c := config.Config{API: config.API{Provider: config.OpenAIResponses, Mode: config.Verdict}}
	c.Policy.ProtectedBasenames = []string{"*.pem"}
	c.Policy.ProtectedPaths = []string{filepath.Join(scratch, "private")}
	c.Policy.TrustedRuleFiles = []string{filepath.Join(scratch, "rules")}
	in := Input{
		HookEventName: "PreToolUse", Cwd: scratch, WorkspacePaths: []string{work},
		Session: transcript.Session{ConversationID: id, TranscriptPath: transcript.Log(brain, id)},
	}
	check := func(tool, path string) PolicyOutcome {
		t.Helper()
		return windowsOutcome(t, home, c, in, tool, "Path", path)
	}
	for _, path := range []string{"note", filepath.Join(scratch, "note"), filepath.Join(scratch, "new", "sub")} {
		for _, tool := range []string{"read_file", "write_file", "edit_file"} {
			if got := check(tool, path); got.Result != Review || got.Grant != SessionScratch {
				t.Errorf("%s %q: %+v", tool, path, got)
			}
		}
	}
	for _, path := range []string{
		filepath.Join(sibling, "note"), "..\\..\\" + other + "\\scratch\\note",
		".env", "key.pem", "private\\data", "rules",
		".system_generated\\log", "transcript_full.jsonl", "sub\\transcript.jsonl",
	} {
		for _, tool := range []string{"read_file", "write_file", "edit_file"} {
			if got := check(tool, path); got.Result != Deny || got.Grant != NoGrant {
				t.Errorf("%s %q: %+v", tool, path, got)
			}
		}
	}
	if got := check("write_file", "..\\outside"); got.Result != Deny || got.Grant != NoGrant {
		t.Fatalf("scratch parent write: %+v", got)
	}
	if got := check("read_file", filepath.Join(work, "note")); got.Result != Review || got.Grant != WorkspaceRead || got.TargetScope != "workspace" {
		t.Fatalf("workspace read: %+v", got)
	}
	in.WorkspacePaths = []string{`%USERPROFILE%\work`}
	if got := check("read_file", filepath.Join(work, "note")); got.Result != Review || got.Grant != WorkspaceRead || got.TargetScope != "workspace" {
		t.Fatalf("workspace environment root: %+v", got)
	}
	in.WorkspacePaths = []string{"~/work"}
	if got := check("read_file", filepath.Join(work, "note")); got.Result != Review || got.Grant != WorkspaceRead || got.TargetScope != "workspace" {
		t.Fatalf("workspace home root: %+v", got)
	}
	in.WorkspacePaths = []string{work}
	if got := check("write_file", filepath.Join(work, "note")); got.Result != Review || got.Grant != NoGrant {
		t.Fatalf("workspace write: %+v", got)
	}
	if got := check("read_file", filepath.Join(home, "work-other", "a")); got.Result != Review || got.Grant != NoGrant {
		t.Fatalf("outside workspace: %+v", got)
	}
	for _, command := range []string{"pwd", "cat note", "type .env", "Get-Content .env", "rm -rf C:\\", "Remove-Item -Recurse -Force C:\\"} {
		got := windowsOutcome(t, home, c, in, "run_command", "CommandLine", command)
		if got.Result != Review || got.Grant != NoGrant || got.LiteralInspection {
			t.Errorf("windows command %q: %+v", command, got)
		}
	}
	if got := windowsOutcome(t, home, c, in, "custom_tool", "Cwd", transcript.Log(brain, id)); got.Result != Deny {
		t.Errorf("transcript cwd: %+v", got)
	}
}

func TestWindowsAmbiguousBoundaries(t *testing.T) {
	home := t.TempDir()
	cwd := filepath.Join(home, "work")
	mustWindowsFile(t, filepath.Join(cwd, "sub", "a"))
	const id = "11111111-1111-1111-1111-111111111111"
	in := Input{HookEventName: "PreToolUse", Cwd: cwd, WorkspacePaths: []string{cwd}, Session: transcript.Session{ConversationID: id}}

	c := config.Config{}
	c.Policy.ProtectedPaths = []string{`relative\secret`}
	if got := windowsOutcome(t, home, c, in, "read_file", "Path", `sub\a`); got.Result != Deny {
		t.Fatalf("ambiguous protected mapping: %+v", got)
	}
	if got := windowsOutcome(t, home, c, in, "run_command", "CommandLine", "pwd"); got.Result != Deny || got.Grant != NoGrant {
		t.Fatalf("command with ambiguous protected mapping: %+v", got)
	}

	c = config.Config{API: config.API{Provider: config.OpenAIResponses, Mode: config.Verdict}}
	in.WorkspacePaths = []string{`relative`, `\\server\share`}
	got := windowsOutcome(t, home, c, in, "read_file", "Path", `sub\a`)
	if got.Result != Review || got.Grant != NoGrant || got.TargetScope != "unknown" {
		t.Fatalf("unknown workspace boundary: %+v", got)
	}
	if within(`D:\work\file`, `C:\work`) || within(`C:\work2\file`, `C:\work`) {
		t.Fatal("path boundaries crossed a drive or sibling prefix")
	}

	for _, bad := range []string{`\\server\share`, `\\.\PhysicalDrive0`, `C:relative`, cwd + `\sub\..\escape`, cwd + `/sub.\a`} {
		in.Cwd = bad
		in.WorkspacePaths = nil
		if got := windowsOutcome(t, home, config.Config{}, in, "read_file", "Path", "note"); got.Result != Deny && got.Result != InvalidInput {
			t.Errorf("cwd %q: %+v", bad, got)
		}
	}
}
