package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/transcript"
)

func pathFixture(t *testing.T) (string, string, Input, func(string, string, string, Result)) {
	t.Helper()
	home := t.TempDir()
	root := home + "/work"
	cwd := root + "/sub"
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	for _, file := range []string{"work/sub/a", "work/sub/s", "work/sub/deep/nested/.env", "work/sub/.env.test", "work-other/a", "work/private/key", "work/key.pem"} {
		path := home + "/" + file
		must(os.MkdirAll(filepath.Dir(path), 0700))
		must(os.WriteFile(path, nil, 0600))
	}
	must(os.Symlink(".env.test", cwd+"/alias"))
	must(os.Symlink("a", cwd+"/.env.alias"))
	must(os.Symlink(home+"/work-other/a", cwd+"/outside"))
	must(os.Symlink(root+"/private", cwd+"/linked"))
	brain := home + "/.gemini/antigravity-cli/brain"
	in := Input{HookEventName: "PreToolUse", Cwd: cwd, WorkspacePaths: []string{root}, Session: transcript.Session{ConversationID: "child", RootConversationID: "root", TranscriptPath: transcript.Log(brain, "child")}}
	var c config.Config
	c.Policy.ProtectedPaths = []string{"~/work/private", "~/.ssh"}
	c.Policy.ProtectedBasenames = []string{"*.pem"}
	check := func(tool, key, value string, want Result) {
		t.Helper()
		raw, _ := json.Marshal(value)
		in.ToolCall = Call{Name: tool, Args: map[string]json.RawMessage{key: raw}}
		if got := Check(home, home+"/bin/gate", c, in).Result; got != want && !(want == Deny && got == DestructiveCommand) {
			t.Errorf("%s %s: got %v want %v", tool, value, got, want)
		}
	}
	return home, cwd, in, check
}

func TestPaths(t *testing.T) {
	home, _, in, check := pathFixture(t)
	brain := filepath.Join(home, ".gemini/antigravity-cli/brain")
	check("read_file", "Path", "a", Review)
	for _, p := range []string{"outside", "../../work-other/a", "missing"} {
		check("read_file", "Path", p, Review)
	}
	for _, p := range []string{"alias", ".env.alias", "deep/nested/.env", "linked/key", "linked/new", "../key.pem", "~/bin/gate", "~/.config/agy-approve-for-me/config.json", "~/.gemini/config/hooks.json", "~/.gemini/antigravity-cli/settings.json", in.TranscriptPath, transcript.Log(brain, "root"), filepath.Dir(transcript.Log(brain, "root")) + "/transcript.jsonl"} {
		check("read_file", "Path", p, Deny)
		check("write_file", "TargetFile", p, Deny)
	}
	check("write_file", "Path", brain+"/child/scratch/notes", Review)
	check("edit_file", "Path", "a", Review)
	if runtime.GOOS == "windows" {
		check("edit_file", "Path", "a/../b", Review)
	} else {
		check("edit_file", "Path", "a/../b", Deny)
	}
	check("custom_tool", "Cwd", "~/.ssh", Deny)
	var c config.Config
	for path, want := range map[string]Result{"a": Review, ".env": Deny, "~/.gemini/antigravity-cli/settings.json": Deny} {
		raw, _ := json.Marshal(path)
		in.ToolCall = Call{Name: "edit_file", Args: map[string]json.RawMessage{
			"Path": raw, "Target": json.RawMessage(`"const x = a/../b;\nreturn x;"`), "Replacement": json.RawMessage(`"return b;"`),
		}}
		if got := Check(home, home+"/bin/gate", c, in).Result; got != want {
			t.Errorf("edit %s: got %v want %v", path, got, want)
		}
	}
}

func TestStandingPermissions(t *testing.T) {
	home := t.TempDir()
	brain := filepath.Join(home, ".gemini/antigravity-cli/brain")
	const id = "11111111-1111-1111-1111-111111111111"
	sibling := brain + "/22222222-2222-2222-2222-222222222222/scratch"
	scratch := brain + "/" + id + "/scratch"
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	for _, dir := range []string{scratch, sibling, home + "/work"} {
		must(os.MkdirAll(dir, 0700))
	}
	for _, file := range []string{scratch + "/note", scratch + "/.env", sibling + "/note", home + "/work/note"} {
		must(os.WriteFile(file, nil, 0600))
	}
	must(os.Symlink(home+"/work", scratch+"/escape"))
	must(os.Symlink(scratch+"/.env", scratch+"/alias"))
	must(os.Symlink(scratch+"/note", scratch+"/alias.pem"))
	must(os.Symlink(scratch, home+"/alias"))
	in := Input{Session: transcript.Session{ConversationID: id}, HookEventName: "PreToolUse", Cwd: scratch, WorkspacePaths: []string{home}}
	c := config.Config{Policy: config.Policy{ProtectedBasenames: []string{"*.pem"}, ProtectedPaths: []string{scratch + "/private"}, TrustedRuleFiles: []string{scratch + "/rules"}}}
	check := func(tool, path string, want Result) {
		t.Helper()
		args := map[string]json.RawMessage{}
		if path != "" {
			args["Path"], _ = json.Marshal(path)
		}
		if tool == "run_command" {
			args["CommandLine"] = json.RawMessage(`"pwd"`)
		}
		in.ToolCall = Call{Name: tool, Args: args}
		if got := Check(home, home+"/bin/hook", c, in).Result; got != want {
			t.Errorf("%s %s got %v want %v", tool, path, got, want)
		}
	}
	for _, name := range []string{"ask_question", "update_steps"} {
		check(name, "", Allow)
		check(name, ".env", Deny)
	}
	for _, name := range []string{"unknown", "mcp__test__update_steps", "mcp__ask_question", "browser", "web_search", "spawn_subagent", "cancel_task", "run_command"} {
		check(name, "", Review)
	}
	for _, name := range []string{"read_file", "write_file", "edit_file"} {
		check(name, "note", Review)
		for _, path := range []string{sibling + "/note", ".env", "alias", "alias.pem", "key.pem", "private/data", "rules", ".system_generated/log", "transcript_full.jsonl", "sub/transcript.jsonl"} {
			check(name, path, Deny)
		}
		for _, path := range []string{scratch, home + "/alias/note", "escape/note", "../outside", "../scratch/note", "escape/new"} {
			check(name, path, Review)
		}
	}
	check("write_file", "new/sub/note", Review)
	if a := Check(home, home+"/bin/hook", c, in); a.Grant != SessionScratch {
		t.Fatal(a)
	}
	for _, path := range []string{sibling + "/note", scratch + "/.system_generated/data", scratch + "/transcript.jsonl", scratch + "/alias"} {
		extra, _ := json.Marshal(path)
		for _, tool := range []string{"write_file", "update_steps", "unknown"} {
			in.ToolCall = Call{Name: tool, Args: map[string]json.RawMessage{"Path": json.RawMessage(`"note"`), "DestinationFile": extra}}
			if a := Check(home, home+"/bin/hook", c, in); a.Result != Deny || a.Grant != NoGrant {
				t.Fatal(a)
			}
		}
	}
	check("read_file", home+"/work/note", Review)
	if a := Check(home, home+"/bin/hook", c, in); a.Grant != WorkspaceRead {
		t.Fatal(a)
	}
	check("read_file", "escape/note", Review)
	if a := Check(home, home+"/bin/hook", c, in); a.Grant != NoGrant {
		t.Fatal(a)
	}
	check("edit_file", home+"/work/note", Review)
	in.ConversationID = "../bad"
	check("write_file", "note", Deny)
	in.HookEventName = "PostToolUse"
	check("update_steps", "", InvalidInput)
}

func TestDeterministicPathFailure(t *testing.T) {
	home := t.TempDir()
	in := Input{HookEventName: "PreToolUse", Cwd: home}
	bad := json.RawMessage("42")
	protected := json.RawMessage(`".env"`)
	for _, tc := range []struct {
		first, second json.RawMessage
		want          Result
	}{
		{bad, protected, InvalidInput},
		{protected, bad, Deny},
	} {
		in.ToolCall = Call{Name: "write_file", Args: map[string]json.RawMessage{"SourceFile": tc.second, "DestinationFile": tc.first}}
		for range 32 {
			if got := Check(home, home+"/hook", config.Config{}, in).Result; got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		}
	}
}

func TestPathBoundaries(t *testing.T) {
	home := t.TempDir()
	const root = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	const child = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
	brain := home + "/.gemini/antigravity-cli/brain"
	parent := brain + "/" + root + "/scratch"
	work := home + "/workspace"
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, dir := range []string{parent, work, brain + "/" + child} {
		must(os.MkdirAll(dir, 0700))
	}
	must(os.WriteFile(parent+"/note", nil, 0600))
	must(os.WriteFile(work+"/file", nil, 0600))
	must(os.Symlink(work, home+"/alias"))
	must(os.Symlink(work+"/file", parent+"/escape"))
	must(os.Symlink("missing", work+"/dangling"))
	in := Input{Cwd: work, HookEventName: "PreToolUse", Session: transcript.Session{RootConversationID: root, ConversationID: child}, WorkspacePaths: []string{home + "/alias"}}
	c := config.Config{API: config.API{Mode: config.DenyCap}}
	check := func(tool, path string, extra string, want Result, grant BaselineGrant) {
		t.Helper()
		in.ToolCall = Call{Name: tool}
		if extra != "" {
			must(json.Unmarshal([]byte(extra), &in.ToolCall.Args))
		}
		if path != "" {
			if in.ToolCall.Args == nil {
				in.ToolCall.Args = map[string]json.RawMessage{}
			}
			in.ToolCall.Args["Path"], _ = json.Marshal(path)
		}
		got := Check(home, home+"/gate", c, in)
		if got.Result != want || got.Grant != grant || grant == WorkspaceRead && got.TargetScope != "workspace" {
			t.Errorf("%s %s %s: %+v", tool, path, extra, got)
		}
	}
	check("custom", "", "", Review, NoGrant)
	check("mcp__browser", "", `{"source":{"url":"https://example.com"},"destination":{"tab":1}}`, Review, NoGrant)
	check("custom", "", `{"source":[],"destination":1}`, Review, NoGrant)
	check("custom", "", `{"source":false,"destination":""}`, Review, NoGrant)
	check("custom", "", `{"source":null,"destination":".env"}`, Deny, NoGrant)
	check("custom", "", `{"source":".env"}`, Deny, NoGrant)
	for _, tool := range []string{"read_file", "write_file", "edit_file", "update_steps", "ask_question"} {
		check(tool, "file", `{"source":{"url":"https://example.com"}}`, InvalidInput, NoGrant)
		check(tool, "file", `{"destination":null}`, InvalidInput, NoGrant)
	}
	xpath := Review
	if runtime.GOOS == "windows" {
		xpath = Deny // A rooted path without a drive.
	}
	check("custom", "", `{"XPath":"//node","JsonPath":"$.title","FilePath":null}`, xpath, NoGrant)
	for _, key := range []string{"XPath", "JsonPath", "UrlPath", "ApiPath", "ImportPath"} {
		extra := `{"` + key + `":".env"}`
		check("custom", "", extra, Deny, NoGrant)
		check("read_file", "file", extra, Deny, NoGrant)
		for _, tool := range []string{"edit_file", "write_file"} {
			check(tool, brain+"/"+child+"/scratch/note", extra, Deny, NoGrant)
		}
	}
	check("custom", "", `{"GlobPath":".env"}`, Deny, NoGrant)
	check("read_file", "file", "", Review, WorkspaceRead)
	check("read_file", "file", `{"Paths":["other"]}`, Review, NoGrant)
	check("read_file", "file", `{"Paths":["other",".env"]}`, Deny, NoGrant)
	check("write_file", "new/./note", "", Review, NoGrant)
	check("read_file", "dangling", "", Deny, NoGrant)
	check("read_file", parent+"/note", "", Review, NoGrant)
	check("read_file", parent+"/note", `{"SourceFile":"file"}`, Deny, NoGrant)
	for _, tool := range []string{"write_file", "edit_file", "unknown"} {
		check(tool, parent+"/note", "", Deny, NoGrant)
	}
	for _, path := range []string{parent + "/escape", parent + "/missing", parent + "/../scratch/note", parent, parent + "/transcript_full.jsonl", parent + "/.system_generated/secret", ".env", ".env.production"} {
		check("read_file", path, "", Deny, NoGrant)
	}
	for _, path := range []string{".env.sample", ".env.template", ".env.example"} {
		check("read_file", path, "", Review, NoGrant)
	}
	c.Policy.ProtectedBasenames = []string{".env.example"}
	check("read_file", ".env.example", "", Deny, NoGrant)
}

func TestFirstScratchWrite(t *testing.T) {
	home := t.TempDir()
	const id = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	session := filepath.Join(home, ".gemini/antigravity-cli/brain", id)
	if err := os.MkdirAll(session, 0700); err != nil {
		t.Fatal(err)
	}
	in := Input{HookEventName: "PreToolUse", Cwd: home, Session: transcript.Session{ConversationID: id}}
	// Unix must traverse the missing directory before "..". Windows
	// normalizes it lexically. Neither spelling confers a scratch grant.
	traversal := Deny
	if runtime.GOOS == "windows" {
		traversal = Review
	}
	for _, tc := range []struct {
		path   string
		result Result
		grant  BaselineGrant
	}{
		{"scratch/new/note", Review, SessionScratch},
		{"scratch", Review, NoGrant},
		{"scratch-other/note", Review, NoGrant},
		{"scratch/../scratch/note", traversal, NoGrant},
	} {
		raw, _ := json.Marshal(session + "/" + tc.path)
		in.ToolCall = Call{Name: "write_file", Args: map[string]json.RawMessage{"Path": raw}}
		if a := Check(home, home+"/gate", config.Config{}, in); a.Result != tc.result || a.Grant != tc.grant {
			t.Errorf("%s: %+v", tc.path, a)
		}
	}
}
