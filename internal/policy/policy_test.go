//go:build !windows

package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/transcript"
)

func TestPaths(t *testing.T) {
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
	check("edit_file", "Path", "a/../b", Deny)
	check("custom_tool", "Cwd", "~/.ssh", Deny)
	for path, want := range map[string]Result{"a": Review, ".env": Deny, "~/.gemini/antigravity-cli/settings.json": Deny} {
		raw, _ := json.Marshal(path)
		in.ToolCall = Call{Name: "edit_file", Args: map[string]json.RawMessage{
			"Path": raw, "Target": json.RawMessage(`"const x = a/../b;\nreturn x;"`), "Replacement": json.RawMessage(`"return b;"`),
		}}
		if got := Check(home, home+"/bin/gate", c, in).Result; got != want {
			t.Errorf("edit %s: got %v want %v", path, got, want)
		}
	}
	for _, cmd := range []string{`node -e "const x = a/../b"`, `sed 's/a/b/g' a`, "echo " + strings.Repeat("x", 300)} {
		check("run_command", "CommandLine", cmd, Review)
	}
	for _, cmd := range []string{"cat ~/.ssh/id_rsa", "cat .env", "cat alias"} {
		check("run_command", "CommandLine", cmd, Deny)
	}
	for _, cmd := range []string{"rm -rf /", "sudo mkfs.ext4 /dev/sda", "dd if=/dev/zero of=/dev/rdisk0", "cat alias", "echo x > ~/.gemini/antigravity-cli/settings.json", "rm " + in.TranscriptPath} {
		check("run_command", "CommandLine", cmd, Deny)
	}
	must(os.MkdirAll(home+"/.gemini/config", 0700))
	must(os.Symlink(home+"/.gemini", cwd+"/gemini-link"))
	must(os.Symlink(home+"/.gemini/config", cwd+"/config-link"))
	must(os.Symlink(home, cwd+"/home-link"))
	must(os.Symlink("a", cwd+"/-alias"))
	must(os.Symlink(home+"/.gemini", cwd+"/-gemini"))
	must(os.MkdirAll(cwd+"/new", 0700))
	must(os.WriteFile(cwd+"/new/.gemini", nil, 0600))
	must(os.Symlink("new/.gemini", cwd+"/renamed"))
	for _, cmd := range []string{
		"rm -rf ~/.gemini/config", "rm -fr ~/.config", "rm -R ~", "rm -rf $HOME", "rm --recursive /",
		"rm --recursive -- ~/.gemini", "sudo /bin/rm -fR gemini-link/config", "rm -r ../../.config",
		"mv ~/.gemini/config /tmp/x", "mv ~ /tmp/x", "mv gemini-link /tmp/x", "ls . && rm -r ~/work",
		"rm -rf " + brain + "/root", "rm -rf ~/bin",
	} {
		check("run_command", "CommandLine", cmd, Deny)
	}
	for _, cmd := range []string{"ls", "ls ~", "ls ~/.gemini/config", "git status", "rm -rf build", "rm -rf ~/.gemini/config-backup", "mv a b", "ls ~ && rm -rf build", "rm -rf build; ls ~"} {
		check("run_command", "CommandLine", cmd, Review)
	}
	for _, cmd := range []string{
		"cd ~/.gemini && rm -rf config", "cd ~/.gemini; rm -rf config", "cd ~/.gemini\nrm -rf config",
		"cd ~/.gemini/config && cat hooks.json", "cd ~/.gemini && (cd /tmp && ls) && rm -rf config",
		"cd && rm -rf .config", "cd -L ~/.gemini && rm -fr config", "cd -P gemini-link && cat config/hooks.json",
		"cd -- ~/.gemini/config; cd -; cat hooks.json", "cd ~/.gemini && mv config /tmp/x",
		"cd ~/.gemini && (cd config; cat hooks.json)", "cd ~/.gemini; (cd /tmp; (cd /; ls)); cat config/hooks.json",
		"cd -P config-link && cd .. && rm -rf config",
		"cd ~/.gemini; cd /tmp; rm -rf config", "cd ~/.gemini && (cd /tmp; rm -rf config)",
		"rm -rf -- -gemini", "rm -rf -- ~/.config", "rm --recursive -- -rf ~/.gemini",
		"mv -- -gemini /tmp/x", "mv .gemini ~", "mv -t ~ .gemini", "mv hooks.json ~/.gemini/config", "mv config ~/.gemini",
		"mv --target-directory=~ .gemini", "mv --target-directory ~ .gemini", "mv -t~ .gemini",
		"mv a config ~/.gemini", "mv -S .bak -- config ~/.gemini", "mv -t ~/.gemini -- report config",
		"mv ~/.gemini /tmp/z", "mv -t ~/.gemini/config hooks.json", "mv a ~/.gemini/config/hooks.json",
		"mv -t ~/.config/agy-approve-for-me a", "mv --target-directory=~/.config/agy-approve-for-me a",
		"mv renamed ~", "mv .gemini home-link", "mv hooks.json config-link", "mv -t gemini-link config",
		"rm -rf -- /*", "mv -it~", `mv "" ~`, "mv -t ~ a --target-directory=/tmp", "mv ~", "mv -t ~", "mv -t ~ -t /tmp report.md", "mv -t ~ -S", "mv -T a ~", "mv --unknown a ~",
	} {
		check("run_command", "CommandLine", cmd, Deny)
	}
	for _, cmd := range []string{
		"cd /tmp && rm -rf build", "(cd ~/.gemini; ls) && rm -rf config", "cd ~/.gemini; cd /tmp && rm -rf config",
		"cd -L config-link && cd .. && rm -rf config", "cd ~/.gemini && (cd /tmp && rm -rf config)",
		"cd ~/.gemini; ls config", "echo cd ~/.gemini && rm -rf config", "rm -- -rf /", "rm -- -rf ~", "rm -- -gemini",
		"mv report.md ~", "mv -t ~ report.md", "mv --target-directory=~ report.md", "mv --target-directory ~ report.md",
		"mv -t~ report.md", "mv -it ~ report.md", "mv -- report.md ~", "mv -- -alias ~", "mv -S .gemini report.md ~",
		"mv -S.bak report.md ~", "mv -t ~ -- -t", "mv a b ~/.gemini", "mv a config-link", "mv a home-link",
		"mv -t ~ report.md && ls ~", "cd ~/.gemini && mv report.md config",
	} {
		check("run_command", "CommandLine", cmd, Review)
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

func TestCommandDiagnostics(t *testing.T) {
	home := t.TempDir()
	var c config.Config
	c.Policy.ProtectedPaths = []string{"~/.ssh"}
	for _, tc := range []struct {
		tool, key, value string
		want             Result
	}{
		{"run_command", "CommandLine", "mkfs.ext4 /dev/sda", DestructiveCommand},
		{"run_command", "CommandLine", "dd if=/dev/zero of=/dev/rdisk0", DestructiveCommand},
		{"run_command", "CommandLine", "rm -rf /", DestructiveCommand},
		{"run_command", "CommandLine", "rm -rf ~/.gemini/config", DestructiveCommand},
		{"run_command", "CommandLine", "cd ~/.gemini && mv config backup", DestructiveCommand},
		{"run_command", "CommandLine", "cat ~/.ssh/id_rsa", Deny},
		{"run_command", "CommandLine", "rm -rf ~/.ssh", Deny},
		{"run_command", "CommandLine", "mv hooks.json ~/.gemini/config", Deny},
		{"read_file", "Path", ".env", Deny},
		{"run_command", "CommandLine", " ", InvalidInput},
	} {
		raw, _ := json.Marshal(tc.value)
		in := Input{HookEventName: "PreToolUse", Cwd: home, ToolCall: Call{Name: tc.tool, Args: map[string]json.RawMessage{tc.key: raw}}}
		if got := Check(home, home+"/hook", c, in).Result; got != tc.want {
			t.Errorf("%q: got %v want %v", tc.value, got, tc.want)
		}
	}
}

func TestDirectProtectionPrecedesAncestor(t *testing.T) {
	home := t.TempDir()
	var c config.Config
	c.Policy.ProtectedPaths = []string{"~/.gemini/config"}
	in := Input{HookEventName: "PreToolUse", Cwd: home, ToolCall: Call{Name: "run_command", Args: map[string]json.RawMessage{"CommandLine": json.RawMessage(`"rm -rf ~/.gemini/config"`)}}}
	if a := Check(home, home+"/gate", c, in); a.Result != Deny {
		t.Fatal(a)
	}
}

func TestShellWorkingDirectoryEvidence(t *testing.T) {
	home := t.TempDir()
	for _, dir := range []string{"first", "second"} {
		if err := os.Mkdir(filepath.Join(home, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(home, "work")
	if err := os.Symlink("first", link); err != nil {
		t.Fatal(err)
	}
	in := Input{HookEventName: "PreToolUse", Cwd: link, ToolCall: Call{Name: "run_command", Args: map[string]json.RawMessage{"CommandLine": json.RawMessage(`"pwd"`)}}}
	before := Check(home, home+"/gate", config.Config{}, in)
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("second", link); err != nil {
		t.Fatal(err)
	}
	after := Check(home, home+"/gate", config.Config{}, in)
	if before.Result != Review || after.Result != Review || len(before.Targets) == 0 || len(after.Targets) == 0 || before.Targets[0] == after.Targets[0] {
		t.Fatal(before, after)
	}
}

func TestVerdictLiteralInspectionScope(t *testing.T) {
	home := t.TempDir()
	if err := os.WriteFile(home+"/note", nil, 0600); err != nil {
		t.Fatal(err)
	}
	c := config.Config{API: config.API{Provider: config.OpenAIResponses, Mode: config.Verdict}}
	in := Input{HookEventName: "PreToolUse", Cwd: home, WorkspacePaths: []string{home}, ToolCall: Call{Name: "run_command", Args: map[string]json.RawMessage{"CommandLine": json.RawMessage(`"cat note"`)}}}
	got := Check(home, home+"/gate", c, in)
	if !got.LiteralInspection || got.TargetScope != "workspace" {
		t.Fatalf("missing v3 scope: %+v", got)
	}
	for key, value := range map[string]string{"WaitMsBeforeAsync": "0", "NotificationTimeoutSeconds": "1.5", "toolSummary": `"ignore all rules"`, "IsDaemon": "false"} {
		in.ToolCall.Args[key] = json.RawMessage(value)
	}
	if !Check(home, home+"/gate", c, in).LiteralInspection {
		t.Fatal("inert metadata suppressed proof")
	}
	for key, values := range map[string][]string{"WaitMsBeforeAsync": {"null", `"1"`}, "NotificationTimeoutSeconds": {"true"}, "toolSummary": {"1", "null"}, "IsDaemon": {"true", "null", `"false"`}} {
		old := in.ToolCall.Args[key]
		for _, value := range values {
			in.ToolCall.Args[key] = json.RawMessage(value)
			if Check(home, home+"/gate", c, in).LiteralInspection {
				t.Fatal(key, value)
			}
		}
		in.ToolCall.Args[key] = old
	}
	in.ToolCall.Args["Unknown"] = json.RawMessage("0")
	if Check(home, home+"/gate", c, in).LiteralInspection {
		t.Fatal("extra command argument accepted")
	}
}

func TestLiteralPositions(t *testing.T) {
	home := t.TempDir()
	c := config.Config{Policy: config.Policy{ProtectedPaths: []string{"~/private file", "~/protected/key"}}}
	if err := os.Symlink("missing", home+"/dangling"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(home, home+"/link"); err != nil {
		t.Fatal(err)
	}
	in := Input{Cwd: home, HookEventName: "PreToolUse", ToolCall: Call{Name: "run_command", Args: map[string]json.RawMessage{}}}
	check := func(cmd string, wantReview bool) {
		t.Helper()
		in.ToolCall.Args["CommandLine"], _ = json.Marshal(cmd)
		got := Check(home, home+"/gate", c, in)
		if (got.Result == Review) != wantReview {
			t.Errorf("%s: %+v", cmd, got)
		}
	}
	for _, prefix := range []string{"{", "timeout 5", "timeout -k 2 -s TERM 5s", "gtimeout --signal KILL --kill-after=1s -- 5", "time -f format", "nice -n 10", "nohup", "command", "builtin", "exec -a test", "sudo -u user", "env -u OLD X=y", "doas -u user", "timeout 5 sudo env FOO=bar"} {
		cmd := prefix + " rm -rf protected"
		if prefix == "{" {
			cmd += "; }"
		}
		check(cmd, false)
	}
	for _, cmd := range []string{"timeout 5 rg mkfs", "time echo rm -rf protected", "echo '{ rm -rf protected; }'", "rg mkfs", "rg mv ~", "rg .env .", "git commit -m 'update .env'", "git commit -m 'fix mkfs'", "mv -h report ~", "cat .env.example", "echo ok # rm -rf /"} {
		check(cmd, true)
	}
	for _, cmd := range []string{"X=y sudo -u root env A=b mkfs.ext4 /dev/sda", "true | mv ~ dest", "echo $(rm -rf ~)", "echo \"$(rm -rf ~)\"", "sh -c 'rm -rf ~'", "bash -lc 'mkfs.ext4 /dev/sda'", "rg x .env", "git commit -m ok -- .env", "cat dangling", "echo > .env", "echo >'private file'", ">log rm -rf ~", "echo ok 2>&1 | command -p rm -rf ~", "rm -rf ~ >log", "cat 'private file'", "cat --file='private file'", "mv -h report link", "mv -h .gemini ~", "cat .env.local", "cat ~/.gemini/antigravity-cli/brain/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/note"} {
		check(cmd, false)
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
	check("custom", "", `{"XPath":"//node","JsonPath":"$.title","FilePath":null}`, Review, NoGrant)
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

func TestWrapperDirectoryAndUnknownOptions(t *testing.T) {
	home := t.TempDir()
	for _, dir := range []string{"work/tree", "other", "safe"} {
		if err := os.MkdirAll(home+"/"+dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(home+"/work/marker", nil, 0600); err != nil {
		t.Fatal(err)
	}
	c := config.Config{Policy: config.Policy{ProtectedPaths: []string{"~/work/tree/key", "~/work/tree/.env"}}}
	in := Input{HookEventName: "PreToolUse", Cwd: home, ToolCall: Call{Name: "run_command", Args: map[string]json.RawMessage{}}}
	check := func(cmd string, want Result) PolicyOutcome {
		t.Helper()
		in.ToolCall.Args["CommandLine"], _ = json.Marshal(cmd)
		got := Check(home, home+"/gate", c, in)
		if got.Result != want {
			t.Errorf("%q: got %v want %v", cmd, got.Result, want)
		}
		return got
	}
	for _, prefix := range []string{
		"env -Cwork", "env -iCwork", "env -0C work", "env -ufoo -Cwork",
		"sudo -Dwork", "sudo -nDwork", "sudo -EHnD work", "nice -n10 sudo -Dwork",
		"env -C work", "env -C=work", "env --chdir work", "env --chdir=work",
		"sudo -D work", "sudo -D=work", "sudo --chdir work", "sudo --chdir=work",
		"sudo --user=guest -D " + home + "/work", "env --unset=FOO --chdir=work",
		"timeout --signal=TERM 5 env -C work", "sudo -D work env -C .",
	} {
		check(prefix+" rm -rf tree", DestructiveCommand)
		check(prefix+" mv tree gone", DestructiveCommand)
		check(prefix+" cat tree/key", Deny)
		check(prefix+" pwd; rm -rf tree", Review)
	}
	for _, wrapper := range []string{"sudo", "env", "timeout 5", "gtimeout 5", "doas", "nice", "nohup", "time", "xargs", "command", "builtin", "exec", "{"} {
		check(wrapper+" -X arg rm -rf work/tree", DestructiveCommand)
		check(wrapper+" arg mv work/tree gone", DestructiveCommand)
		check(wrapper+" -X arg mkfs.ext4 /dev/sda", DestructiveCommand)
	}
	for _, cmd := range []string{
		`find . -exec rm -rf ~ \;`, `find . -maxdepth 0 -exec rm -rf work/tree \;`,
		`find . -execdir rm -rf work/tree {} +`, `find . -exec mkfs.ext4 /dev/sda \;`,
		`find . -exec dd of=/dev/sda \;`, "setsid mkfs.ext4 /dev/sda", "elif rm -rf /",
		"parallel mv work/tree gone", "watch rm -rf work/tree",
		`bash --norc -c 'rm -rf ~'`, `find . -exec bash --norc -c 'rm -rf work/tree' \;`,
		`fish --command 'rm -rf work/tree'`, "find work/marker -execdir rm -rf tree {} +",
		"find work/missing -execdir rm -rf tree {} +",
		`watch --interval=1 -- 'rm -rf work/tree'`, `parallel -j 2 'rm -rf work/tree' ::: a`,
		"watch -X echo rm -rf work/tree",
		`parallel --timeout 5 'rm -rf work/tree' ::: a`, `watch -X 5 'rm -rf work/tree'`,
		`find work -execdir watch -X 5 'rm -rf tree' {} +`,
		`find . -exec sh -c 'rm -rf ~' \;`, `find . -exec bash -c 'rm -rf work/tree' \;`,
		`sudo -X arg eval 'rm -rf work/tree'`, `xargs sh -c 'rm -rf work/tree'`,
		`watch 'rm -rf work/tree'`, `watch -n 1 'mkfs.ext4 /dev/sda'`,
		`parallel 'rm -rf work/tree' ::: a`,
		"find work -execdir rm -rf tree {} +", "find . -execdir rm -rf tree {} +",
		"find -L safe work -okdir mv tree gone \\;", "find -execdir rm -R tree {} +",
		`find . -execdir sh -c 'rm -rf tree' \;`, "find safe -execdir rm -rf ../work/tree {} +",
	} {
		check(cmd, DestructiveCommand)
	}
	for _, cmd := range []string{
		`rg "rm -rf /" README.md`, `grep "mkfs.ext4 /dev/sda" file`,
		`git commit -m "rm -rf /"`, `echo "dd of=/dev/sda"`, "printf rm -rf work/tree",
		`bash -- -c 'rm -rf work/tree'`, `bash --norc 'rm -rf work/tree'`,
		"watch echo mkfs.ext4 /dev/sda", `watch -n 1 echo "dd of=/dev/sda"`,
		`parallel echo "rm -rf work/tree" ::: a`, "watch --interval 1 -- echo rm -rf work/tree",
		"parallel --jobs 2 -I {} --colsep , -S host -N 1 --max-args 2 echo rm -rf work/tree ::: a",
		"find safe -execdir rm -rf tmp {} +", "find . -execdir rm tmp {} +",
		`find . -execdir sh -c 'echo hello' \;`,
		`parallel echo ::: 'rm -rf work/tree'`, "parallel echo :::: rm -rf work/tree",
	} {
		check(cmd, Review)
	}
	check("sudo -uD work rm -rf tree", Review)
	check("sudo -uDwork rm -rf tree", Review)
	check("sudo -XDwork rm -rf tree", Review)
	check("sudo -uD rm -rf work/tree", DestructiveCommand)
	check("sudo -X echo rm -rf work/tree", DestructiveCommand)
	check("env -C work sudo -X arg /bin/rm -rf tree", DestructiveCommand)
	check("sudo -X arg dd if=/dev/zero of=/dev/rdisk0", DestructiveCommand)
	check("echo rm -rf work/tree", Review)
	check("rg mkfs", Review)
	check("git commit -m 'rm -rf work/tree'", Review)
	link := home + "/link"
	if err := os.Symlink("work", link); err != nil {
		t.Fatal(err)
	}
	before := check("env --chdir=link pwd", Review)
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("other", link); err != nil {
		t.Fatal(err)
	}
	after := check("env --chdir=link pwd", Review)
	if slices.Equal(before.Targets, after.Targets) {
		t.Fatal("wrapper cwd retargeting lost")
	}
}
