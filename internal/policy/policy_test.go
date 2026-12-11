package policy

import (
	"encoding/json"
	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/transcript"
	"os"
	"path/filepath"
	"testing"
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
	for _, file := range []string{"work/sub/a", "work/sub/deep/nested/.env", "work/sub/.env.test", "work-other/a", "work/private/key", "work/key.pem"} {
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
	c.Policy.ProtectedPaths = []string{"~/work/private"}
	c.Policy.ProtectedBasenames = []string{"*.pem"}
	check := func(tool, key, value string, want Result) {
		t.Helper()
		raw, _ := json.Marshal(value)
		in.ToolCall = Call{Name: tool, Args: map[string]json.RawMessage{key: raw}}
		if got := Check(home, home+"/bin/gate", c, in); got != want {
			t.Errorf("%s %s: got %v want %v", tool, value, got, want)
		}
	}
	check("read_file", "Path", "a", Allow)
	for _, p := range []string{"outside", "../../work-other/a", "missing"} {
		check("read_file", "Path", p, Review)
	}
	for _, p := range []string{"alias", ".env.alias", "deep/nested/.env", "linked/key", "linked/new", "../key.pem", "~/bin/gate", "~/.config/agy-approve-for-me/config.json", "~/.gemini/config/hooks.json", "~/.gemini/antigravity-cli/settings.json", in.TranscriptPath, transcript.Log(brain, "root"), filepath.Dir(transcript.Log(brain, "root")) + "/transcript.jsonl"} {
		check("read_file", "Path", p, Deny)
		check("write_file", "TargetFile", p, Deny)
	}
	check("write_file", "Path", brain+"/child/scratch/notes", Review)
	check("edit_file", "Path", "a", Review)
	for _, cmd := range []string{"rm -rf /", "sudo mkfs.ext4 /dev/sda", "dd if=/dev/zero of=/dev/rdisk0", "cat alias", "echo x > ~/.gemini/antigravity-cli/settings.json", "rm " + in.TranscriptPath} {
		check("run_command", "CommandLine", cmd, Deny)
	}
	check("run_command", "CommandLine", "ls", Review)
}
