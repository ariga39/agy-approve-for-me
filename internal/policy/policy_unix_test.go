//go:build !windows

package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ariga39/agy-approve-for-me/internal/config"
)

func shellOutcome(home, src string) PolicyOutcome {
	raw, _ := json.Marshal(src)
	c := config.Config{API: config.API{Provider: config.OpenAIResponses, Mode: config.Verdict}, Policy: config.Policy{ProtectedPaths: []string{"~/work/tree/key", "~/private file"}}}
	in := Input{Cwd: home, WorkspacePaths: []string{home}, HookEventName: "PreToolUse", ToolCall: Call{Name: "run_command", Args: map[string]json.RawMessage{"CommandLine": raw}}}
	return Check(home, home+"/gate", c, in)
}

func TestShellAST(t *testing.T) {
	home := t.TempDir()
	if err := os.Mkdir(home+"/work", 0700); err != nil {
		t.Fatal(err)
	}
	// The host utility may or may not exist. Only its argument position matters here.
	if got := shellOutcome(home, "ls /usr/sbin/mkfs.ext4"); got.Result != Review {
		t.Errorf("ls /usr/sbin/mkfs.ext4: %+v", got)
	}
	if err := os.WriteFile(home+"/mkfs.ext4", nil, 0600); err != nil {
		t.Fatal(err)
	}
	for _, src := range []string{"ls '" + home + "/mkfs.ext4'", "echo hello", "echo mkfs.ext4 /dev/sda", "printf '%s\\n' 'two words'", "echo ''"} {
		if got := shellOutcome(home, src); got.Result != Review || !got.LiteralInspection {
			t.Errorf("%q: %+v", src, got)
		}
	}
	for _, src := range []string{
		"ls '" + home + "/missing/mkfs.ext4'", "sudo ls /usr/sbin/mkfs.ext4",
		"echo $x", "echo ~", "echo *", "echo a?", "echo [a-z]", "echo $((1+2))", "echo $(date)", "cat <(echo hi)",
		"echo 'a'b", "echo x # comment", "echo x;", "echo x | cat", "echo x && echo y", "echo x >log",
		"cat <<'EOF'\n$(rm -rf /)\nEOF", "cat <<EOF\nmkfs.ext4 /dev/sda\nEOF",
		"echo '$(mkfs.ext4 /dev/sda)'", "echo \"$HOME\"", "(cd work); rm -rf tree", "echo a\\ b",
	} {
		if got := shellOutcome(home, src); got.Result != Review || got.LiteralInspection {
			t.Errorf("%q: %+v", src, got)
		}
	}
	for _, src := range []string{
		"mkfs.ext4 /dev/sda", "mk''fs.ext4 /dev/sda", "sudo sh -c 'mkfs.ext4 /dev/sda'",
		"cat <<EOF\n$(mkfs.ext4 /dev/sda)\nEOF", "echo \"$(rm -rf ~)\"", "cat <(rm -rf /)",
		"echo hi >$(rm -rf /)", "echo ${v:-$(rm -rf /)}", "echo ${v:$(rm -rf /)}",
		"if true; then cd work; else cd /tmp; fi; rm -rf tree", "true && cd work; rm -rf tree",
		"for a in x; do rm -rf /; done", "while false; do mkfs.ext4 /dev/sda; done",
		"case x in x) rm -rf /;; esac", "{ cd work; rm -rf tree; }", "eval 'rm -rf ~'",
	} {
		if got := shellOutcome(home, src); got.Result != Review || got.LiteralInspection {
			t.Errorf("%q: %+v", src, got)
		}
	}
	for _, src := range []string{"[[ -f .env ]]", "for x in .env; do echo x; done", "cat $'\\x2eenv'", "echo ok &&", "echo ok '", "echo ok\x00", "echo ok >", "sh -c 'echo x |'", "echo @(a|b)", "$cmd arg", "eval \"$cmd\"", "cat private\\ file", "cat \"$HOME/work/tree/key\"", "cat work/tr''ee/key", "echo ok >work/tree/key", "cat <<EOF\n$(cat .env)\nEOF"} {
		if got := shellOutcome(home, src); got.Result != Review || got.LiteralInspection {
			t.Errorf("%q: %+v", src, got)
		}
	}
}

func TestShellBudgets(t *testing.T) {
	home := t.TempDir()
	for _, src := range []string{
		"echo " + strings.Repeat("a", maxShellBytes),
		strings.Repeat("( ", 96) + "true" + strings.Repeat(" )", 96),
		strings.Repeat("eval ", 96) + "true",
		strings.Repeat("eval ", 4) + "echo " + strings.Repeat("a", maxShellBytes/3),
		strings.Repeat("sh -c 'echo "+strings.Repeat("x ", 1500)+"';", 6),
	} {
		if got := shellOutcome(home, src); got.Result != Review || got.LiteralInspection {
			t.Errorf("budget for %.30q: %v", src, got.Result)
		}
	}
}

func FuzzShellPolicy(f *testing.F) {
	home := f.TempDir()
	for _, src := range []string{"echo ok", "eval eval x", "sh -c 'rm -rf /'", "cat <<EOF\n$(date)\nEOF", "find . -execdir watch -X 2 echo {} +", "cat ${x:1}", "echo x &&", "echo <(cat .env)"} {
		f.Add(src)
	}
	f.Fuzz(func(t *testing.T, src string) {
		got := shellOutcome(home, src)
		if got.LiteralInspection && (got.Result != Review || got.Grant != NoGrant) {
			t.Fatal("invalid proof")
		}
		if len(src) > maxShellBytes && got.LiteralInspection {
			t.Fatal("oversize inspection")
		}
	})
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
