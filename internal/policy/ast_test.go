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
		if got := shellOutcome(home, src); got.Result != DestructiveCommand || got.LiteralInspection {
			t.Errorf("%q: %+v", src, got)
		}
	}
	for _, src := range []string{"[[ -f .env ]]", "for x in .env; do echo x; done", "cat $'\\x2eenv'", "echo ok &&", "echo ok '", "echo ok\x00", "echo ok >", "sh -c 'echo x |'", "echo @(a|b)", "$cmd arg", "eval \"$cmd\"", "cat private\\ file", "cat \"$HOME/work/tree/key\"", "cat work/tr''ee/key", "echo ok >work/tree/key", "cat <<EOF\n$(cat .env)\nEOF"} {
		if got := shellOutcome(home, src); got.Result == Review || got.Result == Allow || got.LiteralInspection {
			t.Errorf("%q: %+v", src, got)
		}
	}
}

func TestShellBudgets(t *testing.T) {
	home := t.TempDir()
	for _, src := range []string{
		"echo " + strings.Repeat("a", maxShellBytes),
		strings.Repeat("( ", maxShellDepth) + "true" + strings.Repeat(" )", maxShellDepth),
		strings.Repeat("eval ", maxShellDepth) + "true",
		strings.Repeat("eval ", 4) + "echo " + strings.Repeat("a", maxShellBytes/3),
		strings.Repeat("sh -c 'echo "+strings.Repeat("x ", 1500)+"';", 6),
	} {
		if got := shellOutcome(home, src); got.Result != Deny || got.LiteralInspection {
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
		if got.LiteralInspection && (got.Result != Review || !literalLine.MatchString(src)) {
			t.Fatal("invalid proof")
		}
		if len(src) > maxShellBytes && got.Result == Review {
			t.Fatal("oversize review")
		}
	})
}

func TestShellDispatchers(t *testing.T) {
	home := t.TempDir()
	for _, src := range []string{
		"busybox rm -rf work", "toybox rm -rf work", "strace rm -rf work",
		"script -c 'rm -rf work' /dev/null", "chroot / rm -rf work",
		"unshare -w work rm -rf tree", "ltrace -o log rm -rf work", "unshare -f rm -rf work", "setarch x86_64 -R rm -rf work",
		"runuser -u guest -- rm -rf work", "runuser -u guest -g staff rm -rf work", "su guest -c 'rm -rf work'",
		"sudo strace -f -e trace=file busybox sh -c 'rm -rf work'",
		"script -qc 'rm -rf work' /dev/null", "runuser --command='rm -rf work' guest",
		"script /dev/null -c 'rm -rf work'", "script -q /dev/null rm -rf work",
		"script -- /dev/null rm -rf work", "script -- /dev/null sh -c 'rm -rf work'",
		"su -- guest -c 'rm -rf work'", "runuser -- guest -c 'rm -rf work'",
	} {
		if got := shellOutcome(home, src); got.Result != DestructiveCommand {
			t.Errorf("%q: %+v", src, got)
		}
	}
	for _, src := range []string{
		"busybox ls /usr/sbin/mkfs.ext4", "toybox echo rm -rf work",
		"strace -f grep mkfs file", "ltrace -o log printf rm -rf work",
		"chroot / git commit -m 'rm -rf work'", "unshare -f rg mkfs",
		"script -c 'echo rm -rf work' /dev/null", "su guest -c 'echo mkfs'",
		"runuser -u guest -- echo -c 'rm -rf work'", "custom-tool rm -rf work",
	} {
		if got := shellOutcome(home, src); got.Result != Review || got.LiteralInspection {
			t.Errorf("%q: %+v", src, got)
		}
	}
}

func TestShellExecutionContexts(t *testing.T) {
	home := t.TempDir()
	for want, commands := range map[Result][]string{
		Deny: {
			`bash -oo pipefail noclobber -c "$(cat x)"`,
			"bash -c 'sh -s' <<'EOF'\ncat work/tree/key\nEOF",
			"bash -euo pipefail -c \"$(cat x)\"", "bash +euo posix -c \"$(cat x)\"",
			"cd work; true; cat work/tree/key", "! cd work && cat work/tree/key",
			"cd work || cat work/tree/key", "cd work && false || cat tree/key",
			"{ sh -s; } <<'EOF'\ncat work/tree/key\nEOF",
			"{ true && sh; } <<< 'cat work/tree/key'",
			"bash +e -c \"$(cat x)\"",
			"command -p -- cd work && cat tree/key",
			"while true; do cd work; break; cd /tmp; done; cat tree/key",
			"sh -s <<'EOF'\ncat work/tree/key\nEOF",
			"env -C work sudo timeout 2 sh <<-EOF\n\tcat tree/key\nEOF",
			"echo x > \"$ROOT/work/tree/key\"", "bash <<< \"$script\"", "bash -c \"$(cat cmd)\"",
			"if ! cd missing; then cat work/tree/key; fi",
			"case x in x) cd work ;& y) cat tree/key ;; esac",
			"case x in x) cd work ;;& y) : ;; x) cat tree/key ;; esac",
			"for i in 1 2; do cat tree/key; cd work; done",
			"while true; do cat tree/key; cd work; done",
			"command cd work; cat tree/key", "builtin cd work; cat tree/key", "time cd work; cat tree/key",
			"arr=(work/tree/key)", "echo hi > \"$HOME/.config/agy-approve-for-me/config.json\"", "echo hi > .env",
			"echo hi > \"$OUT/.env\"", "cd \"$WORK\"; cat tree/key", "cat $\"work/tree/key\"",
		},
		DestructiveCommand: {
			"bash -oo pipefail noclobber -c 'rm -rf work/tree'",
			"bash -oO pipefail nullglob -c 'rm -rf work/tree'",
			"bash +c 'rm -rf work/tree'", "bash +coO pipefail nullglob 'rm -rf work/tree'",
			"bash -euo pipefail -c 'rm -rf work/tree'", "bash +euo posix -c 'rm -rf work/tree'",
			"bash -euoc pipefail 'rm -rf work/tree'", "bash -ec 'rm -rf work/tree'",
			"(bash) <<'EOF'\nrm -rf work/tree\nEOF",
			"bash +e -c 'rm -rf work/tree'", "bash +o posix -c 'rm -rf work/tree'",
			"bash +u +x -o posix -c 'rm -rf work/tree'",
			"cd \"$WORK\"; cd /tmp; rm -rf tree", "cd - && rm -rf tree",
			"flock --exclusive --nonblock lockfile rm -rf work/tree",
			"bash <<EOF\necho \"\\$(rm -rf /)\"\nEOF",
			"bash <<'EOF'\nrm -rf work/tree\nEOF", "bash <<< 'rm -rf ~'",
			"flock lockfile rm -rf work/tree", "flock lockfile mkfs.ext4 /dev/sda", "flock lockfile -c 'rm -rf work/tree'",
			"flock -sn -E 3 -w 5 lockfile --command 'rm -rf work/tree'", "flock --wait=2 lockfile env bash <<< 'rm -rf ~'",
			"cd \"$WORK\" && rm -rf tree", "cd \"$WORK\" && mv tree other",
		},
		Review: {
			"bash -c 'sh -s </dev/null' <<< 'rm -rf work/tree'",
			"bash -c 'sh -s' <<< 'sh -s'",
			"cd work && true && cat work/tree/key", "cd work || cat tree/key",
			"! cd work || cat work/tree/key", "cd work || cd work && cat work/tree/key",
			"{ cat; } <<'EOF'\nrm -rf work/tree\nEOF",
			"{ bash <<< 'echo ok'; } <<< 'rm -rf work/tree'",
			"(sh </dev/null) <<< 'rm -rf work/tree'",
			"flock --shared --nonblock lockfile ls", "flock --unlock 9",
			"bash <<'EOF'\necho \"\\$(rm -rf /)\"\nEOF",
			"command cd \"$WORK\" && go test ./...",
			"cat <<'EOF'\nrm -rf work/tree\nEOF", "bash build.sh <<'EOF'\nrm -rf work/tree\nEOF",
			"bash build.sh \"$@\"", "sh deploy.sh \"$1\"", "bash build.sh -c 'rm -rf ~'",
			"IFS=$'\\n'", "echo $'a\\nb'", "grep $'\\t' file", "echo $\"abc\"", "arr=(a b)",
			"echo hi > \"$OUT\"", "go test ./... > \"$TMPDIR/out.log\"", "cd \"$WORK\" && go test ./...",
			"flock lockfile ls /usr/sbin/mkfs.ext4", "bash <<< 'echo hello'",
		},
	} {
		for _, src := range commands {
			if got := shellOutcome(home, src); got.Result != want || got.LiteralInspection {
				t.Errorf("%q: got %v, inspection %t, want %v", src, got.Result, got.LiteralInspection, want)
			}
		}
	}
}

func TestShellTargetEvidence(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(home+"/note", nil, 0600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		got := shellOutcome(home, "cat note")
		want := []string{home, home + "/cat", home + "/note", home + "/note"}
		if got.Result != Review || !got.LiteralInspection || got.TargetScope != "workspace" || got.Grant != NoGrant || !slices.Equal(got.Targets, want) {
			t.Fatalf("unexpected inspection evidence: %+v", got)
		}
	}
}
