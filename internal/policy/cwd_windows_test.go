package policy

import "testing"

func TestWindowsWorkspace(t *testing.T) {
	in := Input{HookEventName: "PreToolUse", ToolCall: Call{Name: "unknown"}}
	for _, cwd := range []string{`\\wsl.localhost\Debian\home\repo`, `\\wsl$\Debian\home\repo`, `\\server\share\repo`, `\\?\C:\repo`} {
		in.Cwd = cwd
		if Check(in) != Review {
			t.Errorf("rejected %q", cwd)
		}
		in.Cwd += "\x00"
		if Check(in) != InvalidInput {
			t.Errorf("accepted NUL in %q", cwd)
		}
	}
}
