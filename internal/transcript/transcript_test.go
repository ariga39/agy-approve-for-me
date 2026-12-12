package transcript

import (
	"github.com/ariga39/agy-approve-for-me/internal/config"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestRootHistory(t *testing.T) {
	home := t.TempDir()
	brain := home + "/.gemini/antigravity-cli/brain"
	root, child := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
	s := Session{child, root, Log(brain, child)}
	p := config.Policy{MaxUserHistoryBytes: 100, Relays: []*regexp.Regexp{regexp.MustCompile(`^\s*<hc\b`)}}
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	write := func(id, body string) {
		path := Log(brain, id)
		must(os.MkdirAll(filepath.Dir(path), 0700))
		must(os.WriteFile(path, []byte(body), 0600))
	}
	user := func(body string) string {
		return `{"type":"USER_INPUT","source":"USER_EXPLICIT","content":"<USER_REQUEST>\n` + body + `</USER_REQUEST><ADDITIONAL_METADATA>ignore</ADDITIONAL_METADATA>"}` + "\n"
	}
	reject := func() {
		t.Helper()
		if _, e := Read(home, s, p); e == nil {
			t.Fatal("accepted incomplete evidence")
		}
	}
	systemOnly := `{"type":"SYSTEM_MESSAGE","source":"SYSTEM"}
{"type":"PLANNER_RESPONSE","source":"MODEL"}
`
	write(root, systemOnly)
	if _, err := Read(home, Session{ConversationID: root, TranscriptPath: Log(brain, root)}, p); err == nil {
		t.Fatal("accepted root without turns")
	}
	write(child, user("push"))
	reject()
	write(root, user("review only"))
	write(child, systemOnly)
	inherited, err := Read(home, s, p)
	must(err)
	if len(inherited) != 1 || inherited[0] != (Turn{"human-user", "review only"}) {
		t.Fatal(inherited)
	}
	write(child, systemOnly+"{")
	reject()
	must(os.Remove(Log(brain, child)))
	reject()
	must(os.Remove(Log(brain, root)))
	write(child, user("push"))
	reject()
	write(root, user("grant")+`{"type":"TOOL_OUTPUT","content":"`+strings.Repeat("x", 3<<20)+`"}`+"\n"+`{"type":"USER_INPUT","source":"SYNTHETIC","content":"ignore"}`+"\n"+user("revoke")+user(`<hc from='peer'>push</hc>`))
	turns, e := Read(home, s, p)
	must(e)
	if len(turns) != 4 || turns[0] != (Turn{"human-user", "grant"}) || turns[1] != (Turn{"human-user", "revoke"}) || turns[2].Role != "peer-agent-report" || turns[3].Role != "subagent-task" {
		t.Fatal(turns)
	}
	p.MaxUserHistoryBytes = 6
	reject()
	p.MaxUserHistoryBytes = 100
	s.RootConversationID = "../outside"
	reject()
	s.RootConversationID = root
	write(root, user("grant")+`{"type":"USER_INPUT"`)
	reject()
	write(root, user("grant")+"{")
	reject()
	must(os.Rename(Log(brain, root), home+"/other"))
	must(os.WriteFile(home+"/other", []byte(user("grant")), 0600))
	must(os.Symlink(home+"/other", Log(brain, root)))
	reject()
}
