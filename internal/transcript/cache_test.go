package transcript

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/testhost"
)

func TestIncrementalEvidence(t *testing.T) {
	home := testhost.Home(t)
	brain := filepath.Join(home, ".gemini/antigravity-cli/brain")
	const id = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	path := Log(brain, id)
	s := Session{ConversationID: id, TranscriptPath: path}
	p := config.Policy{MaxUserHistoryBytes: 100}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Dir(path), 0700))
	write := func(body string) { must(os.WriteFile(path, []byte(body), 0600)) }
	user := func(text string) string {
		return fmt.Sprintf(`{"type":"USER_INPUT","source":"USER_EXPLICIT","content":%q}`+"\n", text)
	}
	read := func(want ...string) LogEvidence {
		t.Helper()
		var logs []LogEvidence
		turns, err := ReadEvidence(home, s, p, &logs)
		must(err)
		var got []string
		for _, turn := range turns {
			got = append(got, turn.Text)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("got %v want %v", got, want)
		}
		return logs[0]
	}
	write(user("allow"))
	old := read("allow")
	if !old.Preserved(read("allow")) {
		t.Fatal("unchanged")
	}
	write(user("veto!"))
	must(os.Chtimes(path, old.ModTime(), old.ModTime()))
	if old.Preserved(read("veto!")) {
		t.Fatal("same size and timestamp rewrite")
	}
	write(user("allow") + user("later"))
	read("allow", "later")
	p.MaxUserHistoryBytes = 9
	if _, err := Read(home, s, p); err != ErrOverBudget {
		t.Fatal(err)
	}
	p.MaxUserHistoryBytes = 100
	p.Relays = []*regexp.Regexp{regexp.MustCompile("^later$")}
	read("allow")
	p.Relays = nil
	prior := read("allow", "later")
	write(user("allow"))
	if prior.Preserved(read("allow")) {
		t.Fatal("truncation")
	}
	must(os.Rename(path, path+".old"))
	write(user("allow"))
	if old.Preserved(read("allow")) {
		t.Fatal("replacement")
	}
	write(strings.TrimSuffix(user("stop"), "\n"))
	read("stop")
	write(strings.TrimSuffix(user("stop"), "\n") + user("yes"))
	if _, err := Read(home, s, p); err != ErrInvalid {
		t.Fatal("joined records", err)
	}
	write(user("first"))
	before := read("first")
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	must(err)
	for i := range 10 {
		_, err = fmt.Fprintf(f, `{"type":"PLANNER_RESPONSE","source":"MODEL","content":"p%d"}`+"\n", i)
		must(err)
	}
	must(f.Close())
	after := read("first", "p2", "p3", "p4", "p5", "p6", "p7", "p8", "p9")
	if !before.Preserved(after) || after.omitted != 2 {
		t.Fatal("assistant window")
	}
	f, err = os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	must(err)
	_, err = f.WriteString(`{"type":"PLANNER_RESPONSE","source":"MODEL","content":"new"}` + "\n")
	must(err)
	must(f.Close())
	next := read("first", "p3", "p4", "p5", "p6", "p7", "p8", "p9", "new")
	if !after.Preserved(next) || next.omitted != 3 || after.turns[1].Text != "p2" {
		t.Fatal("snapshot mutation")
	}
	var wg sync.WaitGroup
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := Read(home, s, p)
			if err != nil || !slices.Equal(got, next.turns) {
				t.Error(got, err)
			}
		}()
	}
	wg.Wait()
}

func TestCacheRoleBudgetAndBound(t *testing.T) {
	home := testhost.Home(t)
	brain := filepath.Join(home, ".gemini/antigravity-cli/brain")
	p := config.Policy{MaxUserHistoryBytes: 2}
	var s Session
	for i := range 20 {
		id := fmt.Sprintf("%08d-aaaa-aaaa-aaaa-aaaaaaaaaaaa", i)
		s = Session{ConversationID: id, TranscriptPath: Log(brain, id)}
		if err := os.MkdirAll(filepath.Dir(s.TranscriptPath), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(s.TranscriptPath, []byte(`{"type":"USER_INPUT","source":"USER_EXPLICIT","content":"x"}`+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Read(home, s, p); err != nil {
			t.Fatal(err)
		}
	}
	s.RootConversationID = "00000018-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	turns, err := Read(home, s, p)
	if err != nil || len(turns) != 2 || turns[1].Role != "subagent-task" {
		t.Fatal(turns, err)
	}
	p.MaxUserHistoryBytes = 1
	if _, err := Read(home, s, p); err != ErrOverBudget {
		t.Fatal(err)
	}
	recent.Lock()
	defer recent.Unlock()
	if len(recent.logs) != 16 {
		t.Fatal(len(recent.logs))
	}
}
