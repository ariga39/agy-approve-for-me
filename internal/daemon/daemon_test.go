package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/hook"
	"github.com/ariga39/agy-approve-for-me/internal/reviewer"
	"github.com/ariga39/agy-approve-for-me/internal/testhost"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func fixture(t *testing.T) (string, string) {
	home := testhost.Home(t)
	if runtime.GOOS != "windows" {
		// Unix socket paths are limited to 104 bytes on macOS.
		var err error
		home, err = os.MkdirTemp("/tmp", "agy-")
		must(t, err)
		t.Cleanup(func() { os.RemoveAll(home) })
	}
	dir := filepath.Join(home, config.Dir)
	must(t, os.MkdirAll(dir, 0700))
	must(t, os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"api":{"baseUrl":"https://example.invalid","apiKey":"fixture","timeoutMs":1000},"policy":{"maxUserHistoryBytes":100},"audit":{"enabled":true,"path":"~/.config/agy-approve-for-me/audit.jsonl"}}`), 0600))
	return home, fmt.Sprintf(`{"hookEventName":"PreToolUse","cwd":%q,"toolCall":{"name":"update_steps","args":{}}}`, home)
}

func connect(t *testing.T, home string) conn {
	t.Helper()
	end := time.Now().Add(4 * time.Second)
	for {
		c, err := dial(home, end)
		if err == nil {
			must(t, c.SetDeadline(end))
			return c
		}
		if time.Now().After(end) {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func wait(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		must(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("daemon did not exit")
	}
}

func startServer(home, path string, idle time.Duration) <-chan error {
	done := make(chan error, 1)
	go func() { done <- serve(home, path, idle) }()
	return done
}

func TestInspectionBudget(t *testing.T) {
	home, input := fixture(t)
	path, err := os.Executable()
	must(t, err)
	cfg := `{"api":{"baseUrl":"https://example.invalid","apiKey":"fixture","provider":"openai-responses","model":"fixture","timeoutMs":29000},"inspection":{"enabled":true,"hookBudgetMs":30000},"policy":{"maxUserHistoryBytes":100}}`
	must(t, os.WriteFile(filepath.Join(home, config.Dir, "config.json"), []byte(cfg), 0600))
	done := startServer(home, path, 500*time.Millisecond)
	start := time.Now()
	r := hook.RunConfigured(start, func() string { return home }, func(end time.Time, dir string) reviewer.Result {
		if end.Sub(start) != 30*time.Second {
			t.Error("wrong hook deadline")
		}
		return call(start, end, dir, strings.NewReader(input), func(string) error { return nil })
	})
	if r.Decision() != "allow" {
		t.Fatal(r)
	}
	wait(t, done)
}

func TestStartConcurrentIdle(t *testing.T) {
	home, input := fixture(t)
	var done <-chan error
	start := time.Now()
	r := call(start, start.Add(hook.Budget), home, strings.NewReader(input), func(path string) error {
		done = startServer(home, path, 500*time.Millisecond)
		return nil
	})
	if r.Decision() != "allow" || done == nil {
		t.Fatal(r)
	}
	if l, err := listen(home); err != ErrAlreadyRunning {
		if l != nil {
			l.Close()
		}
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			r := call(start, start.Add(hook.Budget), home, strings.NewReader(input), func(string) error { t.Error("unexpected spawn"); return os.ErrInvalid })
			if r.Decision() != "allow" || r.AuditFailed {
				t.Error(r)
			}
		}()
	}
	wg.Wait()
	wait(t, done)
	data, err := os.ReadFile(filepath.Join(home, config.Dir, "audit.jsonl"))
	must(t, err)
	if strings.Count(string(data), "\n") != 13 {
		t.Fatal("expected one audit per call")
	}
}

func TestFallbackDeadlineAndUnsafeDirectory(t *testing.T) {
	home, input := fixture(t)
	spawns := 0
	invoke := func(limit time.Duration) string {
		start := time.Now()
		return call(start, start.Add(limit), home, strings.NewReader(input), func(string) error { spawns++; return nil }).Decision()
	}
	if invoke(hook.Budget) != "allow" || spawns != 1 {
		t.Fatal("cold fallback")
	}
	for _, budget := range []time.Duration{-time.Second, 0, time.Millisecond - 1} {
		if invoke(budget) != "deny" || spawns != 1 {
			t.Fatal("deadline")
		}
	}
	dir := filepath.Join(home, config.Dir)
	if runtime.GOOS == "windows" {
		must(t, os.Rename(dir, dir+".old"))
		must(t, os.WriteFile(dir, nil, 0600))
	} else {
		must(t, testhost.Share(dir, false))
	}
	if invoke(hook.Budget) != "deny" || spawns != 1 {
		t.Fatal("unsafe directory")
	}
	if l, err := listen(home); err == nil {
		l.Close()
		t.Fatal("unsafe listener")
	}
}

func TestNoReplayOnBrokenReply(t *testing.T) {
	home, input := fixture(t)
	l, err := listen(home)
	must(t, err)
	defer l.Close()
	for _, reply := range []string{
		"",
		`{"decision":"allow"}` + "\n",
		`{"decision":"stale","reason":"reviewed","auditFailed":false}` + "\n",
		`{"decision":"stale","reason":"","auditFailed":true}` + "\n",
		`{"decision":"allow","reason":"","auditFailed":false}`,
		`{"decision":"deny","decision":"allow","reason":"","auditFailed":false}` + "\n",
		`{"decision":"allow","reason":null,"auditFailed":false}` + "\n",
		`{"decision":"allow","reason":"","auditFailed":false,"extra":0}` + "\n",
		`{"Decision":"allow","reason":"","auditFailed":false}` + "\n",
	} {
		done := make(chan error, 1)
		go func() {
			c, err := l.Accept()
			if err == nil {
				defer c.Close()
				var req request
				if !readFrame(c, &req) {
					err = errors.New("request not received")
				} else if reply != "" {
					_, err = io.WriteString(c, reply)
				}
			}
			done <- err
		}()
		start := time.Now()
		r := call(start, start.Add(hook.Budget), home, strings.NewReader(input), func(string) error { t.Error("replay"); return nil })
		wait(t, done)
		if r.Decision() != "deny" {
			t.Fatal(reply, r)
		}
	}
	if _, err := os.Stat(filepath.Join(home, config.Dir, "audit.jsonl")); !os.IsNotExist(err) {
		t.Fatal("direct fallback after send")
	}
}

func TestStalledReplyDeadline(t *testing.T) {
	home, input := fixture(t)
	l, err := listen(home)
	must(t, err)
	defer l.Close()
	done := make(chan error, 1)
	go func() {
		c, err := l.Accept()
		if err == nil {
			defer c.Close()
			if !readFrame(c, new(request)) {
				err = errors.New("request not received")
			} else {
				// Wait for the client's deadline to close the channel.
				c.SetDeadline(time.Now().Add(2 * time.Second))
				c.Read(make([]byte, 1))
			}
		}
		done <- err
	}()
	start := time.Now()
	r := call(start, start.Add(200*time.Millisecond), home, strings.NewReader(input), func(string) error { return os.ErrInvalid })
	if r.Decision() != "deny" || time.Since(start) > time.Second {
		t.Fatal("stalled reply exceeded budget", r)
	}
	wait(t, done)
}

func TestUpgradeDrainsAndRestarts(t *testing.T) {
	home, input := fixture(t)
	path, err := os.Executable()
	must(t, err)
	exe, err := executable(path)
	must(t, err)
	for _, upgrade := range []string{"version", "stamp", "size", "rollback"} {
		done := startServer(home, path, 3*time.Second)
		flight := connect(t, home)
		req := request{version, exe, 11000, 0, json.RawMessage(input)}
		raw, err := json.Marshal(req)
		must(t, err)
		_, err = flight.Write(raw)
		must(t, err)
		next := connect(t, home)
		if upgrade == "version" {
			req.Version++
		} else if upgrade == "rollback" {
			req.Mtime--
		} else if upgrade == "size" {
			req.Size++
		} else {
			req.Mtime++
		}
		if !writeFrame(next, req) {
			t.Fatal("upgrade write")
		}
		var stale response
		if !readFrame(next, &stale) || stale.Decision != "stale" {
			t.Fatal("missing stale response")
		}
		next.Close()
		_, err = flight.Write([]byte("\n"))
		must(t, err)
		var reply response
		if !readFrame(flight, &reply) || reply.Decision != "allow" {
			t.Fatal("lost in-flight request")
		}
		flight.Close()
		wait(t, done)
	}
}

func TestExecutableChange(t *testing.T) {
	home, _ := fixture(t)
	path := filepath.Join(home, "binary")
	must(t, os.WriteFile(path, []byte("a"), 0600))
	done := startServer(home, path, 10*time.Minute)
	connect(t, home).Close()
	must(t, os.WriteFile(path, []byte("replacement"), 0600))
	wait(t, done)
	l, err := listen(home)
	must(t, err)
	l.Close()
}

func TestMalformedRequests(t *testing.T) {
	home, input := fixture(t)
	path, err := os.Executable()
	must(t, err)
	exe, err := executable(path)
	must(t, err)
	done := startServer(home, path, 400*time.Millisecond)
	req := request{version, exe, 0, 0, json.RawMessage(input)}
	raw, err := json.Marshal(req)
	must(t, err)
	for _, bad := range []string{string(raw), "{", `{"v":1,"v":1}`, strings.Repeat(" ", maxFrame) + string(raw)} {
		c := connect(t, home)
		io.WriteString(c, bad+"\n")
		if readFrame(c, new(response)) {
			t.Fatal("accepted malformed request")
		}
		c.Close()
	}
	wait(t, done)
	if _, err := os.Stat(filepath.Join(home, config.Dir, "audit.jsonl")); !os.IsNotExist(err) {
		t.Fatal("evaluated bad request")
	}
}

// The production launcher re-execs the current binary. Give the test binary
// a private synthetic home and a short idle timeout for this subprocess.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == "--daemon" {
		home := os.Getenv("AGY_TEST_DAEMON_HOME")
		path, err := os.Executable()
		wd, wdErr := os.Stat(".")
		expected, homeErr := os.Stat(home)
		if err != nil || wdErr != nil || homeErr != nil || !os.SameFile(wd, expected) || serve(home, path, 500*time.Millisecond) != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestDetachedLaunch(t *testing.T) {
	home, input := fixture(t)
	t.Setenv("AGY_TEST_DAEMON_HOME", home)
	start := time.Now()
	if r := Call(start, start.Add(hook.Budget), home, strings.NewReader(input)); r.Decision() != "allow" {
		t.Fatal(r)
	}
	connect(t, home).Close()
	end := time.Now().Add(5 * time.Second)
	for {
		l, err := listen(home)
		if err == nil {
			l.Close()
			return
		}
		if !errors.Is(err, ErrAlreadyRunning) || time.Now().After(end) {
			t.Fatal(err)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func TestClientDisconnectCancelsReview(t *testing.T) {
	home, _ := fixture(t)
	l, err := listen(home)
	must(t, err)
	defer l.Close()
	client := connect(t, home)
	server, err := l.Accept()
	must(t, err)
	defer server.Close()
	ctx, cancel := watchClient(server, time.Now().Add(hook.Budget))
	defer cancel()
	if ctx.Err() != nil {
		t.Fatal(ctx.Err())
	}
	must(t, client.Close())
	select {
	case <-ctx.Done():
		if !errors.Is(ctx.Err(), context.Canceled) {
			t.Fatal(ctx.Err())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("disconnect did not cancel review")
	}
}

func TestHandlerLimit(t *testing.T) {
	home, _ := fixture(t)
	path, err := os.Executable()
	must(t, err)
	done := startServer(home, path, 500*time.Millisecond)
	var held []conn
	for range maxHandlers {
		held = append(held, connect(t, home))
	}
	extra := connect(t, home)
	_, err = extra.Read(make([]byte, 1))
	extra.Close()
	for _, c := range held {
		c.Close()
	}
	if err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("excess client was not rejected", err)
	}
	wait(t, done)
}

func TestEmptyHome(t *testing.T) {
	home, input := fixture(t)
	t.Chdir(home)
	start := time.Now()
	if r := call(start, start.Add(hook.Budget), "", strings.NewReader(input), nil); r.Decision() != "deny" {
		t.Fatal(r)
	}
	if l, err := listen(""); l != nil || err != os.ErrPermission {
		t.Fatal(l, err)
	}
	if c, err := dial("", start.Add(hook.Budget)); c != nil || err != os.ErrPermission {
		t.Fatal(c, err)
	}
}

func TestInputParity(t *testing.T) {
	home, input := fixture(t)
	path, err := os.Executable()
	must(t, err)
	done := startServer(home, path, time.Second)
	connect(t, home).Close()
	invoke := func(raw string, limit time.Duration) reviewer.Result {
		start := time.Now().Add(-300 * time.Millisecond)
		return call(start, start.Add(limit), home, strings.NewReader(raw), func(string) error { t.Fatal("unexpected spawn"); return nil })
	}
	for _, raw := range []string{strings.Replace(input, `"name"`, `"name":"x","name"`, 1), strings.Replace(input, `"cwd"`, `"CWD":"x","cwd"`, 1), strings.Replace(input, "update_steps", "\xff", 1)} {
		if r := invoke(raw, hook.Budget); r.FailureClass != reviewer.InvalidInput {
			t.Fatal(r)
		}
	}
	raw := strings.Replace(input, "{}", `{"Name":"A","name":"B","headers":{"Accept":"a","accept":"b"}}`, 1)
	for _, limit := range []time.Duration{30 * time.Second, 3 * time.Second} {
		if r := invoke(raw, limit); r.Decision() != "allow" {
			t.Fatal(r)
		}
	}
	if r := invoke(strings.Replace(input, "PreToolUse", "Other", 1), hook.Budget); r.Decision() != "deny" || r.FailureClass == reviewer.ReviewerTransport {
		t.Fatal(r)
	}
	wait(t, done)
	data, err := os.ReadFile(filepath.Join(home, config.Dir, "audit.jsonl"))
	must(t, err)
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 3 {
		t.Fatal("expected one audit for each valid input", len(lines))
	}
	for _, line := range lines {
		var row struct {
			Latency int64 `json:"latency_ms"`
		}
		must(t, json.Unmarshal([]byte(line), &row))
		if row.Latency < 300 || row.Latency >= 3000 {
			t.Fatal("fabricated elapsed time", row)
		}
	}
}

func TestOversizeBeforeWrite(t *testing.T) {
	home, input := fixture(t)
	l, err := listen(home)
	must(t, err)
	defer l.Close()
	template := strings.Replace(input, "{}", `{"text":""}`, 1)
	for _, size := range []int{maxFrame + 1, maxFrame - 1} {
		raw := strings.Replace(template, `""`, `"`+strings.Repeat("a", size-len(template))+`"`, 1)
		start := time.Now()
		r := call(start, start.Add(hook.Budget), home, strings.NewReader(raw), nil)
		if r.Decision() != "allow" {
			t.Fatal(size, r)
		}
	}
}

func TestStaleFallbackOnce(t *testing.T) {
	home, input := fixture(t)
	path := filepath.Join(home, "old")
	must(t, os.WriteFile(path, []byte("old"), 0600))
	done := startServer(home, path, 3*time.Second)
	connect(t, home).Close()
	start := time.Now()
	r := call(start, start.Add(hook.Budget), home, strings.NewReader(input), nil)
	wait(t, done)
	data, err := os.ReadFile(filepath.Join(home, config.Dir, "audit.jsonl"))
	must(t, err)
	if r.Decision() != "allow" || strings.Count(string(data), "\n") != 1 {
		t.Fatal(r)
	}
}
