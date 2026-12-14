// Package daemon serves one bounded PreToolUse exchange per local connection.
package daemon

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/evidence"
	"github.com/ariga39/agy-approve-for-me/internal/hook"
	"github.com/ariga39/agy-approve-for-me/internal/policy"
	"github.com/ariga39/agy-approve-for-me/internal/reviewer"
	"github.com/ariga39/agy-approve-for-me/internal/strictjson"
)

const (
	version     = 2
	maxHandlers = 32
	maxFrame    = 1 << 20
	startup     = 200 * time.Millisecond
)

var ErrAlreadyRunning = errors.New("daemon already running")

type conn interface {
	io.ReadWriteCloser
	SetDeadline(time.Time) error
}

type stamp struct {
	Mtime int64 `json:"exeMtime"`
	Size  int64 `json:"exeSize"`
}

func executable(path string) (stamp, error) {
	info, err := os.Stat(path)
	if err != nil {
		return stamp{}, err
	}
	return stamp{info.ModTime().UnixNano(), info.Size()}, nil
}

type request struct {
	Version int `json:"v"`
	stamp
	DeadlineMS int64           `json:"deadlineMs"`
	ElapsedMS  int64           `json:"elapsedMs"`
	Input      json.RawMessage `json:"input"`
}

type response struct {
	Decision    string  `json:"decision"`
	Reason      *string `json:"reason"`
	AuditFailed *bool   `json:"auditFailed"`
}

func readFrame(c conn, v any) bool {
	reader := bufio.NewReader(io.LimitReader(c, maxFrame))
	line, err := reader.ReadBytes('\n')
	if err != nil || reader.Buffered() != 0 {
		return false
	}
	var check error
	if _, ok := v.(*response); ok {
		check = strictjson.CheckKeys(line, func(k, _ string) bool { return k == "decision" || k == "reason" || k == "auditFailed" })
	} else {
		check = strictjson.CheckProtocol(line, "input", "toolcall", "args")
	}
	if check != nil {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(line))
	d.DisallowUnknownFields()
	return d.Decode(v) == nil
}

func encodeFrame(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if enc.Encode(v) != nil || buf.Len() > maxFrame || !json.Valid(buf.Bytes()) {
		return nil
	}
	return buf.Bytes()
}

func writeFrame(c conn, v any) bool {
	frame := encodeFrame(v)
	if frame == nil {
		return false
	}
	n, err := c.Write(frame)
	return err == nil && n == len(frame)
}

func failed() reviewer.Result {
	return reviewer.Result{}.Deny(reviewer.ReviewerTransport, "Approval daemon unavailable or invalid response.")
}

func launch(path, home string) error {
	cmd := exec.Command(path, "--daemon")
	cmd.SysProcAttr = detached()
	// Leave stdio nil so os/exec connects all three streams to the null device.
	cmd.Dir = home
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

func Call(start, end time.Time, home string, input io.Reader) reviewer.Result {
	return call(start, end, home, input, func(path string) error { return launch(path, home) })
}

func call(start, end time.Time, home string, input io.Reader, spawn func(string) error) reviewer.Result {
	if home == "" {
		return failed()
	}
	raw, in, err := hook.ReadInput(input)
	if err != nil {
		return reviewer.Result{}.Deny(reviewer.InvalidInput, "Invalid hook input.")
	}
	direct := func() reviewer.Result {
		if time.Until(end) < time.Millisecond {
			return failed()
		}
		return hook.Evaluate(start, end, home, in, config.Load)
	}
	if len(raw) > maxFrame {
		return direct()
	}
	dir := filepath.Join(home, config.Dir)
	info, err := evidence.Stat(dir, evidence.ConfigDir)
	if err != nil || time.Until(end) < time.Millisecond {
		return failed()
	}
	if directOnly(dir, info) {
		return direct()
	}
	path, err := os.Executable()
	if err != nil {
		return failed()
	}
	exe, err := executable(path)
	if err != nil {
		return failed()
	}
	until := time.Now().Add(startup)
	if end.Before(until) {
		until = end
	}
	started := false
	for {
		c, err := dial(home, until)
		if err == nil {
			defer c.Close()
			return exchange(c, exe, start, end, raw, direct)
		}
		if !absent(err) && !busy(err) {
			return failed()
		}
		if absent(err) && !started {
			started = true
			if spawn(path) != nil {
				return direct()
			}
		}
		if time.Until(until) <= 0 {
			return direct()
		}
		time.Sleep(min(10*time.Millisecond, time.Until(until)))
	}
}

func exchange(c conn, exe stamp, start, end time.Time, raw json.RawMessage, direct func() reviewer.Result) reviewer.Result {
	// Once a byte may have been sent, a lost reply must never cause a second review.
	now := time.Now()
	ms := end.Sub(now).Milliseconds()
	frame := encodeFrame(request{version, exe, ms, now.Sub(start).Milliseconds(), raw})
	if frame == nil {
		return direct()
	}
	if ms < 1 || c.SetDeadline(end) != nil {
		return failed()
	}
	if n, err := c.Write(frame); err != nil || n != len(frame) {
		return failed()
	}
	var reply response
	if !readFrame(c, &reply) || reply.Reason == nil || reply.AuditFailed == nil || !time.Now().Before(end) {
		return failed()
	}
	r := reviewer.Result{AuditFailed: *reply.AuditFailed}
	switch {
	case reply.Decision == "stale" && *reply.Reason == "" && !*reply.AuditFailed:
		return direct()
	case reply.Decision == "allow" && *reply.Reason == "":
		return r
	case reply.Decision == "deny" && *reply.Reason != "":
		return r.Deny(reviewer.ReviewerRefusal, *reply.Reason)
	default:
		return failed()
	}
}

func Serve(home string) error {
	path, err := os.Executable()
	if err != nil {
		return err
	}
	return serve(home, path, 10*time.Minute)
}

func serve(home, path string, idle time.Duration) error {
	exe, err := executable(path)
	if err != nil {
		return err
	}
	l, err := listen(home)
	if err != nil {
		return err
	}
	defer l.Close()
	var wg sync.WaitGroup
	var mu sync.Mutex
	active := 0
	last := time.Now()
	done := make(chan struct{})
	defer close(done)
	go func() {
		tick := time.NewTicker(min(idle, time.Second))
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-tick.C:
				current, err := executable(path)
				mu.Lock()
				expired := active == 0 && time.Since(last) >= idle
				mu.Unlock()
				if expired || err != nil || current != exe {
					l.Close()
					return
				}
			}
		}
	}()
	for {
		c, err := l.Accept()
		if err != nil {
			wg.Wait()
			if errors.Is(err, os.ErrClosed) {
				return nil
			}
			return err
		}
		mu.Lock()
		if active >= maxHandlers {
			mu.Unlock()
			c.Close()
			continue
		}
		active++
		mu.Unlock()
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				c.Close()
				mu.Lock()
				active--
				last = time.Now()
				mu.Unlock()
			}()
			handle(c, home, exe, path, l.Close)
		}()
	}
}

func handle(c conn, home string, exe stamp, path string, stop func() error) {
	// A failed exchange, including a panic, is a denial at the client.
	defer func() { recover() }()
	accepted := time.Now()
	var req request
	if c.SetDeadline(accepted.Add(hook.Budget)) != nil || !readFrame(c, &req) {
		return
	}
	if req.Size <= 0 || req.DeadlineMS < 1 || req.DeadlineMS > config.MaxBudgetMS || req.ElapsedMS < 0 || req.ElapsedMS > config.MaxBudgetMS {
		return
	}
	current, err := executable(path)
	if req.Version != version || err != nil || current != exe || req.stamp != exe {
		if req.Version >= version {
			stop()
		}
		// Only this pre-review reply permits a client to evaluate locally.
		writeFrame(c, response{"stale", new(string), new(bool)})
		return
	}
	end := accepted.Add(time.Duration(req.DeadlineMS) * time.Millisecond)
	var in policy.Input
	if json.Unmarshal(req.Input, &in) != nil || time.Until(end) < time.Millisecond || c.SetDeadline(end) != nil {
		return
	}
	// Charge stdin and startup against both the outer and provider budgets.
	ctx, cancel := watchClient(c, end)
	defer cancel()
	cfg, err := config.Load(home)
	if err != nil {
		return
	}
	start := accepted.Add(-time.Duration(req.ElapsedMS) * time.Millisecond)
	r := (hook.Options{}).EvaluateLoaded(ctx, start, end, home, in, cfg, config.Load)
	if ctx.Err() == nil && time.Now().Before(end) {
		writeFrame(c, response{r.Decision(), &r.Reason, &r.AuditFailed})
	}
}

// One request per connection. EOF, a read error or further input ends the
// review. Closing the connection after writing the reply releases the reader.
func watchClient(c conn, end time.Time) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithDeadline(context.Background(), end)
	go func() {
		var extra [1]byte
		c.Read(extra[:])
		cancel()
	}()
	return ctx, cancel
}
