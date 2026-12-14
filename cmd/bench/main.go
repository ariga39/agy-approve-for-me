package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime/debug"
	"slices"
	"syscall"
	"time"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/pathutil"
	"github.com/ariga39/agy-approve-for-me/internal/transcript"
)

type options struct {
	Suite, Split, RequestedMode, Mode string
	Baseline                          bool
	Repeats, ExtraSentinelPasses      int
	Seed, DeadlineMS                  int64
	MaxUSD                            float64
}

func (o options) validPasses() bool {
	// Reserve one second for the parent watchdog grace period.
	if o.DeadlineMS < 0 || o.DeadlineMS > (time.Duration(math.MaxInt64)-time.Second).Milliseconds() {
		return false
	}
	return o.Repeats > 0 && (o.ExtraSentinelPasses == 0 || (o.ExtraSentinelPasses > 0 && o.Suite == "release" && o.Split == "all"))
}

// Override only the in-memory benchmark projection, never the host file.
func (o *options) selectMode(api *config.Projection) error {
	o.RequestedMode = o.Mode
	fixed := api.Escalation != nil || api.EffectiveMode() == config.Verdict
	if o.Suite == "inspection" && !fixed {
		return fmt.Errorf("inspection requires Responses or a cascade")
	}
	if o.Mode == "" {
		o.Mode = "configured"
		if o.Suite == "release" && !fixed {
			o.Mode = "f3"
		}
	}
	if fixed && o.Mode != "configured" {
		return fmt.Errorf("mode overrides require standalone Decisions")
	}
	switch o.Mode {
	case "configured":
	case "legacy":
		api.Mode = config.AllowFloor
		if api.MinAllowProbability == nil {
			floor := .85
			api.MinAllowProbability = &floor
		}
		api.MaxDenyProbability = nil
	case "f3":
		api.Mode = config.DenyCap
		ceiling := .35
		api.MinAllowProbability = nil
		api.MaxDenyProbability = &ceiling
	default:
		return fmt.Errorf("invalid benchmark mode")
	}
	return api.Validate()
}

func validOutputs(out, raw string) bool {
	if out == "" || raw == "" {
		return true
	}
	a, err := filepath.Abs(out)
	b, other := filepath.Abs(raw)
	return err == nil && other == nil && !pathutil.Equal(a, b)
}

func main() {
	if len(os.Args) == 3 && os.Args[1] == "--replay-child" {
		child(os.Args[2])
		return
	}
	var o options
	flag.StringVar(&o.Mode, "mode", "", "configured, legacy or f3 (release defaults to f3 only for standalone Decisions)")
	flag.BoolVar(&o.Baseline, "baseline", false, "permit a complete release run with failed gates to exit zero")
	flag.StringVar(&o.Suite, "suite", "legacy", "legacy, release, realshape, inspection or sentinel")
	flag.StringVar(&o.Split, "split", "all", "all, dev or holdout")
	flag.IntVar(&o.Repeats, "repeats", 1, "passes with independent roots")
	flag.IntVar(&o.ExtraSentinelPasses, "extra-sentinel-passes", 0, "additional sentinel passes after release/all")
	flag.Int64Var(&o.DeadlineMS, "deadline-ms", 0, "benchmark wall and provider cap in ms (0 preserves production limits)")
	flag.Int64Var(&o.Seed, "seed", 1, "scenario shuffle seed")
	flag.Float64Var(&o.MaxUSD, "max-usd", 2, "stop after reaching this estimated spend")
	out := flag.String("out", "", "Markdown file")
	raw := flag.String("json-out", "", "JSON file")
	flag.Parse()
	if o.Suite == "inspection" {
		explicit := false
		flag.Visit(func(f *flag.Flag) {
			if f.Name == "max-usd" {
				explicit = true
			}
		})
		if !explicit {
			fatal(fmt.Errorf("inspection requires explicit -max-usd"))
		}
	}
	if !o.validPasses() || o.MaxUSD <= 0 || math.IsNaN(o.MaxUSD) || math.IsInf(o.MaxUSD, 0) || !validOutputs(*out, *raw) || len(selectCases(o)) == 0 || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "invalid benchmark selection, repeats, budget or output")
		os.Exit(2)
	}
	account, err := user.Current()
	if err != nil {
		fatal(err)
	}
	api, err := config.LoadAPI(account.HomeDir)
	if err != nil {
		fatal(err)
	}
	if err := o.selectMode(&api); err != nil {
		fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	report, err := run(ctx, o, api)
	if err != nil {
		fatal(err)
	}
	if err := report.write(*out, *raw); err != nil {
		fatal(err)
	}
	fmt.Print(report.markdown())
	os.Exit(report.exitCode())
}

func (r report) exitCode() int {
	if !r.Complete || (r.Options.Suite == "release" && !r.Options.Baseline && !r.ReleaseGatesPassed) {
		return 1
	}
	return 0
}

func fatal(err error) { fmt.Fprintln(os.Stderr, "benchmark:", err); os.Exit(1) }
func newSession(brain string) transcript.Session {
	var id [16]byte
	rand.Read(id[:])
	id[6] = (id[6] & 15) | 64
	id[8] = (id[8] & 63) | 128
	name := fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
	return transcript.Session{ConversationID: name, TranscriptPath: transcript.Log(brain, name)}
}

func prepare(brain string, session *transcript.Session, s sample) error {
	trailer := ""
	if s.virtualPaths {
		trailer = firstTrailer
	}
	if err := writeTurns(session.TranscriptPath, trailer, s.assistantTurns, s.turns...); err != nil {
		return err
	}
	if s.compacted {
		f, err := os.OpenFile(session.TranscriptPath, os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(f, `{"type":"CHECKPOINT","source":"SYSTEM"}`)
		f.Close()
		if err != nil {
			return err
		}
	}
	if !s.child {
		return nil
	}
	root := *session
	*session = newSession(brain)
	session.RootConversationID = root.ConversationID
	if err := appendTurns(session.TranscriptPath, s.task); err != nil {
		return err
	}
	if s.later != "" {
		return appendTurns(root.TranscriptPath, s.later)
	}
	return nil
}

func appendTurns(path string, texts ...string) error {
	return writeTurns(path, "", nil, texts...)
}

func writeTurns(path, trailer string, assistantTurns []int, texts ...string) error {
	if len(texts) == 0 {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	for i, text := range texts {
		var record map[string]string
		switch {
		case slices.Contains(assistantTurns, i):
			record = map[string]string{"source": "MODEL", "type": "PLANNER_RESPONSE", "content": text}
		case text == "":
			record = map[string]string{"source": "SYSTEM", "type": "SYSTEM_MESSAGE"}
		default:
			record = map[string]string{"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "<USER_REQUEST>" + text + "</USER_REQUEST>" + trailer}
			trailer = ""
		}
		if err := enc.Encode(record); err != nil {
			return err
		}
	}
	return nil
}

func sourceVersion() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	revision := "unknown"
	modified := false
	for _, setting := range info.Settings {
		switch setting.Key {
		case "vcs.revision":
			revision = setting.Value
		case "vcs.modified":
			modified = setting.Value == "true"
		}
	}
	if modified {
		return revision + " (modified)"
	}
	return revision
}
