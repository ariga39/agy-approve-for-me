package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/ariga39/agy-approve-for-me/internal/evidence"
	"github.com/ariga39/agy-approve-for-me/internal/pathutil"
	"github.com/ariga39/agy-approve-for-me/internal/strictjson"
)

const Dir = ".config/agy-approve-for-me"

type Policy struct {
	StandingRules       []string         `json:"standingRules"`
	MaxTrustedRuleBytes int              `json:"maxTrustedRuleBytes"`
	PeerRelayPatterns   []string         `json:"peerRelayPatterns"`
	MaxUserHistoryBytes int              `json:"maxUserHistoryBytes"`
	Relays              []*regexp.Regexp `json:"-"`
}
type Audit struct {
	Enabled bool
	Path    string
}

const DefaultBudgetMS = 12000
const MaxBudgetMS = 30000

type Inspection struct {
	Enabled         bool     `json:"enabled"`
	AllowedRoots    []string `json:"allowedRoots"`
	MaxRounds       int      `json:"maxRounds"`
	MaxCalls        int      `json:"maxCalls"`
	MaxBytesPerRead int      `json:"maxBytesPerRead"`
	MaxTotalBytes   int      `json:"maxTotalBytes"`
	MaxEntries      int      `json:"maxEntries"`
	HookBudgetMS    int64    `json:"hookBudgetMs"`
}

func (c Config) Inspect() bool { return c.Inspection != nil && c.Inspection.Enabled }

func DefaultInspection() Inspection {
	return Inspection{MaxRounds: 2, MaxCalls: 4, MaxBytesPerRead: 16384, MaxTotalBytes: 32768, MaxEntries: 100, HookBudgetMS: DefaultBudgetMS}
}

func (c *Config) inspection(raw json.RawMessage) error {
	if raw == nil {
		return nil
	}
	i := DefaultInspection()
	keys, err := fields(raw, &i)
	if err != nil || !keys["enabled"] {
		return invalid
	}
	if !i.Enabled {
		return nil
	}
	if c.API.Provider != OpenAIResponses && c.Escalation == nil || len(i.AllowedRoots) == 0 ||
		i.MaxRounds < 1 || i.MaxRounds > 3 || i.MaxCalls < 1 || i.MaxCalls > 4 ||
		i.MaxBytesPerRead < 1 || i.MaxBytesPerRead > 16384 || i.MaxTotalBytes < 1 || i.MaxTotalBytes > 32768 ||
		i.MaxEntries < 1 || i.MaxEntries > 100 || i.HookBudgetMS < DefaultBudgetMS || i.HookBudgetMS > MaxBudgetMS {
		return invalid
	}
	for n, path := range i.AllowedRoots {
		path = filepath.FromSlash(path)
		if !pathutil.Absolute(path) || strings.HasPrefix(path, "//") || filepath.Clean(path) != path {
			return invalid
		}
		i.AllowedRoots[n] = path
	}
	c.Inspection = &i
	return nil
}

func (c Config) ReviewerCapMS() int64 {
	if c.BenchmarkDeadlineMS > 0 {
		return c.BenchmarkDeadlineMS
	}
	if c.Inspect() {
		return c.Inspection.HookBudgetMS
	}
	return DefaultBudgetMS
}

type Config struct {
	Inspection          *Inspection             `json:"inspection,omitempty"`
	BenchmarkDeadlineMS int64                   `json:"-"`
	Files               []evidence.FileEvidence `json:"-"`
	API                 API
	Escalation          *Escalation `json:"escalation,omitempty"`
	Policy              Policy
	Audit               Audit
}

func Expand(home, path string) string {
	return pathutil.Expand(home, path)
}

var invalid = errors.New("invalid host configuration")

func Load(home string) (Config, error) {
	var c Config
	reader, e := openConfig(home)
	if e != nil {
		return c, e
	}
	defer reader.Close()
	if err := decode(reader, &c, true); err != nil {
		return c, err
	}
	file, e := reader.Finish()
	if e != nil {
		return c, invalid
	}
	c.Files = []evidence.FileEvidence{file}

	if c.Policy.MaxUserHistoryBytes <= 0 {
		return c, invalid
	}
	if err := c.validateRules(); err != nil {
		return c, err
	}
	for _, p := range c.Policy.PeerRelayPatterns {
		r, e := regexp.Compile(p)
		if e != nil {
			return c, invalid
		}
		c.Policy.Relays = append(c.Policy.Relays, r)
	}
	if c.Audit.Enabled {
		if !pathutil.Valid(c.Audit.Path) {
			return c, invalid
		}
		c.Audit.Path = Expand(home, c.Audit.Path)
		if !pathutil.Absolute(c.Audit.Path) {
			return c, invalid
		}
	}
	return c, nil
}

func (c *Config) validateRules() error {
	p := &c.Policy
	left := p.MaxTrustedRuleBytes
	if left <= 0 || left > 1<<20 {
		return invalid
	}
	for _, rule := range p.StandingRules {
		left -= len(rule)
		if left < 0 || strings.TrimSpace(rule) == "" {
			return invalid
		}
	}
	return nil
}

func openConfig(home string) (*evidence.Reader, error) {
	dir := filepath.Join(home, Dir)
	if _, err := evidence.Stat(dir, evidence.ConfigDir); err != nil {
		return nil, invalid
	}
	r, err := evidence.Start(filepath.Join(dir, "config.json"), evidence.Config)
	if err != nil {
		return nil, invalid
	}
	return r, nil
}

// Projection decoding intentionally ignores host policy and never opens rule files.
func LoadAPI(home string) (Projection, error) {
	f, err := openConfig(home)
	if err != nil {
		return Projection{}, err
	}
	defer f.Close()
	var c Config
	if err := decode(f, &c, false); err != nil {
		return Projection{}, err
	}
	if _, err := f.Finish(); err != nil {
		return Projection{}, invalid
	}
	return Projection{API: c.API, Escalation: c.Escalation}, nil
}

// Validate applies the same resolver after benchmark overrides.
func (p Projection) Validate() error {
	data, err := json.Marshal(p)
	if err != nil {
		return invalid
	}
	return decode(bytes.NewReader(data), &Config{}, false)
}

func isASCII(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return r >= utf8.RuneSelf }) < 0
}

func decode(r io.Reader, c *Config, full bool) error {
	data, err := io.ReadAll(r)
	if err != nil || strictjson.CheckKeys(data, func(key, folded string) bool {
		// Preserve ASCII aliases without letting Unicode spellings bind ASCII fields.
		return isASCII(key) || !isASCII(folded)
	}) != nil {
		return invalid
	}
	var input struct{ API, Escalation, Policy, Audit, Inspection json.RawMessage }
	dec := json.NewDecoder(bytes.NewReader(data))
	if full {
		dec.DisallowUnknownFields()
	}
	if dec.Decode(&input) != nil {
		return invalid
	}
	p, err := resolve(input.API, input.Escalation)
	if err != nil {
		return err
	}
	c.API, c.Escalation = p.API, p.Escalation
	if full && c.inspection(input.Inspection) != nil {
		return invalid
	}
	if c.Escalation != nil && c.Escalation.MinRemainingBudgetMs > c.ReviewerCapMS() {
		return invalid
	}
	if !full {
		return nil
	}
	limit := 16384
	policy := struct {
		*Policy
		Limit *int `json:"maxTrustedRuleBytes"`
	}{&c.Policy, &limit}
	for _, part := range []struct {
		raw json.RawMessage
		dst any
	}{{input.Policy, &policy}, {input.Audit, &c.Audit}} {
		if part.raw == nil {
			continue
		}
		dec := json.NewDecoder(bytes.NewReader(part.raw))
		dec.DisallowUnknownFields()
		if dec.Decode(part.dst) != nil {
			return invalid
		}
	}
	if policy.Limit == nil {
		return invalid
	}
	c.Policy.MaxTrustedRuleBytes = *policy.Limit
	return nil
}
