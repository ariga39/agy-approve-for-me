package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"unicode/utf8"

	"github.com/ariga39/agy-approve-for-me/internal/evidence"
	"github.com/ariga39/agy-approve-for-me/internal/strictjson"
)

const Dir = ".config/agy-approve-for-me"

type Policy struct {
	StandingRules       []string `json:"standingRules"`
	TrustedRuleFiles    []string `json:"trustedRuleFiles"`
	MaxTrustedRuleBytes int      `json:"maxTrustedRuleBytes"`
	RuleTexts           []string `json:"-"`

	SanctionedRemotes, ProtectedPaths, ProtectedBasenames, PeerRelayPatterns []string
	MaxUserHistoryBytes                                                      int
	Relays                                                                   []*regexp.Regexp `json:"-"`
}
type Audit struct {
	Enabled bool
	Path    string
}

// ReviewerCapMS cannot be raised by host JSON.
func (c Config) ReviewerCapMS() int64 {
	if c.BenchmarkDeadlineMS > 0 {
		return c.BenchmarkDeadlineMS
	}
	return 12000
}

type Config struct {
	BenchmarkDeadlineMS int64                   `json:"-"`
	Files               []evidence.FileEvidence `json:"-"`
	API                 API
	Escalation          *Escalation `json:"escalation,omitempty"`
	Policy              Policy
	Audit               Audit
}

func Expand(home, path string) string {
	if path == "~" {
		return home
	}
	if runtime.GOOS == "windows" {
		path = filepath.FromSlash(path)
		const prefix = "%USERPROFILE%"
		if len(path) >= len(prefix) && strings.EqualFold(path[:len(prefix)], prefix) && (len(path) == len(prefix) || path[len(prefix)] == filepath.Separator) {
			return home + path[len(prefix):]
		}
		if strings.HasPrefix(path, "~\\") {
			return home + path[1:]
		}
	}
	if strings.HasPrefix(path, "~/") {
		return filepath.Join(home, path[2:])
	}
	return path
}

var invalid = errors.New("invalid host configuration")

func Load(home string) (Config, error) {
	var c Config
	f, e := openConfig(home)
	if e != nil {
		return c, e
	}
	defer f.Close()
	reader, e := evidence.Start(f, evidence.Config)
	if e != nil {
		return c, invalid
	}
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
	if err := c.loadRules(home); err != nil {
		return c, err
	}
	for _, p := range c.Policy.ProtectedPaths {
		if path := Expand(home, p); !filepath.IsAbs(path) || evidence.ValidatePath(path) != nil {
			return c, invalid
		}
	}
	for _, p := range c.Policy.ProtectedBasenames {
		if _, e := filepath.Match(p, ""); e != nil || strings.Contains(p, "/") || strings.ContainsRune(p, filepath.Separator) {
			return c, invalid
		}
	}
	for _, p := range c.Policy.PeerRelayPatterns {
		r, e := regexp.Compile(p)
		if e != nil {
			return c, invalid
		}
		c.Policy.Relays = append(c.Policy.Relays, r)
	}
	if c.Audit.Enabled {
		c.Audit.Path = Expand(home, c.Audit.Path)
		if !filepath.IsAbs(c.Audit.Path) || evidence.ValidatePath(c.Audit.Path) != nil {
			return c, invalid
		}
	}
	return c, nil
}

// loadRules preserves host order and shares one byte budget across both sources.
func (c *Config) loadRules(home string) error {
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
	var texts []string
	for _, name := range p.TrustedRuleFiles {
		path := Expand(home, name)
		if !filepath.IsAbs(path) {
			return invalid
		}
		text, file, err := evidence.ReadFile(path, left)
		if err != nil || !utf8.Valid(text) {
			return invalid
		}
		left -= len(text)
		texts = append(texts, string(text))
		c.Files = append(c.Files, file)
	}
	p.RuleTexts = texts
	return nil
}

func openConfig(home string) (*os.File, error) {
	return evidence.Open(filepath.Join(home, Dir, "config.json"), evidence.Config)
}

// Projection decoding intentionally ignores host policy and never opens rule files.
func LoadAPI(home string) (Projection, error) {
	f, err := openConfig(home)
	if err != nil {
		return Projection{}, err
	}
	defer f.Close()
	var c Config
	r, err := evidence.Start(f, evidence.Config)
	if err != nil {
		return Projection{}, invalid
	}
	if err := decode(r, &c, false); err != nil {
		return Projection{}, err
	}
	if _, err := r.Finish(); err != nil {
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
	var input struct{ API, Escalation, Policy, Audit json.RawMessage }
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
