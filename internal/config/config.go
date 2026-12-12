package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/ariga39/agy-approve-for-me/internal/evidence"
)

const Dir = ".config/agy-approve-for-me"

type API struct {
	BaseURL, APIKey, Model string
	TimeoutMs              int64
	MinAllowProbability    *float64 `json:"minAllowProbability,omitempty"`
	MaxDenyProbability     *float64 `json:"maxDenyProbability,omitempty"`
}

// UnmarshalJSON distinguishes an absent probability from an explicit null.
// The same decoder is used by the hook and the benchmark API projection.
func (a *API) UnmarshalJSON(data []byte) error {
	type plain API
	v := plain{Model: "gpt-6-luna"}
	input := struct {
		*plain
		Min json.RawMessage `json:"minAllowProbability"`
		Max json.RawMessage `json:"maxDenyProbability"`
	}{plain: &v}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&input) != nil || input.Min != nil && input.Max != nil {
		return invalid
	}
	switch {
	case input.Max != nil:
		if json.Unmarshal(input.Max, &v.MaxDenyProbability) != nil || v.MaxDenyProbability == nil {
			return invalid
		}
	case input.Min != nil:
		if json.Unmarshal(input.Min, &v.MinAllowProbability) != nil || v.MinAllowProbability == nil {
			return invalid
		}
	default:
		floor := .85
		v.MinAllowProbability = &floor
	}
	*a = API(v)
	return nil
}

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
type Config struct {
	Files  []evidence.FileEvidence `json:"-"`
	API    API
	Policy Policy
	Audit  Audit
}

func Expand(home, path string) string {
	if path == "~" {
		return home
	}
	if strings.HasPrefix(path, "~/") {
		return filepath.Join(home, path[2:])
	}
	return path
}

func secure(info os.FileInfo, mode os.FileMode) bool {
	return info.Mode() == mode && info.Sys().(*syscall.Stat_t).Uid == uint32(os.Getuid())
}

var invalid = errors.New("invalid host configuration")

func Load(home string) (Config, error) {
	var c Config
	limit := 16384
	// A pointer distinguishes an omitted budget from explicit JSON null.
	input := struct {
		*Config
		Policy struct {
			*Policy
			Limit *int `json:"maxTrustedRuleBytes"`
		}
	}{Config: &c}
	input.Policy.Policy = &c.Policy
	input.Policy.Limit = &limit
	f, e := openConfig(home)
	if e != nil {
		return c, e
	}
	defer f.Close()
	reader, e := evidence.Start(f)
	if e != nil {
		return c, invalid
	}
	dec := json.NewDecoder(reader)
	dec.DisallowUnknownFields()
	if dec.Decode(&input) != nil || dec.Decode(new(any)) != io.EOF || input.Policy.Limit == nil {
		return c, invalid
	}
	file, e := reader.Finish()
	if e != nil || file.Mode != 0600 {
		return c, invalid
	}
	c.Files = []evidence.FileEvidence{file}
	c.Policy.MaxTrustedRuleBytes = *input.Policy.Limit
	if !validAPI(c.API) || c.Policy.MaxUserHistoryBytes <= 0 {
		return c, invalid
	}
	if err := c.loadRules(home); err != nil {
		return c, err
	}
	for _, p := range c.Policy.ProtectedPaths {
		if !filepath.IsAbs(Expand(home, p)) {
			return c, invalid
		}
	}
	for _, p := range c.Policy.ProtectedBasenames {
		if _, e := filepath.Match(p, ""); e != nil || strings.Contains(p, "/") {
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
		if !filepath.IsAbs(c.Audit.Path) {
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
	dir := filepath.Join(home, Dir)
	d, e := os.Lstat(dir)
	if e != nil || !secure(d, os.ModeDir|0700) {
		return nil, invalid
	}
	f, e := os.OpenFile(filepath.Join(dir, "config.json"), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, invalid
	}

	info, e := f.Stat()
	if e != nil || !secure(info, 0600) {
		f.Close()
		return nil, invalid
	}

	return f, nil
}

func validAPI(a API) bool {
	u, e := url.Parse(a.BaseURL)
	if e != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		!(u.Scheme == "https" || (u.Scheme == "http" && (u.Hostname() == "localhost" || net.ParseIP(u.Hostname()).IsLoopback()))) ||
		strings.TrimSpace(a.APIKey) == "" || a.APIKey == "REPLACE_ME" || strings.TrimSpace(a.Model) == "" {
		return false
	}
	if a.TimeoutMs <= 0 {
		return false
	}
	if cap := a.MaxDenyProbability; cap != nil {
		return a.MinAllowProbability == nil && *cap > 0 && *cap < 1
	}
	return a.MinAllowProbability != nil && *a.MinAllowProbability > 0 && *a.MinAllowProbability <= 1
}

// LoadAPI projects only the reviewer connection and thresholds. It never opens rule files.
func LoadAPI(home string) (API, error) {
	f, err := openConfig(home)
	if err != nil {
		return API{}, err
	}
	defer f.Close()
	var input struct{ API API }
	dec := json.NewDecoder(f)
	if dec.Decode(&input) != nil || dec.Decode(new(any)) != io.EOF || !validAPI(input.API) {
		return API{}, invalid
	}
	return input.API, nil
}
