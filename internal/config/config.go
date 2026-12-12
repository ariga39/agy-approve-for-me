package config

import (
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
)

const Dir = ".config/agy-approve-for-me"

type API struct {
	BaseURL, APIKey, Model string
	TimeoutMs              int64
	MinAllowProbability    *float64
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
	threshold := 0.85
	c := Config{API: API{Model: "gpt-6-luna", MinAllowProbability: &threshold}}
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
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if dec.Decode(&input) != nil || dec.Decode(new(any)) != io.EOF || input.Policy.Limit == nil {
		return c, invalid
	}
	c.Policy.MaxTrustedRuleBytes = *input.Policy.Limit
	if !validAPI(c.API) || c.Policy.MaxUserHistoryBytes <= 0 {
		return c, invalid
	}
	if err := c.Policy.LoadRules(home); err != nil {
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
	for _, p := range append([]string{`^\s*<hc\b`}, c.Policy.PeerRelayPatterns...) {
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

// LoadRules preserves host order and shares one byte budget across both sources.
func (p *Policy) LoadRules(home string) error {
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
		text, err := readRule(path, left)
		if err != nil {
			return invalid
		}
		left -= len(text)
		texts = append(texts, text)
	}
	p.RuleTexts = texts
	return nil
}

func readRule(path string, limit int) (string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", invalid
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		return "", invalid
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil || len(data) > limit || !utf8.Valid(data) {
		return "", invalid
	}
	return string(data), nil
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
	if a.MinAllowProbability == nil || *a.MinAllowProbability <= 0 || *a.MinAllowProbability > 1 || a.TimeoutMs <= 0 {
		return false
	}

	return true
}

// LoadAPI projects only the reviewer connection and thresholds. It never opens rule files.
func LoadAPI(home string) (API, error) {
	f, err := openConfig(home)
	if err != nil {
		return API{}, err
	}
	defer f.Close()
	floor := .85
	var input struct{ API API }
	input.API = API{Model: "gpt-6-luna", MinAllowProbability: &floor}
	dec := json.NewDecoder(f)
	if dec.Decode(&input) != nil || dec.Decode(new(any)) != io.EOF || !validAPI(input.API) {
		return API{}, invalid
	}
	return input.API, nil
}
