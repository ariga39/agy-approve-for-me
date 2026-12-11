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
)

const Dir = ".config/agy-approve-for-me"

type API struct {
	BaseURL, APIKey, Model string
	TimeoutMs              int64
	MinAllowProbability    *float64
}
type Policy struct {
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
	dir := filepath.Join(home, Dir)
	d, e := os.Lstat(dir)
	if e != nil || !secure(d, os.ModeDir|0700) {
		return c, invalid
	}
	f, e := os.OpenFile(filepath.Join(dir, "config.json"), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return c, invalid
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !secure(info, 0600) {
		return c, invalid
	}
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if dec.Decode(&c) != nil || dec.Decode(new(any)) != io.EOF {
		return c, invalid
	}
	a := c.API
	u, e := url.Parse(a.BaseURL)
	if e != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		!(u.Scheme == "https" || (u.Scheme == "http" && (u.Hostname() == "localhost" || net.ParseIP(u.Hostname()).IsLoopback()))) ||
		strings.TrimSpace(a.APIKey) == "" || a.APIKey == "REPLACE_ME" || strings.TrimSpace(a.Model) == "" {
		return c, invalid
	}
	if a.MinAllowProbability == nil || *a.MinAllowProbability <= 0 || *a.MinAllowProbability > 1 || a.TimeoutMs <= 0 || c.Policy.MaxUserHistoryBytes <= 0 {
		return c, invalid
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
