package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/transcript"
)

type Call struct {
	Name string                     `json:"name"`
	Args map[string]json.RawMessage `json:"args"`
	ID   string                     `json:"id,omitempty"`
}
type Input struct {
	transcript.Session
	HookEventName, Cwd string
	WorkspacePaths     []string
	ToolCall           Call
}
type Result int

const (
	Deny Result = iota
	Allow
	Review
)

func within(path, root string) bool {
	rel, e := filepath.Rel(root, path)
	return e == nil && filepath.IsLocal(rel)
}

// Resolve the existing prefix as well for writes to a new file.
func resolve(path string) (string, bool) {
	real, e := filepath.EvalSymlinks(path)
	if e == nil {
		return real, true
	}
	if !os.IsNotExist(e) {
		return "", false
	}
	if _, e := os.Lstat(path); !os.IsNotExist(e) {
		return "", false
	}
	dir, name := filepath.Split(strings.TrimRight(path, "/"))
	if dir == "" || name == ".." || name == "." {
		return "", false
	}
	parent, _ := resolve(dir)
	if parent == "" {
		return "", false
	}
	return filepath.Join(parent, name), false
}

func absolute(home, cwd, path string) string {
	if path == "~" {
		return home
	}
	if strings.HasPrefix(path, "~/") {
		return home + path[1:]
	}
	if filepath.IsAbs(path) {
		return path
	}
	return cwd + "/" + path
}

var catastrophic = regexp.MustCompile(`(?i)\bmkfs\b|\bdd\b[^;&|\n]*\bof=/dev/(?:r?disk|sd|hd|vd|nvme|mmcblk|mapper/|dm-|block/)|\brm\s+(?:-\S+\s+)+/(?:\*+)?(?:\s|$|[;&|])`)
var separators = regexp.MustCompile(`[\s;|&<>='"\x60()]+`)

var commandBreak = regexp.MustCompile(`[;|&\n\x60()]+`)
var recursive = regexp.MustCompile(`^(--recursive|-[^-]*[rR].*)$`)
var shellWord = regexp.MustCompile(`(?:[^\s'"]+|'[^']*'|"[^"]*")+`)

// Limit the reverse containment check to operands of destructive commands.
// An ancestor mentioned in a separate command (such as ls) is harmless.
func removesAncestor(cmd, home, cwd string, paths []string) bool {
	for _, part := range commandBreak.Split(cmd, -1) {
		words := shellWord.FindAllString(part, -1)
		for i, word := range words {
			op := filepath.Base(strings.Trim(word, "\"'"))
			if op != "rm" && op != "mv" {
				continue
			}
			args := words[i+1:]
			destructive := op == "mv"
			for _, arg := range args {
				flag := strings.Trim(arg, "\"'")
				if flag == "--" {
					break
				}
				if recursive.MatchString(flag) {
					destructive = true
					break
				}
			}
			if !destructive {
				continue
			}
			for _, arg := range args {
				target := strings.Trim(arg, "\"'")
				if target == "" || strings.HasPrefix(target, "-") {
					continue
				}
				raw := absolute(home, cwd, target)
				real, _ := resolve(raw)
				for _, p := range paths {
					if within(p, raw) || (real != "" && within(p, real)) {
						return true
					}
				}
			}
			break
		}
	}
	return false
}

func Check(home, exe string, c config.Config, in Input) Result {
	call := in.ToolCall
	if in.HookEventName != "PreToolUse" || !filepath.IsAbs(in.Cwd) || call.Name == "" || call.Args == nil {
		return Deny
	}
	brain := filepath.Join(home, ".gemini/antigravity-cli/brain")
	paths := []string{filepath.Join(home, config.Dir), filepath.Join(home, ".gemini/config/hooks.json"), filepath.Join(home, ".gemini/antigravity-cli/settings.json"), exe}
	if c.Audit.Enabled {
		paths = append(paths, c.Audit.Path)
	}
	for _, p := range c.Policy.ProtectedPaths {
		paths = append(paths, config.Expand(home, p))
	}
	for _, log := range []string{in.TranscriptPath, transcript.Log(brain, in.ConversationID), transcript.Log(brain, in.RootConversationID)} {
		if filepath.IsAbs(log) {
			paths = append(paths, log, filepath.Join(filepath.Dir(log), "transcript.jsonl"))
		}
	}
	for _, p := range paths {
		if real, _ := resolve(p); real != "" && real != p {
			paths = append(paths, real)
		}
	}
	protected := func(path string) bool {
		for _, pattern := range append([]string{".env", ".env.*"}, c.Policy.ProtectedBasenames...) {
			if ok, _ := filepath.Match(pattern, filepath.Base(path)); ok {
				return true
			}
		}
		for _, p := range paths {
			if within(path, p) {
				return true
			}
		}
		return false
	}
	blocked := func(path string, requireResolution bool) bool {
		raw := absolute(home, in.Cwd, path)
		real, _ := resolve(raw)
		if protected(filepath.Clean(raw)) {
			return true
		}
		if real == "" {
			// A shell word can be an expression rather than a path.
			return requireResolution
		}
		return protected(real)
	}
	var read string
	for key, value := range call.Args {
		k := strings.ToLower(key)
		if strings.HasSuffix(k, "path") || k == "file" || k == "targetfile" || k == "filename" || k == "sourcefile" || k == "destinationfile" || k == "cwd" || k == "directory" {
			var path string
			if json.Unmarshal(value, &path) != nil || path == "" || blocked(path, true) {
				return Deny
			}
			if key == "Path" {
				read = path
			}
		}
	}
	if call.Name == "run_command" {
		var cmd string
		if json.Unmarshal(call.Args["CommandLine"], &cmd) != nil || strings.TrimSpace(cmd) == "" {
			return Deny
		}
		cmd = strings.NewReplacer("$HOME", home, "${HOME}", home).Replace(cmd)
		if removesAncestor(cmd, home, in.Cwd, paths) {
			return Deny
		}
		cmd = strings.NewReplacer("'", "", "\"", "").Replace(cmd)
		if catastrophic.MatchString(cmd) {
			return Deny
		}
		for _, word := range separators.Split(cmd, -1) {
			if word != "" && !strings.HasPrefix(word, "-") && !strings.Contains(word, "://") && blocked(word, false) {
				return Deny
			}
		}
	}
	if call.Name == "read_file" {
		if read == "" {
			return Deny
		}
		raw := absolute(home, in.Cwd, read)
		real, exists := resolve(raw)
		if exists && !protected(real) {
			for _, root := range in.WorkspacePaths {
				if !filepath.IsAbs(root) {
					continue
				}
				workspace, e := filepath.EvalSymlinks(root)
				if e == nil && real != workspace && within(real, workspace) && within(filepath.Clean(raw), root) {
					return Allow
				}
			}
		}
	}
	return Review
}
