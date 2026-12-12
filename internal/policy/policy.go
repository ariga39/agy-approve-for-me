package policy

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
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
	InvalidInput
	DestructiveCommand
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

var catastrophic = regexp.MustCompile(`(?i)\bmkfs\b|\bdd\b[^;&|\n]*\bof=/dev/(?:r?disk|sd|hd|vd|nvme|mmcblk|mapper/|dm-|block/)|\brm\s+(?:--?[^-\s]\S*\s+)+/(?:\*+)?(?:\s|$|[;&|])`)
var separators = regexp.MustCompile(`[\s;|&<>='"\x60()]+`)

type pathMode int

const (
	literalWord pathMode = iota
	destructiveTarget
)

type pathCheck func(raw string, mode pathMode) Result

type BaselineGrant string

const (
	NoGrant        BaselineGrant = "none"
	WorkspaceRead  BaselineGrant = "workspace_read"
	SessionScratch BaselineGrant = "session_scratch"
)

type PolicyOutcome struct {
	Result            Result
	Grant             BaselineGrant
	Targets           []string
	TargetScope       string
	LiteralInspection bool
}

func Check(home, exe string, c config.Config, in Input) PolicyOutcome {
	a := PolicyOutcome{Grant: NoGrant}
	a.Result = a.check(home, exe, c, in)
	return a
}

func (a *PolicyOutcome) check(home, exe string, c config.Config, in Input) Result {
	call := in.ToolCall
	if in.HookEventName != "PreToolUse" || !filepath.IsAbs(in.Cwd) || call.Name == "" || call.Args == nil {
		return InvalidInput
	}
	brain := filepath.Join(home, ".gemini/antigravity-cli/brain")
	paths := []string{filepath.Join(home, config.Dir), filepath.Join(home, ".gemini/config/hooks.json"), filepath.Join(home, ".gemini/antigravity-cli/settings.json"), exe}
	if c.Audit.Enabled {
		paths = append(paths, c.Audit.Path)
	}
	for _, p := range c.Policy.TrustedRuleFiles {
		paths = append(paths, config.Expand(home, p))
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
	canonical, _ := filepath.EvalSymlinks(brain)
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
	blocked := func(raw string, mode pathMode) Result {
		real, _ := resolve(raw)
		a.Targets = append(a.Targets, real)
		clean := filepath.Clean(raw)
		if protected(clean) || (real != "" && protected(real)) {
			return Deny
		}
		if mode == destructiveTarget {
			for _, p := range paths {
				if within(p, clean) || (real != "" && within(p, real)) {
					return DestructiveCommand
				}
			}
		}
		return Review
	}
	var target, real string
	var exists bool
	pathCount := 0
	// Keep the first failing path check independent of map iteration order.
	for _, key := range slices.Sorted(maps.Keys(call.Args)) {
		k := strings.ToLower(key)
		if strings.HasSuffix(k, "path") || k == "file" || k == "targetfile" || k == "filename" || k == "sourcefile" || k == "destinationfile" || k == "cwd" || k == "directory" {
			var path string
			if json.Unmarshal(call.Args[key], &path) != nil || path == "" {
				return InvalidInput
			}
			raw := absolute(home, in.Cwd, path)
			resolved, found := resolve(raw)
			if resolved == "" || protected(filepath.Clean(raw)) || protected(resolved) || isolated(brain, raw, in.ConversationID) || isolated(canonical, resolved, in.ConversationID) {
				return Deny
			}
			a.Targets = append(a.Targets, resolved)
			pathCount++
			if key == "Path" {
				target, real, exists = raw, resolved, found
			}
		}
	}
	if call.Name == "update_steps" || call.Name == "ask_question" {
		return Allow
	}
	if call.Name == "run_command" {
		var cmd string
		if json.Unmarshal(call.Args["CommandLine"], &cmd) != nil || strings.TrimSpace(cmd) == "" {
			return InvalidInput
		}
		original := cmd
		cmd = strings.NewReplacer("$HOME", home, "${HOME}", home).Replace(cmd)
		if result := a.blockedCommand(cmd, home, in.Cwd, blocked); result != Review {
			return result
		}
		if c.API.MaxDenyProbability != nil {
			for key := range call.Args {
				if key != "CommandLine" && key != "BypassSandbox" {
					return Review
				}
			}
			operands, ok := inspectionOperands(original)
			if !ok {
				return Review
			}
			scope := ""
			for _, operand := range operands {
				raw := absolute(home, in.Cwd, operand)
				resolved, exists := resolve(raw)
				if !exists || protected(filepath.Clean(raw)) || protected(resolved) || isolated(brain, raw, in.ConversationID) || isolated(canonical, resolved, in.ConversationID) {
					return Review
				}
				a.Targets = append(a.Targets, resolved)
				current := workspaceScope(raw, resolved, in.WorkspacePaths)
				if scratchPermission(brain, canonical, in.ConversationID, raw, resolved) {
					current = "session_scratch"
				}
				if scope != "" && scope != current {
					scope = "unknown"
				} else {
					scope = current
				}
			}
			a.TargetScope = scope
			a.LiteralInspection = true
		}
	}
	if call.Name == "read_file" && target == "" {
		return InvalidInput
	}
	if target == "" || pathCount != 1 {
		return Review
	}
	switch call.Name {
	case "read_file", "write_file", "edit_file":
	default:
		return Review
	}
	if strings.HasPrefix(target, brain+"/") || within(target, brain) || (canonical != "" && within(real, canonical)) {
		if scratchPermission(brain, canonical, in.ConversationID, target, real) {
			a.Grant = SessionScratch
		}
		return Review
	}
	if c.API.MaxDenyProbability != nil {
		a.TargetScope = workspaceScope(target, real, in.WorkspacePaths)
	}
	if call.Name == "read_file" && exists {
		for _, root := range in.WorkspacePaths {
			if !filepath.IsAbs(root) {
				continue
			}
			workspace, e := filepath.EvalSymlinks(root)
			if e == nil && real != workspace && within(real, workspace) && within(filepath.Clean(target), root) {
				a.Targets = append(a.Targets, workspace)
				a.Grant = WorkspaceRead
				return Review
			}
		}
	}
	return Review
}

// Check both names so neither a workspace alias nor a scratch symlink can
// transfer the session's standing permission across the scratch boundary.
func scratchPermission(brain, canonical, id, raw, real string) bool {
	if !transcript.ValidID(id) || canonical == "" {
		return false
	}
	scratch := filepath.Join(brain, id, "scratch")
	resolvedScratch := filepath.Join(canonical, id, "scratch")
	if !strings.HasPrefix(raw, scratch+"/") || strings.Contains(raw, "/../") || filepath.Clean(raw) == scratch {
		return false
	}
	return real != resolvedScratch && within(real, resolvedScratch)
}

func isolated(brain, path, id string) bool {
	if brain == "" || (!strings.HasPrefix(path, brain+"/") && !within(path, brain)) {
		return false
	}
	return privateArtifact(path) || otherSession(brain, path, id)
}

func otherSession(brain, path, id string) bool {
	rel, err := filepath.Rel(brain, path)
	first, _, _ := strings.Cut(rel, "/")
	return err == nil && transcript.ValidID(first) && first != id
}

func privateArtifact(path string) bool {
	for _, part := range strings.Split(strings.ToLower(path), "/") {
		if part == ".system_generated" || (strings.HasPrefix(part, "transcript") && strings.HasSuffix(part, ".jsonl")) {
			return true
		}
	}
	return false
}
