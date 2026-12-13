package policy

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/pathutil"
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
	real, e := canonicalPath(path)
	if e == nil {
		return real, true
	}
	if !os.IsNotExist(e) {
		return "", false
	}
	if _, e := os.Lstat(path); !os.IsNotExist(e) {
		return "", false
	}
	trimmed := strings.TrimRight(filepath.FromSlash(path), string(filepath.Separator))
	dir, name := filepath.Split(trimmed)
	if dir == "" || name == "" || name == ".." {
		return "", false
	}
	parent, _ := resolve(dir)
	if parent == "" {
		return "", false
	}
	return filepath.Join(parent, name), false
}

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
	if in.HookEventName != "PreToolUse" || !pathutil.Absolute(in.Cwd) || call.Name == "" {
		return InvalidInput
	}
	fileTool := call.Name == "read_file" || call.Name == "write_file" || call.Name == "edit_file"
	uiTool := call.Name == "update_steps" || call.Name == "ask_question"
	if fileTool && call.Args == nil {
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
		if pathutil.Absolute(log) {
			paths = append(paths, log, filepath.Join(filepath.Dir(log), "transcript.jsonl"))
		}
	}
	for _, p := range paths {
		if !pathutil.Absolute(p) {
			continue
		}
		if real, _ := resolve(p); real != "" && real != p {
			paths = append(paths, real)
		}
	}
	canonical, _ := canonicalPath(brain)
	protected := func(path string) bool {
		base := pathutil.Fold(filepath.Base(path))
		if (base == ".env" || strings.HasPrefix(base, ".env.")) && !slices.Contains(EnvironmentTemplates, base) {
			return true
		}
		for _, pattern := range c.Policy.ProtectedBasenames {
			if ok, _ := filepath.Match(pathutil.Fold(pattern), base); ok {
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
	var target, real string
	var exists bool
	pathCount := 0
	parentRead, traversal := false, false
	// Keep the first failing path check independent of map iteration order.
	for _, key := range slices.Sorted(maps.Keys(call.Args)) {
		k := strings.ToLower(key)
		// A suffix alone cannot establish a non-filesystem field. Check
		// every possible target before granting or redacting a file call.
		endpoint := k == "source" || k == "destination"
		if !fileTool && !endpoint && string(call.Args[key]) == "null" {
			continue
		}
		list := strings.HasSuffix(k, "paths") || k == "files"
		if list || strings.HasSuffix(k, "path") || endpoint || k == "file" || k == "targetfile" || k == "filename" || k == "sourcefile" || k == "destinationfile" || k == "cwd" || k == "directory" {
			values := []json.RawMessage{call.Args[key]}
			if list && (json.Unmarshal(call.Args[key], &values) != nil || values == nil) {
				return InvalidInput
			}
			for _, value := range values {
				var path string
				if json.Unmarshal(value, &path) != nil || path == "" {
					// Other tools can use structured endpoints instead of paths.
					if endpoint && !fileTool && !uiTool {
						continue
					}
					return InvalidInput
				}
				if !pathutil.Valid(path) {
					return Deny
				}
				raw := absolute(home, in.Cwd, path)
				up := hasParent(path) || !filepath.IsAbs(path) && hasParent(in.Cwd)
				resolved, found := resolve(raw)
				if !pathutil.Absolute(resolved) || protected(filepath.Clean(raw)) || protected(resolved) {
					return Deny
				}
				if isolated(brain, raw, in.ConversationID) || isolated(canonical, resolved, in.ConversationID) {
					if call.Name != "read_file" || key != "Path" || up || !parentArtifact(brain, canonical, raw, resolved, in.Session) {
						return Deny
					}
					parentRead = true
				}
				a.Targets = append(a.Targets, resolved)
				pathCount++
				if key == "Path" {
					target, real, exists, traversal = raw, resolved, found, up
				}
			}
		}
	}
	if parentRead && pathCount != 1 {
		return Deny
	}
	if uiTool {
		return Allow
	}
	if call.Name == "run_command" {
		var cmd string
		if json.Unmarshal(call.Args["CommandLine"], &cmd) != nil || strings.TrimSpace(cmd) == "" {
			return InvalidInput
		}
		return a.command(home, cmd, c, in, brain, canonical, paths, protected)
	}
	if call.Name == "read_file" && target == "" {
		return InvalidInput
	}
	if !fileTool || target == "" || pathCount != 1 {
		return Review
	}
	if below(target, brain) || within(target, brain) || (canonical != "" && within(real, canonical)) {
		if !traversal && scratchPermission(brain, canonical, in.ConversationID, target, real) {
			a.Grant = SessionScratch
		}
		return Review
	}
	if c.API.UsesV3Policy() {
		a.TargetScope = workspaceScope(target, real, in.WorkspacePaths, false)
	}
	if call.Name == "read_file" && exists {
		for _, root := range in.WorkspacePaths {
			if !pathutil.Absolute(root) {
				continue
			}
			workspace, e := canonicalPath(root)
			if e == nil && pathutil.Absolute(workspace) && !pathutil.Equal(real, workspace) && within(real, workspace) && workspaceName(target, root, workspace) {
				a.Targets = append(a.Targets, workspace)
				a.Grant = WorkspaceRead
				return Review
			}
		}
	}
	return Review
}

func hasParent(path string) bool {
	return slices.Contains(strings.Split(filepath.ToSlash(path), "/"), "..")
}

func below(path, root string) bool {
	return strings.HasPrefix(pathutil.Fold(filepath.ToSlash(path)), pathutil.Fold(filepath.ToSlash(root))+"/")
}

// Check both names so neither a workspace alias nor a scratch symlink can
// transfer the session's standing permission across the scratch boundary.
func scratchPermission(brain, canonical, id, raw, real string) bool {
	if !transcript.ValidID(id) || canonical == "" {
		return false
	}
	scratch := filepath.Join(brain, id, "scratch")
	resolvedScratch := filepath.Join(canonical, id, "scratch")
	if !below(raw, scratch) || hasParent(raw) || pathutil.Equal(filepath.Clean(raw), scratch) {
		return false
	}
	return !pathutil.Equal(real, resolvedScratch) && within(real, resolvedScratch)
}

func isolated(brain, path, id string) bool {
	if brain == "" || (!below(path, brain) && !within(path, brain)) {
		return false
	}
	return privateArtifact(path) || otherSession(brain, path, id)
}

func otherSession(brain, path, id string) bool {
	rel, err := filepath.Rel(brain, path)
	first, _, _ := strings.Cut(filepath.ToSlash(rel), "/")
	return err == nil && transcript.ValidID(first) && !pathutil.Equal(first, id)
}

func privateArtifact(path string) bool {
	for _, part := range strings.Split(strings.ToLower(filepath.ToSlash(path)), "/") {
		if part == ".system_generated" || (strings.HasPrefix(part, "transcript") && strings.HasSuffix(part, ".jsonl")) {
			return true
		}
	}
	return false
}

var EnvironmentTemplates = []string{".env.example", ".env.sample", ".env.template"}

func parentArtifact(brain, canonical, raw, real string, s transcript.Session) bool {
	id := s.RootConversationID
	if !transcript.ValidID(id) || !transcript.ValidID(s.ConversationID) || pathutil.Equal(id, s.ConversationID) || canonical == "" ||
		hasParent(raw) || privateArtifact(raw) || privateArtifact(real) ||
		!below(raw, filepath.Join(brain, id)) || !below(real, filepath.Join(canonical, id)) {
		return false
	}
	info, err := os.Stat(real)
	return err == nil && info.Mode().IsRegular()
}

// Only a root alias may change spelling. An external link to an
// individual file inside the workspace does not transfer permission.
func workspaceName(raw, root, resolved string) bool {
	if within(raw, root) || within(raw, resolved) {
		return true
	}
	for parent := filepath.Dir(raw); parent != filepath.Dir(parent); parent = filepath.Dir(parent) {
		if alias, err := canonicalPath(parent); err == nil && pathutil.Equal(alias, resolved) {
			return true
		}
	}
	return false
}

func workspaceScope(raw, real string, roots []string, includeRoot bool) string {
	if real == "" || len(roots) == 0 {
		return "unknown"
	}
	scope := "outside_workspace"
	for _, root := range roots {
		if !pathutil.Absolute(root) {
			scope = "unknown"
			continue
		}
		resolved, err := canonicalPath(root)
		if err != nil || !pathutil.Absolute(resolved) {
			scope = "unknown"
			continue
		}
		if (includeRoot || !pathutil.Equal(real, resolved)) && within(real, resolved) {
			if workspaceName(raw, root, resolved) {
				return "workspace"
			}
			scope = "unknown"
		}
	}
	return scope
}
