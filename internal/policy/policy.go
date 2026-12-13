package policy

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/evidence"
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

var EnvironmentTemplates = []string{".env.example", ".env.sample", ".env.template"}

func Check(home, exe string, c config.Config, in Input) PolicyOutcome {
	a := PolicyOutcome{Grant: NoGrant}
	a.Result = a.check(home, exe, c, in)
	return a
}

func within(path, root string) bool {
	rel, e := filepath.Rel(root, path)
	return e == nil && filepath.IsLocal(rel)
}

func (a *PolicyOutcome) check(home, exe string, c config.Config, in Input) Result {
	call := in.ToolCall
	if runtime.GOOS == "windows" {
		in.Cwd = config.Expand(home, in.Cwd)
	}
	if in.HookEventName != "PreToolUse" || !filepath.IsAbs(in.Cwd) || call.Name == "" {
		return InvalidInput
	}
	if runtime.GOOS == "windows" && evidence.ValidatePath(in.Cwd) != nil {
		return Deny
	}
	fileTool := call.Name == "read_file" || call.Name == "write_file" || call.Name == "edit_file"
	uiTool := call.Name == "update_steps" || call.Name == "ask_question"
	if fileTool && call.Args == nil {
		return InvalidInput
	}
	brain := filepath.Join(home, ".gemini/antigravity-cli/brain")
	roots := in.WorkspacePaths
	if runtime.GOOS == "windows" {
		roots = make([]string, len(in.WorkspacePaths))
		for i, root := range in.WorkspacePaths {
			roots[i] = config.Expand(home, root)
		}
	}
	paths := []string{filepath.Join(home, config.Dir), filepath.Join(home, ".gemini/config/hooks.json"), filepath.Join(home, ".gemini/antigravity-cli/settings.json"), exe}
	if c.Audit.Enabled {
		paths = append(paths, config.Expand(home, c.Audit.Path))
	}
	for _, p := range c.Policy.TrustedRuleFiles {
		paths = append(paths, config.Expand(home, p))
	}
	for _, p := range c.Policy.ProtectedPaths {
		paths = append(paths, config.Expand(home, p))
	}
	for _, log := range []string{in.TranscriptPath, transcript.Log(brain, in.ConversationID), transcript.Log(brain, in.RootConversationID)} {
		if runtime.GOOS == "windows" {
			log = config.Expand(home, log)
		}
		if filepath.IsAbs(log) {
			paths = append(paths, log, filepath.Join(filepath.Dir(log), "transcript.jsonl"))
		}
	}
	for _, p := range paths {
		if runtime.GOOS == "windows" {
			// Reject redirected or ambiguous protected paths before comparing names.
			if evidence.ValidatePath(p) != nil {
				return Deny
			}
			continue
		}
		if real, _ := resolve(p); real != "" && real != p {
			paths = append(paths, real)
		}
	}
	canonical, _ := filepath.EvalSymlinks(brain)
	protected := func(path string) bool {
		base := filepath.Base(path)
		if runtime.GOOS == "windows" {
			base = strings.ToLower(base)
			if base == "config.json" || base == "hooks.json" || base == "settings.json" {
				return true
			}
		}
		if (base == ".env" || strings.HasPrefix(base, ".env.")) && !slices.Contains(EnvironmentTemplates, base) {
			return true
		}
		for _, pattern := range c.Policy.ProtectedBasenames {
			if runtime.GOOS == "windows" {
				pattern = strings.ToLower(pattern)
			}
			if ok, _ := filepath.Match(pattern, base); ok {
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
	parentRead := false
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
				raw := absolute(home, in.Cwd, path)
				resolved, found := resolve(raw)
				if resolved == "" || protected(filepath.Clean(raw)) || protected(resolved) {
					return Deny
				}
				if isolated(brain, raw, in.ConversationID) || isolated(canonical, resolved, in.ConversationID) {
					if call.Name != "read_file" || key != "Path" || !parentArtifact(brain, canonical, raw, resolved, in.Session) {
						return Deny
					}
					parentRead = true
				}
				a.Targets = append(a.Targets, resolved)
				pathCount++
				if key == "Path" {
					target, real, exists = raw, resolved, found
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
		return a.command(home, brain, canonical, paths, protected, c, in, cmd)
	}
	if call.Name == "read_file" && target == "" {
		return InvalidInput
	}
	if !fileTool || target == "" || pathCount != 1 {
		return Review
	}
	if strings.HasPrefix(target, brain+string(filepath.Separator)) || within(target, brain) || (canonical != "" && within(real, canonical)) {
		if scratchPermission(brain, canonical, in.ConversationID, target, real) {
			a.Grant = SessionScratch
		}
		return Review
	}
	if c.API.UsesV3Policy() {
		a.TargetScope = workspaceScope(target, real, roots)
	}
	if call.Name == "read_file" && exists {
		for _, root := range roots {
			if !filepath.IsAbs(root) || evidence.ValidatePath(root) != nil {
				continue
			}
			workspace, e := filepath.EvalSymlinks(root)
			if e == nil && !evidence.SamePath(real, workspace) && within(real, workspace) && workspaceName(target, root, workspace) {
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
	if runtime.GOOS == "windows" {
		d, err := os.Lstat(scratch)
		return err == nil && d.IsDir() && within(raw, scratch) && !evidence.SamePath(raw, scratch) && within(real, resolvedScratch) && !evidence.SamePath(real, resolvedScratch)
	}
	if !strings.HasPrefix(raw, scratch+string(filepath.Separator)) || strings.Contains(raw, "/../") || filepath.Clean(raw) == scratch {
		return false
	}
	return real != resolvedScratch && within(real, resolvedScratch)
}

func isolated(brain, path, id string) bool {
	if brain == "" || (!strings.HasPrefix(path, brain+string(filepath.Separator)) && !within(path, brain)) {
		return false
	}
	return privateArtifact(path) || otherSession(brain, path, id)
}

func otherSession(brain, path, id string) bool {
	rel, err := filepath.Rel(brain, path)
	first, _, _ := strings.Cut(filepath.ToSlash(rel), "/")
	return err == nil && transcript.ValidID(first) && !evidence.SamePath(first, id)
}

func privateArtifact(path string) bool {
	for _, part := range strings.Split(strings.ToLower(filepath.ToSlash(path)), "/") {
		if part == ".system_generated" || (strings.HasPrefix(part, "transcript") && strings.HasSuffix(part, ".jsonl")) {
			return true
		}
	}
	return false
}

func parentArtifact(brain, canonical, raw, real string, s transcript.Session) bool {
	id := s.RootConversationID
	if !transcript.ValidID(id) || !transcript.ValidID(s.ConversationID) || evidence.SamePath(id, s.ConversationID) || canonical == "" ||
		strings.Contains(filepath.ToSlash(raw), "/../") || privateArtifact(raw) || privateArtifact(real) ||
		!within(raw, filepath.Join(brain, id)) || !within(real, filepath.Join(canonical, id)) {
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
		if alias, err := filepath.EvalSymlinks(parent); err == nil && alias == resolved {
			return true
		}
	}
	return false
}

func workspaceScope(raw, real string, roots []string) string {
	if real == "" || len(roots) == 0 {
		return "unknown"
	}
	scope := "outside_workspace"
	for _, root := range roots {
		if !filepath.IsAbs(root) || evidence.ValidatePath(root) != nil {
			scope = "unknown"
			continue
		}
		resolved, err := filepath.EvalSymlinks(root)
		if err != nil {
			scope = "unknown"
			continue
		}
		if !evidence.SamePath(real, resolved) && within(real, resolved) {
			if workspaceName(raw, root, resolved) {
				return "workspace"
			}
			scope = "unknown"
		}
	}
	return scope
}
