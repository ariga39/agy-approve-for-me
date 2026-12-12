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
	if dir == "" || name == ".." {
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

var catastrophic = regexp.MustCompile(`(?i)^dd\b[^;&|\n]*\bof=/dev/(?:r?disk|sd|hd|vd|nvme|mmcblk|mapper/|dm-|block/)|^rm\s+(?:--?[^-\s]\S*\s+)+/(?:\*+)?(?:\s|$|[;&|])`)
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
	if in.HookEventName != "PreToolUse" || !filepath.IsAbs(in.Cwd) || call.Name == "" {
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
		base := filepath.Base(path)
		if (base == ".env" || strings.HasPrefix(base, ".env.")) && !slices.Contains(EnvironmentTemplates, base) {
			return true
		}
		for _, pattern := range c.Policy.ProtectedBasenames {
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
	blocked := func(raw string, mode pathMode) Result {
		// A dynamic cd can put a relative operand under any parent. Keep
		// checking literal suffixes without resolving a fabricated host path.
		if rel, ok := strings.CutPrefix(raw, unknownDir+"/"); ok {
			if mode == destructiveTarget {
				return DestructiveCommand
			}
			rel = filepath.Clean("/" + rel)
			if protected(rel) {
				return Deny
			}
			for _, p := range paths {
				if strings.HasSuffix(p, rel) {
					return Deny
				}
			}
			return Review
		}
		real, _ := resolve(raw)
		a.Targets = append(a.Targets, real)
		if real == "" {
			if info, err := os.Lstat(raw); err == nil && info.Mode()&os.ModeSymlink != 0 {
				return Deny
			}
		}
		clean := filepath.Clean(raw)
		if protected(clean) || isolated(brain, raw, in.ConversationID) || real != "" && (protected(real) || isolated(canonical, real, in.ConversationID)) {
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
		analysis := shellAnalysis{PolicyOutcome: a, home: home, blocked: blocked, result: Review}
		a.trackDir(in.Cwd)
		file := analysis.parse(cmd)
		if file != nil {
			analysis.visit(file, []string{in.Cwd})
		}
		if analysis.result != Review {
			return analysis.result
		}
		if c.API.UsesV3Policy() {
			for key, value := range call.Args {
				if !inspectionField(key, value) {
					return Review
				}
			}
			operands, ok := inspectionOperands(cmd, file)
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
	if !fileTool || target == "" || pathCount != 1 {
		return Review
	}
	if strings.HasPrefix(target, brain+"/") || within(target, brain) || (canonical != "" && within(real, canonical)) {
		if scratchPermission(brain, canonical, in.ConversationID, target, real) {
			a.Grant = SessionScratch
		}
		return Review
	}
	if c.API.UsesV3Policy() {
		a.TargetScope = workspaceScope(target, real, in.WorkspacePaths)
	}
	if call.Name == "read_file" && exists {
		for _, root := range in.WorkspacePaths {
			if !filepath.IsAbs(root) {
				continue
			}
			workspace, e := filepath.EvalSymlinks(root)
			if e == nil && real != workspace && within(real, workspace) && workspaceName(target, root, workspace) {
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

var EnvironmentTemplates = []string{".env.example", ".env.sample", ".env.template"}

func inspectionField(key string, raw json.RawMessage) bool {
	switch key {
	case "CommandLine", "BypassSandbox":
		return true
	case "WaitMsBeforeAsync", "NotificationTimeoutSeconds":
		var n *float64
		return json.Unmarshal(raw, &n) == nil && n != nil
	case "toolSummary":
		var s *string
		return json.Unmarshal(raw, &s) == nil && s != nil
	case "IsDaemon":
		return string(raw) == "false"
	}
	return false
}

func parentArtifact(brain, canonical, raw, real string, s transcript.Session) bool {
	id := s.RootConversationID
	if !transcript.ValidID(id) || !transcript.ValidID(s.ConversationID) || id == s.ConversationID || canonical == "" ||
		strings.Contains(raw, "/../") || privateArtifact(raw) || privateArtifact(real) ||
		!strings.HasPrefix(raw, filepath.Join(brain, id)+"/") || !strings.HasPrefix(real, filepath.Join(canonical, id)+"/") {
		return false
	}
	info, err := os.Stat(real)
	return err == nil && info.Mode().IsRegular()
}
