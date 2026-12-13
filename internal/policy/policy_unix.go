//go:build !windows

package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ariga39/agy-approve-for-me/internal/config"
)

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

func (a *PolicyOutcome) command(home, brain, canonical string, paths []string, protected func(string) bool, c config.Config, in Input, cmd string) Result {
	call := in.ToolCall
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
	return Review
}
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
