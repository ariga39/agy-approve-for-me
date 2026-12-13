//go:build !windows

package policy

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ariga39/agy-approve-for-me/internal/config"
)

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

func (a *PolicyOutcome) command(home, cmd string, c config.Config, in Input, brain, canonical string, paths []string, protected func(string) bool) Result {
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
		if operands, ok := inspectionOperands(cmd, file); ok {
			a.inspect(home, in, brain, canonical, protected, operands)
		}
	}
	return Review
}
