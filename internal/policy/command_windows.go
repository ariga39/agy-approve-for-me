package policy

import (
	"path/filepath"
	"slices"
	"strings"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/pathutil"
)

func absolute(home, cwd, path string) string {
	path = config.Expand(home, path)
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}
	return filepath.Join(cwd, path)
}

type windowsAnalysis struct {
	*PolicyOutcome
	home, brain, canonical, session string
	paths                           []string
	protected                       func(string) bool
	bytes, nodes, work              int
}

func (a *PolicyOutcome) command(home, cmd string, c config.Config, in Input, brain, canonical string, paths []string, protected func(string) bool) Result {
	w := windowsAnalysis{
		PolicyOutcome: a, home: home, brain: brain, canonical: canonical,
		session: in.ConversationID, paths: paths, protected: protected,
	}
	p, result := w.parse(cmd, 0)
	if result != Review {
		return result
	}
	dir, exists := resolve(in.Cwd)
	a.Targets = append(a.Targets, dir)
	if result := w.checkCommands(p.commands, []string{in.Cwd}, 0); result != Review {
		return result
	}
	if exists && c.API.UsesV3Policy() && p.literal {
		if operands, ok := p.commands[0].inspectionOperands(); ok {
			a.inspect(home, in, brain, canonical, protected, operands)
		}
	}
	return Review
}

// Retain the unchanged directory on failure or conditional execution.
// An empty candidate represents a dynamic location, never a path to open.
func (a *windowsAnalysis) checkCommands(commands []psCommand, dirs []string, depth int) Result {
	for _, cmd := range commands {
		name := windowsCommand(filepath.Base(cmd.name))
		switch name {
		case "format-volume", "clear-disk", "diskpart", "diskpart.exe", "format", "format.com":
			return DestructiveCommand
		}
		a.work += (len(cmd.args) + 1) * len(dirs)
		if a.work > maxShellWork {
			return Deny
		}
		operands, dest := cmd.operands()
		for _, cwd := range dirs {
			if result := a.target(cmd.name, cwd, false); result != Review {
				return result
			}
			for i, arg := range operands {
				destructive := name == "remove-item" || name == "move-item" && i != dest
				if result := a.target(arg, cwd, destructive); result != Review {
					return result
				}
			}
			if name == "set-location" || name == "push-location" || name == "pop-location" {
				next := ""
				if len(operands) == 1 {
					path := operands[0]
					if pathutil.Valid(path) && !strings.ContainsAny(path, "$@[]") && (cwd != "" || filepath.IsAbs(config.Expand(a.home, path))) {
						next = absolute(a.home, cwd, path)
					}
				}
				if !slices.Contains(dirs, next) {
					dirs = append(dirs, next)
					if len(dirs) > maxShellDirs {
						return Deny
					}
				}
			}
		}
		if cmd.fallback {
			continue // Only a parsed wrapper can supply nested shell source.
		}
		if src := shellPayload(name, cmd.args); src != "" {
			nested, result := a.parse(src, depth+1)
			if result != Review {
				return result
			}
			if result := a.checkCommands(nested.commands, slices.Clip(dirs), depth+1); result != Review {
				return result
			}
		}
	}
	return Review
}

// A named destination may precede the source. Only the source can
// remove a protected ancestor when moving a file into a directory.
func (cmd psCommand) operands() ([]string, int) {
	var operands []string
	dest := -1
	for _, arg := range cmd.args {
		if strings.HasPrefix(arg, "-") {
			flag, value, attached := strings.Cut(arg, "=")
			if !attached {
				flag, value, attached = strings.Cut(arg, ":")
			}
			if strings.EqualFold(flag, "-destination") {
				dest = len(operands)
			}
			if !attached || value == "" {
				continue
			}
			arg, _ = psValue(value)
		}
		switch strings.ToLower(arg) {
		case "/f", "/s", "/q", "/d", "/y":
			continue
		}
		operands = append(operands, arg)
	}
	if dest == -1 && len(operands) > 1 {
		dest = len(operands) - 1
	}
	return operands, dest
}

// Reparse wrapper source for positive checks only. The PowerShell grammar
// also delimits the common cmd chains (&, &&, |, ||) and file redirects.
func shellPayload(name string, args []string) string {
	switch name {
	case "cmd", "cmd.exe", "pwsh", "pwsh.exe", "powershell", "powershell.exe":
	default:
		return ""
	}
	cmd := name == "cmd" || name == "cmd.exe"
	for i, arg := range args {
		flag := strings.ToLower(arg)
		if cmd && (flag == "/c" || flag == "/r") || !cmd && (flag == "-command" || flag == "-c" || flag == "/command") {
			return strings.Join(args[i+1:], " ")
		}
		if !cmd && strings.HasPrefix(flag, "-command:") {
			return arg[len("-command:"):]
		}
	}
	return ""
}

func (a *windowsAnalysis) target(word, cwd string, destructive bool) Result {
	if word == "" || strings.ContainsAny(word, "\r\n") {
		return Review
	}
	if provider, path, ok := strings.Cut(word, "::"); ok && strings.EqualFold(filepath.Base(provider), "filesystem") {
		word = path
	}
	word = filepath.ToSlash(strings.Trim(word, "‘’“”"))
	if scheme, _, ok := strings.Cut(word, "://"); ok && len(scheme) > 1 {
		return Review
	}
	head, tail, _ := strings.Cut(word, "/")
	switch strings.ToLower(head) {
	case "$home", "$env:userprofile", "${home}", "${env:userprofile}":
		word = "~/" + tail
	default:
		if strings.HasPrefix(head, "$") || strings.HasPrefix(head, "%") && !strings.EqualFold(head, "%userprofile%") {
			if tail == "" {
				return Review
			}
			cwd, word = "", tail
		}
	}
	if destructive {
		if strings.HasSuffix(word, "/*") {
			word = strings.TrimSuffix(word, "*")
		}
		if word == "/" {
			return DestructiveCommand
		}
	}
	if !pathutil.Valid(word) {
		word = windowsTargetName(word)
		if !pathutil.Valid(word) {
			if a.protected(strings.TrimRight(word, ". ")) {
				return Deny
			}
			return Review
		}
	}
	if cwd == "" && !filepath.IsAbs(config.Expand(a.home, word)) {
		suffix := strings.ToLower(filepath.ToSlash(filepath.Clean("/" + word)))
		if a.protected(suffix) || privateArtifact(suffix) {
			return Deny
		}
		for _, path := range a.paths {
			if strings.HasSuffix(strings.ToLower(filepath.ToSlash(path)), suffix) {
				return Deny
			}
		}
		if destructive {
			return DestructiveCommand
		}
		return Review
	}
	raw := absolute(a.home, cwd, word)
	real, _ := resolve(raw)
	a.Targets = append(a.Targets, real)
	if a.protected(raw) || isolated(a.brain, raw, a.session) ||
		real != "" && (a.protected(real) || isolated(a.canonical, real, a.session)) {
		return Deny
	}
	if destructive {
		if filepath.Dir(raw) == raw {
			return DestructiveCommand
		}
		for _, path := range a.paths {
			if within(path, raw) || real != "" && within(path, real) {
				return DestructiveCommand
			}
		}
	}
	return Review
}

// Recover the ordinary file name for positive checks only. Never open a
// device path or reinterpret a verbatim UNC share as a local directory.
func windowsTargetName(word string) string {
	for _, prefix := range []string{"//?/", "/??/", "//./"} {
		if path, ok := strings.CutPrefix(word, prefix); ok && len(path) >= 3 && path[1:3] == ":/" {
			word = path
			break
		}
	}
	base := strings.LastIndexByte(word, '/') + 1
	if stream := strings.IndexByte(word[base:], ':'); stream > 0 && base+stream != 1 {
		word = word[:base+stream]
	}
	return word
}
