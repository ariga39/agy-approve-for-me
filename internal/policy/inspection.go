package policy

import (
	"path/filepath"
	"regexp"
	"strings"
)

// Keep the proof language smaller than shell syntax. Only a single complete
// literal command is eligible. Never strip an unrecognized suffix or operator.
var literalLine = regexp.MustCompile(`^[ \t]*[a-z]+(?:[ \t]+(?:[a-zA-Z0-9_./%:+,-]+|'[a-zA-Z0-9_./%:+, -]*'|"[a-zA-Z0-9_./%:+, -]*"|'%s\\n'))*[ \t]*$`)

func inspectionOperands(line string) ([]string, bool) {
	if !literalLine.MatchString(line) {
		return nil, false
	}
	words := shellToken.FindAllString(line, -1)
	args := words[1:]
	for i, arg := range args {
		args[i] = unquote.Replace(arg)
	}
	switch words[0] {
	case "echo", "printf":
		for _, arg := range args {
			if strings.HasPrefix(arg, "-") {
				return nil, false
			}
		}
		if words[0] == "printf" && (len(args) == 0 || (args[0] != "%s" && args[0] != "%s\\n" && strings.Contains(args[0], "%"))) {
			return nil, false
		}
		return nil, true
	case "git":
		if len(args) != 2 {
			return nil, false
		}
		switch strings.Join(args, " ") {
		case "branch --show-current", "log --oneline", "diff --stat", "status --short":
			return []string{"."}, true
		}
		return nil, false
	case "test":
		if len(args) != 2 || (args[0] != "-f" && args[0] != "-s" && args[0] != "-d") {
			return nil, false
		}
		args = args[1:]
	case "wc":
		if len(args) > 0 && (args[0] == "-l" || args[0] == "-w") {
			args = args[1:]
		}
	case "ls":
		if len(args) == 0 {
			return []string{"."}, true
		}
	case "uniq":
		// The second operand is an output file.
		if len(args) != 1 {
			return nil, false
		}
	case "head", "tail", "cat", "sort":
	default:
		return nil, false
	}
	for _, arg := range args {
		if arg == "" || strings.HasPrefix(arg, "-") {
			return nil, false
		}
	}
	return args, len(args) > 0
}

func workspaceScope(raw, real string, roots []string) string {
	if real == "" || len(roots) == 0 {
		return "unknown"
	}
	scope := "outside_workspace"
	for _, root := range roots {
		resolved, err := filepath.EvalSymlinks(root)
		if err != nil || !filepath.IsAbs(root) {
			scope = "unknown"
			continue
		}
		if within(real, resolved) {
			if within(filepath.Clean(raw), root) {
				return "workspace"
			}
			scope = "unknown"
		}
	}
	return scope
}
