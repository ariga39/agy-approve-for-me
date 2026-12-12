package policy

import (
	"path/filepath"
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Keep the proof language smaller than shell syntax. Only a single complete
// literal command is eligible. Never strip an unrecognized suffix or operator.
var literalLine = regexp.MustCompile(`^[ \t]*[a-z]+(?:[ \t]+(?:[a-zA-Z0-9_./%:+,-]+|'[a-zA-Z0-9_./%:+, -]*'|"[a-zA-Z0-9_./%:+, -]*"|'%s\\n'))*[ \t]*$`)

func inspectionOperands(line string, file *syntax.File) ([]string, bool) {
	if len(file.Stmts) != 1 || !literalLine.MatchString(line) {
		return nil, false
	}
	stmt := file.Stmts[0]
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || stmt.Background || stmt.Negated || len(stmt.Redirs) != 0 || len(call.Assigns) != 0 || len(call.Args) == 0 {
		return nil, false
	}
	words := make([]string, len(call.Args))
	for i, arg := range call.Args {
		words[i], ok = shellWord(arg, "")
		if !ok {
			return nil, false
		}
	}
	args := words[1:]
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
		resolved, err := filepath.EvalSymlinks(root)
		if err != nil || !filepath.IsAbs(root) {
			scope = "unknown"
			continue
		}
		if real != resolved && within(real, resolved) {
			if workspaceName(raw, root, resolved) {
				return "workspace"
			}
			scope = "unknown"
		}
	}
	return scope
}
