//go:build !windows

package policy

import (
	"encoding/json"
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
