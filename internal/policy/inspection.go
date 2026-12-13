//go:build !windows

package policy

import (
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Require one complete command. Verify the gaps as well as the parsed
// words so comments, terminators and escaped newlines cannot disappear.
func inspectionOperands(line string) ([]string, bool) {
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(line), "")
	if err != nil || len(file.Stmts) != 1 {
		return nil, false
	}
	stmt := file.Stmts[0]
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || stmt.Background || stmt.Negated || len(stmt.Redirs) != 0 || len(call.Assigns) != 0 || len(call.Args) == 0 {
		return nil, false
	}
	words := make([]string, len(call.Args))
	end := uint(0)
	for i, arg := range call.Args {
		if len(arg.Parts) != 1 || strings.Trim(line[end:arg.Pos().Offset()], " \t") != "" {
			return nil, false
		}
		end = arg.End().Offset()
		value := line[arg.Pos().Offset():end]
		switch part := arg.Parts[0].(type) {
		case *syntax.Lit:
		case *syntax.SglQuoted:
			if i == 0 || part.Dollar {
				return nil, false
			}
			value = part.Value
			if value == "%s\\n" {
				words[i] = value
				continue
			}
		case *syntax.DblQuoted:
			if i == 0 || part.Dollar {
				return nil, false
			}
			value = value[1 : len(value)-1]
		default:
			return nil, false
		}
		const literalChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_./%:+,- "
		if strings.Trim(value, literalChars) != "" {
			return nil, false
		}
		words[i] = value
	}
	if strings.Trim(line[end:], " \t") != "" {
		return nil, false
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
