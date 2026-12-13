package policy

import (
	"strconv"
	"strings"

	"github.com/ariga39/agy-approve-for-me/internal/pathutil"
)

// Match the entire command name. A path to an executable with the same
// basename as a cmdlet is never evidence of a read-only operation.
func windowsCommand(name string) string {
	switch name = strings.ToLower(name); name {
	case "pwd":
		return "get-location"
	case "gci", "ls", "dir":
		return "get-childitem"
	case "cat", "gc", "type":
		return "get-content"
	case "cd", "sl", "chdir":
		return "set-location"
	case "ri", "rm", "del", "erase", "rd", "rmdir":
		return "remove-item"
	case "mv", "mi", "move":
		return "move-item"
	case "cp", "copy", "cpi":
		return "copy-item"
	case "sc":
		return "set-content"
	case "ac":
		return "add-content"
	}
	return name
}

func (cmd psCommand) inspectionOperands() ([]string, bool) {
	name := windowsCommand(cmd.name)
	switch name {
	case "get-location":
		return nil, len(cmd.args) == 0
	case "get-childitem", "get-content", "test-path", "select-string":
	default:
		return nil, false
	}
	var path, pattern string
	for i := 0; i < len(cmd.args); i++ {
		arg := cmd.args[i]
		if arg == "" || strings.ContainsAny(arg, "*?[]`") {
			return nil, false
		}
		switch strings.ToLower(arg) {
		case "-raw":
			if name != "get-content" {
				return nil, false
			}
			continue
		case "-totalcount", "-tail":
			i++
			if name != "get-content" || i >= len(cmd.args) {
				return nil, false
			}
			n, err := strconv.ParseUint(cmd.args[i], 10, 32)
			if err != nil || strconv.FormatUint(n, 10) != cmd.args[i] {
				return nil, false
			}
			continue
		case "-name", "-file", "-directory", "-force":
			if name != "get-childitem" {
				return nil, false
			}
			continue
		case "-simplematch", "-casesensitive", "-quiet", "-list":
			if name != "select-string" {
				return nil, false
			}
			continue
		case "-pattern", "-literalpath", "-path":
			i++
			if i >= len(cmd.args) || strings.HasPrefix(cmd.args[i], "-") || strings.ContainsAny(cmd.args[i], "*?[]`") {
				return nil, false
			}
			if strings.EqualFold(arg, "-pattern") {
				if name != "select-string" || pattern != "" {
					return nil, false
				}
				pattern = cmd.args[i]
				continue
			}
			arg = cmd.args[i]
		default:
			if strings.HasPrefix(arg, "-") {
				return nil, false
			}
			if name == "select-string" && pattern == "" {
				pattern = arg
				continue
			}
		}
		if path != "" {
			return nil, false
		}
		path = arg
	}
	if name == "get-childitem" && path == "" {
		path = "."
	}
	if name == "select-string" && pattern == "" {
		return nil, false
	}
	if !pathutil.Valid(path) || strings.HasPrefix(strings.ToLower(path), "%userprofile%") {
		return nil, false
	}
	return []string{path}, true
}
