package policy

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Recognize literal words and command boundaries without evaluating shell code.
var shellToken = regexp.MustCompile(`&&|\|\||[;|&\n\x60()]|(?:[^\s;|&\x60()'"]+|'[^']*'|"[^"]*")+`)
var unquote = strings.NewReplacer("'", "", "\"", "")

func (a *PolicyOutcome) blockedCommand(cmd, home, cwd string, blocked pathCheck) Result {
	if catastrophic.MatchString(unquote.Replace(cmd)) {
		return DestructiveCommand
	}
	// Capture even a cwd with no literal operands (for example, pwd).
	trackDir := func(dir string) {
		real, _ := resolve(dir)
		a.Targets = append(a.Targets, real)
	}
	trackDir(cwd)
	var stack, words []string
	for _, token := range shellToken.FindAllString(cmd+"\n", -1) {
		switch token {
		case "&&", "||", ";", "\n", "&", "|", "(", ")", "`":
		default:
			words = append(words, unquote.Replace(token))
			continue
		}
		if len(words) > 0 {
			if result := blockedSegment(words, home, cwd, blocked); result != Review {
				return result
			}
			if words[0] == "cd" && token != "|" && token != "&" && token != "||" {
				cwd = changeDir(home, cwd, words[1:])
				trackDir(cwd)
			}
			words = words[:0]
		}
		switch token {
		case "(":
			stack = append(stack, cwd)
		case ")":
			if n := len(stack); n > 0 {
				cwd = stack[n-1]
				stack = stack[:n-1]
			}
		}
	}
	return Review
}

func changeDir(home, cwd string, args []string) string {
	physical := false
	for len(args) > 0 && (args[0] == "-L" || args[0] == "-P") {
		physical = args[0] == "-P"
		args = args[1:]
	}
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		return home
	}
	if len(args) != 1 || args[0] == "-" || args[0] == "" {
		return cwd
	}
	next := absolute(home, cwd, args[0])
	if physical {
		if real, _ := resolve(next); real != "" {
			return real
		}
	}
	return filepath.Clean(next)
}

func blockedSegment(words []string, home, cwd string, blocked pathCheck) Result {
	for _, word := range words {
		for _, part := range separators.Split(word, -1) {
			if part != "" && !strings.HasPrefix(part, "-") && !strings.Contains(part, "://") && blocked(absolute(home, cwd, part), literalWord) != Review {
				return Deny
			}
		}
	}
	// Also recognize utility paths and wrappers such as sudo /bin/rm.
	for i, word := range words {
		switch filepath.Base(word) {
		case "rm":
			return blockedRemoval(words[i+1:], home, cwd, blocked)
		case "mv":
			return blockedMove(words[i+1:], home, cwd, blocked)
		}
	}
	return Review
}

func blockedRemoval(args []string, home, cwd string, blocked pathCheck) Result {
	options, recursive := true, false
	var operands []string
	for _, arg := range args {
		if options && arg == "--" {
			options = false
			continue
		}
		if options && strings.HasPrefix(arg, "-") && arg != "-" {
			if arg == "--recursive" || (!strings.HasPrefix(arg, "--") && strings.ContainsAny(arg, "rR")) {
				recursive = true
			}
			continue
		}
		operands = append(operands, arg)
	}
	mode := literalWord
	if recursive {
		mode = destructiveTarget
	}
	for _, operand := range operands {
		if recursive && strings.TrimRight(operand, "*") == "/" {
			return DestructiveCommand
		}
		if result := blocked(absolute(home, cwd, operand), mode); result != Review {
			return result
		}
	}
	return Review
}

// Parse options before deciding which operand is the destination. An unknown
// option may consume the next word, so keep ambiguous targets for strict checks.
func moveOperands(args []string) (sources []string, dest string, ambiguous bool) {
	var targetDir bool
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		if arg == "--" {
			sources = append(sources, args...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			sources = append(sources, arg)
			continue
		}
		// Short options can be combined. -t and -S consume the rest of their
		// word or the following argument, even if it starts with a dash.
		name, value, attached := strings.Cut(arg, "=")
		if !strings.HasPrefix(arg, "--") {
			flags := strings.TrimLeft(arg[1:], "bfinuv")
			if flags == "" {
				continue
			}
			name, value, attached = "-"+flags[:1], flags[1:], len(flags) > 1
		}
		switch name {
		case "--target-directory", "--suffix", "-t", "-S":
			if !attached {
				if len(args) == 0 {
					return sources, dest, true
				}
				value, args = args[0], args[1:]
			}
			if name == "-t" || name == "--target-directory" {
				if targetDir {
					sources = append(sources, dest)
					ambiguous = true
				}
				dest, targetDir = value, true
			}
		case "--backup", "--update":
		case "--force", "--interactive", "--no-clobber", "--strip-trailing-slashes", "--verbose":
			ambiguous = ambiguous || attached
		default:
			// Includes -T / --no-target-directory, which can replace dst itself.
			ambiguous = true
		}
	}
	if !targetDir && len(sources) > 0 {
		last := len(sources) - 1
		dest, sources = sources[last], sources[:last]
	}
	return sources, dest, ambiguous || dest == "" || len(sources) == 0 || slices.Contains(sources, "")
}

func blockedMove(args []string, home, cwd string, blocked pathCheck) Result {
	sources, dest, ambiguous := moveOperands(args)
	if ambiguous {
		for _, arg := range append(sources, dest) {
			if arg == "" {
				continue
			}
			if result := blocked(absolute(home, cwd, arg), destructiveTarget); result != Review {
				return result
			}
		}
		return Review
	}
	dst := absolute(home, cwd, dest)
	if result := blocked(dst, literalWord); result != Review {
		return result
	}
	for _, source := range sources {
		src := absolute(home, cwd, source)
		if result := blocked(src, destructiveTarget); result != Review {
			return result
		}
		// Moving into a directory affects the child name, not the entire parent.
		if result := blocked(dst+"/"+filepath.Base(src), destructiveTarget); result != Review {
			return result
		}
		if real, _ := resolve(src); real != "" && filepath.Base(real) != filepath.Base(src) {
			if result := blocked(dst+"/"+filepath.Base(real), destructiveTarget); result != Review {
				return result
			}
		}
	}
	return Review
}
