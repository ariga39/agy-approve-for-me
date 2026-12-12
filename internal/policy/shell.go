package policy

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Recognize literal words and command boundaries without evaluating shell code.
var shellToken = regexp.MustCompile(`&&|\|\||[0-9]*[<>]+&?|[;|&\n\x60()]|(?:[^\s;|&<>\x60()'"]+|'[^']*'|"[^"]*")+`)
var redirect = regexp.MustCompile(`^[0-9]*[<>]+&?$`)
var unquote = strings.NewReplacer("'", "", "\"", "")

// Capture even a cwd with no literal operands (for example, pwd).
func (a *PolicyOutcome) trackDir(dir string) {
	real, _ := resolve(dir)
	a.Targets = append(a.Targets, real)
}

func (a *PolicyOutcome) blockedCommand(cmd, home, cwd string, blocked pathCheck) Result {
	a.trackDir(cwd)
	var stack, words []string
	comment, redirected := false, false
	for _, token := range shellToken.FindAllString(cmd+"\n", -1) {
		switch token {
		case "&&", "||", ";", "\n", "&", "|", "(", ")", "`":
		default:
			if strings.HasPrefix(token, "#") {
				comment = true
			}
			if comment {
				continue
			}
			if redirect.MatchString(token) {
				redirected = true
				continue
			}
			if strings.Contains(token, "\"") && (strings.Contains(token, "$(") || strings.Contains(token, "\x60")) {
				if result := a.blockedCommand(unquote.Replace(token), home, cwd, blocked); result != Review {
					return result
				}
			}
			word := unquote.Replace(token)
			if redirected {
				redirected = false
				if blocked(absolute(home, cwd, word), literalWord) != Review {
					return Deny
				}
				continue
			}
			words = append(words, word)
			continue
		}
		if comment && token != "\n" {
			continue
		}
		comment, redirected = false, false
		if len(words) > 0 {
			if result := a.blockedSegment(words, home, cwd, blocked); result != Review {
				return result
			}
			if words[0] == "cd" && token != "|" && token != "&" && token != "||" {
				cwd = changeDir(home, cwd, words[1:])
				a.trackDir(cwd)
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

var assignment = regexp.MustCompile(`^[A-Za-z_][A-Za-z_0-9]*=`)

var wrapperValues = map[string][]string{
	"sudo": {"-u", "-g", "-h", "-p", "-C", "-D", "--chdir", "--user", "--group"},
	"env":  {"-u", "--unset", "-C", "--chdir"},
	"doas": {"-u"}, "xargs": {"-I", "-n", "-P"}, "nice": {"-n", "--adjustment"}, "exec": {"-a"},
	"time":     {"-f", "--format", "-o", "--output"},
	"timeout":  {"-k", "--kill-after", "-s", "--signal"},
	"watch":    {"-n", "--interval"},
	"parallel": {"-j", "--jobs", "-I", "--colsep", "-S", "-N", "--max-args"},
}

// Only skip known switches. A value-taking or unknown flag owns the
// remainder of its cluster, even when the value looks like another flag.
var wrapperSwitches = map[string]string{
	"env":      "i0v",
	"sudo":     "AbEHikKlnPSsVv",
	"watch":    "bcdegptwx",
	"parallel": "0kruv",
}

func wrapperOption(wrapper, word string) (opt, value string, attached bool) {
	if word == "-" || strings.HasPrefix(word, "--") {
		return strings.Cut(word, "=")
	}
	flags := strings.TrimLeft(word[1:], wrapperSwitches[wrapper])
	if flags == "" {
		return "", "", false
	}
	return "-" + flags[:1], strings.TrimPrefix(flags[1:], "="), len(flags) > 1
}

func wrapperOptions(wrapper string, words []string, chdir func(string)) (int, bool) {
	i, unknown := 0, false
	for i < len(words) && strings.HasPrefix(words[i], "-") {
		word := words[i]
		i++
		if word == "--" {
			break
		}
		opt, value, attached := wrapperOption(wrapper, word)
		if opt == "" {
			continue
		}
		if !slices.Contains(wrapperValues[wrapper], opt) {
			unknown = true
			continue
		}
		if !attached {
			if i == len(words) {
				break
			}
			value = words[i]
			i++
		}
		if opt == "--chdir" || wrapper == "env" && opt == "-C" || wrapper == "sudo" && opt == "-D" {
			chdir(value)
		}
	}
	return i, unknown
}

// An unknown wrapper option may take a value. In that case, or when
// the first positional word is ambiguous, inspect later utilities too.
func commandPosition(words []string, chdir func(string)) (int, bool) {
	unknown := false
	i := 0
	for i < len(words) {
		if assignment.MatchString(words[i]) {
			i++
			continue
		}
		wrapper := filepath.Base(words[i])
		if wrapper == "gtimeout" {
			wrapper = "timeout"
		}
		switch wrapper {
		case "{", "timeout", "sudo", "env", "command", "exec", "nohup", "time", "doas", "nice", "xargs", "builtin",
			"setsid", "chrt", "ionice", "taskset", "stdbuf", "if", "then", "else", "elif", "do", "while", "until", "coproc", "!":
		case "rg", "grep", "egrep", "fgrep", "git", "echo", "printf":
			return i, unknown
		default:
			return i, true
		}
		i++
		n, ambiguous := wrapperOptions(wrapper, words[i:], chdir)
		i += n
		unknown = unknown || ambiguous
		if wrapper == "timeout" && i < len(words) {
			i++ // duration
		}
	}
	return i, false
}

func (a *PolicyOutcome) blockedSegment(words []string, home, cwd string, blocked pathCheck) Result {
	// Wrapper chdir affects only this command, never the enclosing shell.
	original := cwd
	denied := false
	start, scan := commandPosition(words, func(dir string) {
		cwd = absolute(home, cwd, dir)
		a.trackDir(cwd)
		if blocked(cwd, literalWord) != Review {
			denied = true
		}
	})
	if denied {
		return Deny
	}
	var name string
	var args []string
	if start < len(words) {
		name = filepath.Base(words[start])
		args = words[start+1:]
	}
	for i, word := range words {
		// Only skip unambiguous data positions. Redirects always have effects.
		if i > start {
			if (name == "rg" || name == "grep") && i == start+1 && !strings.HasPrefix(word, "-") {
				continue
			}
			if name == "git" && len(args) >= 3 && args[0] == "commit" && i == start+3 && (args[1] == "-m" || args[1] == "--message") {
				continue
			}
		}
		dir := cwd
		if i < start {
			dir = original
		}
		parts := separators.Split(word, -1)
		if len(parts) > 1 {
			parts = append(parts, word)
		}
		if _, value, ok := strings.Cut(word, "="); ok {
			parts = append(parts, value)
		}
		if strings.HasPrefix(word, "-") && len(word) > 2 && strings.ContainsAny(word[1:2], "oFfCt") {
			parts = append(parts, word[2:])
		}
		for _, part := range parts {
			if part != "" && !strings.HasPrefix(part, "-") && !strings.Contains(part, "://") && blocked(absolute(home, dir, part), literalWord) != Review {
				return Deny
			}
		}
	}
	if !scan {
		return Review
	}
	var roots []string
	for i := start; i < len(words); i++ {
		if name == "find" {
			switch words[i] {
			case "-execdir", "-okdir":
				roots = findRoots(args, home, cwd)
			case "+":
				if words[i-1] == "{}" {
					roots = nil
				}
			}
		}
		cmd := filepath.Base(words[i])
		operands := words[i+1:]
		// Avoid rebuilding a long command tail for every ordinary argument.
		lower := strings.ToLower(cmd)
		if strings.HasPrefix(lower, "mkfs") || strings.HasPrefix(lower, "dd") || strings.HasPrefix(lower, "rm") {
			if catastrophic.MatchString(cmd + " " + strings.Join(operands, " ")) {
				return DestructiveCommand
			}
		}
		if cmd == "parallel" {
			// GNU parallel treats the remaining words as input, not commands.
			for j, arg := range operands {
				if arg == ":::" || arg == "::::" {
					operands = operands[:j]
					words = words[:i+1+j]
					break
				}
			}
		}
		payloadWrapper := cmd == "watch" || cmd == "parallel"
		unknown := false
		if payloadWrapper {
			var n int
			n, unknown = wrapperOptions(cmd, operands, nil)
			operands = operands[n:]
		}
		if result := a.blockedUtility(cmd, operands, unknown, home, cwd, blocked); result != Review {
			return result
		}
		for _, root := range roots {
			// The match may be anywhere below the root. Check the whole
			// subtree only for operations that can destroy an ancestor.
			check := func(path string, mode pathMode) Result {
				if mode == destructiveTarget {
					if result := blocked(root, mode); result != Review {
						return result
					}
				}
				return blocked(path, mode)
			}
			if result := a.blockedUtility(cmd, operands, unknown, home, root, check); result != Review {
				return result
			}
		}
		if cmd == "eval" || payloadWrapper && !unknown {
			return Review
		}
	}
	return Review
}

func findRoots(args []string, home, cwd string) []string {
	for len(args) > 0 && (args[0] == "-H" || args[0] == "-L" || args[0] == "-P") {
		args = args[1:]
	}
	var roots []string
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") || arg == "!" {
			break
		}
		root := absolute(home, cwd, arg)
		if info, err := os.Stat(root); err != nil || !info.IsDir() {
			root = filepath.Dir(root)
		}
		roots = append(roots, root)
	}
	if len(roots) == 0 {
		return []string{cwd}
	}
	return roots
}

func (a *PolicyOutcome) blockedUtility(cmd string, args []string, unknown bool, home, cwd string, blocked pathCheck) Result {
	switch cmd {
	case "rm":
		return blockedRemoval(args, home, cwd, blocked)
	case "mv":
		return blockedMove(args, home, cwd, blocked)
	case "eval":
		return a.blockedCommand(strings.Join(args, " "), home, cwd, blocked)
	case "watch", "parallel":
		// Re-tokenize a command string, but preserve word boundaries for argv.
		if len(args) == 1 {
			return a.blockedCommand(args[0], home, cwd, blocked)
		}
		if len(args) > 1 {
			// An unknown option may consume the apparent command name,
			// leaving a later word as the entire command string.
			if unknown {
				for _, arg := range args {
					if result := a.blockedCommand(arg, home, cwd, blocked); result != Review {
						return result
					}
				}
			}
			return a.blockedSegment(args, home, cwd, blocked)
		}
	case "sh", "bash", "dash", "zsh", "ksh", "fish":
		for i, arg := range args {
			if arg == "--" {
				break
			}
			short := strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--")
			if (arg == "--command" || short && strings.Contains(arg, "c")) && i+1 < len(args) {
				return a.blockedCommand(args[i+1], home, cwd, blocked)
			}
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
func moveOperands(args []string, home, cwd string) (sources []string, dest string, ambiguous bool) {
	var targetDir, noFollow bool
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
			flags := strings.TrimLeft(arg[1:], "bfhinuv")
			noFollow = noFollow || strings.Contains(strings.TrimSuffix(arg, flags), "h")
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
	// BSD -h replaces a destination symlink instead of following it.
	if noFollow {
		info, err := os.Lstat(absolute(home, cwd, dest))
		if err == nil && info.Mode()&os.ModeSymlink != 0 {
			ambiguous = true
		}
	}
	return sources, dest, ambiguous || dest == "" || len(sources) == 0 || slices.Contains(sources, "")
}

func blockedMove(args []string, home, cwd string, blocked pathCheck) Result {
	sources, dest, ambiguous := moveOperands(args, home, cwd)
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
