//go:build !windows

package policy

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Capture even a cwd with no literal operands (for example, pwd).
func (a *PolicyOutcome) trackDir(dir string) {
	real, _ := resolve(dir)
	a.Targets = append(a.Targets, real)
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
	if len(args) == 1 && args[0] == "-" {
		return unknownDir
	}
	if len(args) != 1 || args[0] == "" {
		return cwd
	}
	if cwd == unknownDir && !filepath.IsAbs(args[0]) {
		return unknownDir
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
	"runuser": {"-u", "--user", "-g", "--group", "-G", "--supp-group", "-s", "--shell"},
	"su":      {"-g", "--group", "-G", "--supp-group", "-s", "--shell"},
	"script":  {"-I", "-O", "-B", "-T", "--log-in", "--log-out", "--log-io", "--log-timing"},
	"strace":  {"-e", "-o", "-p", "-s", "-u", "-P", "--output", "--trace"},
	"ltrace":  {"-e", "-o", "-p", "-s", "-u", "-x", "-l"},
	"chroot":  {"--userspec", "--groups"},
	"unshare": {"-R", "--root", "-w", "--wd", "-S", "--setuid", "-G", "--setgid"},
	"flock":   {"-E", "-w", "--wait", "--timeout"},
	"sudo":    {"-u", "-g", "-h", "-p", "-C", "-D", "--chdir", "--user", "--group"},
	"env":     {"-u", "--unset", "-C", "--chdir"},
	"doas":    {"-u"}, "xargs": {"-I", "-n", "-P"}, "nice": {"-n", "--adjustment"}, "exec": {"-a"},
	"time":     {"-f", "--format", "-o", "--output"},
	"timeout":  {"-k", "--kill-after", "-s", "--signal"},
	"watch":    {"-n", "--interval"},
	"parallel": {"-j", "--jobs", "-I", "--colsep", "-S", "-N", "--max-args"},
}

// Only skip known switches. A value-taking or unknown flag owns the
// remainder of its cluster, even when the value looks like another flag.
var wrapperSwitches = map[string]string{
	"strace":   "cfFqrtTvxy",
	"ltrace":   "cfirtTS",
	"setarch":  "BRL3XZ",
	"unshare":  "fimnpruUC",
	"script":   "aefq",
	"su":       "lmpP",
	"runuser":  "lmpP",
	"flock":    "sxun",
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
		if wrapper == "flock" {
			switch word {
			case "--shared", "--exclusive", "--nonblock", "--unlock":
				continue
			}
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
		if opt == "--chdir" || wrapper == "env" && opt == "-C" || wrapper == "sudo" && opt == "-D" ||
			wrapper == "unshare" && (opt == "-w" || opt == "--wd") {
			chdir(value)
		}
	}
	return i, unknown
}

// An unknown wrapper option may take a value. In that case, or when
// the first positional word is ambiguous, inspect later utilities too.
func commandPosition(words []string, chdir func(string)) (int, bool) {
	unknown, wrapped := false, false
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
		case "busybox", "toybox", "strace", "ltrace", "chroot", "unshare", "setarch":
			// These dispatch an argv. Once its start is known, arguments
			// of the child are data unless it is itself a dispatcher.
			wrapped = false
		case "timeout", "sudo", "env", "command", "exec", "nohup", "time", "doas", "nice", "xargs", "builtin",
			"setsid", "chrt", "ionice", "taskset", "stdbuf":
			wrapped = true
		case "script", "su", "runuser":
			return i, unknown
		case "cd", "flock", "rg", "grep", "egrep", "fgrep", "git", "echo", "printf", "ls", "cat", "head", "tail", "wc", "sort", "uniq", "test", "find", "rm", "mv", "dd", "sh", "bash", "dash", "fish", "ksh", "zsh":
			return i, unknown
		default:
			return i, unknown || wrapped
		}
		i++
		if wrapper == "setarch" && i < len(words) && !strings.HasPrefix(words[i], "-") {
			i++ // optional architecture before switches
		}
		n, ambiguous := wrapperOptions(wrapper, words[i:], chdir)
		i += n
		unknown = unknown || ambiguous
		if (wrapper == "timeout" || wrapper == "chroot") && i < len(words) {
			i++ // duration or new root
		}
	}
	return i, false
}

func (a *shellAnalysis) blockedSegment(words []string, home, cwd string, blocked pathCheck, stdin *syntax.Redirect) Result {
	a.work += len(words)
	if a.work > maxShellWork || a.depth >= maxShellDepth {
		return Deny
	}
	a.depth++
	defer func() { a.depth-- }()
	// Wrapper chdir affects only this command, never the enclosing shell.
	original := cwd
	denied := false
	start, scan := commandPosition(words, func(dir string) {
		if strings.HasPrefix(dir, dynamicWord) {
			denied = true
			return
		}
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
		word = strings.TrimPrefix(word, dynamicWord)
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
	if name == "find" {
		if r := a.find(args, home, cwd, blocked); r != Review {
			return r
		}
	}
	for i := start; i < len(words) && (i == start || scan); i++ {
		cmd := filepath.Base(words[i])
		operands := words[i+1:]
		if strings.HasPrefix(words[i], dynamicWord) {
			return Deny
		}
		// Avoid rebuilding a long command tail for every ordinary argument.
		lower := strings.ToLower(cmd)
		if strings.HasPrefix(lower, "mkfs") {
			return DestructiveCommand
		}
		if lower == "dd" || lower == "rm" {
			a.work += len(operands)
			if a.work > maxShellWork {
				return Deny
			}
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
			scan = scan || unknown
		}
		if cmd == "mv" || cmd == "rm" || cmd == "dd" {
			for _, arg := range operands {
				if strings.HasPrefix(arg, dynamicWord) && !(cmd == "rm" && strings.TrimRight(arg, "*") == dynamicWord+"/") {
					return Deny
				}
			}
		}
		if result := a.blockedUtility(cmd, operands, unknown, home, cwd, blocked, stdin); result != Review {
			return result
		}
		if cmd == "eval" || payloadWrapper && !unknown {
			return Review
		}
	}
	return Review
}

// find passes an argv, not shell source. With -execdir each matching
// directory may be the child cwd, including a file start's parent.
func (a *shellAnalysis) find(args []string, home, cwd string, blocked pathCheck) Result {
	var roots []string
	for i, arg := range args {
		switch arg {
		case "-exec", "-ok", "-execdir", "-okdir":
			child := args[i+1:]
			a.work += len(child)
			if a.work > maxShellWork {
				return Deny
			}
			for j, w := range child {
				if w == ";" || w == "+" && j > 0 && child[j-1] == "{}" {
					child = child[:j]
					break
				}
			}
			if r := a.blockedSegment(child, home, cwd, blocked, nil); r != Review {
				return r
			}
			if strings.HasSuffix(arg, "dir") {
				if roots == nil {
					roots = findRoots(args, home, cwd)
				}
				for _, root := range roots {
					check := func(path string, mode pathMode) Result {
						if mode == destructiveTarget {
							if r := blocked(root, mode); r != Review {
								return r
							}
						}
						return blocked(path, mode)
					}
					if r := a.blockedSegment(child, home, root, check, nil); r != Review {
						return r
					}
				}
			}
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

func (a *shellAnalysis) blockedUtility(cmd string, args []string, unknown bool, home, cwd string, blocked pathCheck, stdin *syntax.Redirect) Result {
	switch cmd {
	case "rm":
		return blockedRemoval(args, home, cwd, blocked)
	case "mv":
		return blockedMove(args, home, cwd, blocked)
	case "eval":
		return a.script(strings.Join(args, " "), cwd, blocked, stdin)
	case "script", "su", "runuser":
		// su and runuser accept -c after the user. In runuser -u mode
		// the first positional word starts argv, so its flags belong to the child.
		direct := false
		for len(args) > 0 {
			arg := args[0]
			if arg == "--" {
				args = args[1:]
				if direct {
					break
				}
				continue
			}
			if !strings.HasPrefix(arg, "-") {
				if direct {
					break
				}
				args = args[1:]
				// BSD script takes a log file followed by argv. Linux
				// script also accepts command options after the log file.
				if cmd == "script" && (len(args) == 0 || !strings.HasPrefix(args[0], "-")) {
					break
				}
				continue
			}
			args = args[1:]
			opt, value, attached := wrapperOption(cmd, arg)
			source := opt == "-c" || opt == "--command" || opt == "--session-command"
			if !source && !slices.Contains(wrapperValues[cmd], opt) {
				continue
			}
			if !attached {
				if len(args) == 0 {
					return Deny
				}
				value, args = args[0], args[1:]
			}
			if source {
				return a.script(value, cwd, blocked, stdin)
			}
			if cmd == "runuser" && (opt == "-u" || opt == "--user") {
				direct = true
			}
		}
		if cmd == "script" || direct {
			return a.blockedSegment(args, home, cwd, blocked, stdin)
		}
	case "watch", "parallel":
		// Re-tokenize a command string, but preserve word boundaries for argv.
		if len(args) == 1 {
			return a.script(args[0], cwd, blocked, stdin)
		}
		if len(args) > 1 {
			// An unknown option may consume the apparent command name,
			// leaving a later word as the entire command string.
			if unknown {
				for _, arg := range args {
					if result := a.script(arg, cwd, blocked, stdin); result != Review {
						return result
					}
				}
			}
			if !unknown {
				return a.blockedSegment(args, home, cwd, blocked, stdin)
			}
		}
	case "flock":
		n, ambiguous := wrapperOptions(cmd, args, nil)
		if ambiguous {
			return Deny
		}
		if n >= len(args) {
			return Review
		}
		child := args[n+1:] // lock file or descriptor
		if len(child) > 0 && (child[0] == "-c" || child[0] == "--command") {
			if len(child) < 2 {
				return Deny
			}
			return a.script(child[1], cwd, blocked, stdin)
		}
		if len(child) > 0 && strings.HasPrefix(child[0], "--command=") {
			return a.script(strings.TrimPrefix(child[0], "--command="), cwd, blocked, stdin)
		}
		return a.blockedSegment(child, home, cwd, blocked, stdin)
	case "sh", "bash", "dash", "zsh", "ksh", "fish":
		readStdin := false
		for i := 0; i < len(args); i++ {
			arg := args[i]
			if arg == "--" {
				if !readStdin && i+1 < len(args) && args[i+1] != "-" {
					return Review
				}
				break
			}
			if strings.HasPrefix(arg, dynamicWord) && !readStdin {
				return Deny
			}
			if arg == "-" || !strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "+") {
				if !readStdin && arg != "-" {
					return Review
				}
				break
			}
			if arg == "--rcfile" || arg == "--init-file" {
				i++
				continue
			}
			if strings.HasPrefix(arg, "--command=") {
				return a.script(strings.TrimPrefix(arg, "--command="), cwd, blocked, stdin)
			}
			command := arg == "--command"
			if !strings.HasPrefix(arg, "--") {
				// Each o/O consumes a name before the command string, even after c.
				for _, flag := range arg[1:] {
					switch flag {
					case 'o', 'O':
						i++
					case 'c':
						command = true
					case 's':
						readStdin = readStdin || arg[0] == '-'
					}
				}
			}
			if command {
				if i+1 >= len(args) {
					return Deny
				}
				return a.script(args[i+1], cwd, blocked, stdin)
			}
		}
		if stdin != nil {
			return a.shellStdin(stdin, cwd, blocked)
		}
	}
	return Review
}

// Here-document literals are source bytes, not argv. Preserve quotes and
// backslashes for the nested parser. The outer walk already checked expansions.
// Pass nil for stdin because this script consumes the redirect itself.
func (a *shellAnalysis) shellStdin(r *syntax.Redirect, cwd string, blocked pathCheck) Result {
	if r.Op == syntax.WordHdoc {
		src, known := shellWord(r.Word, a.home)
		if !known {
			return Deny
		}
		return a.script(src, cwd, blocked, nil)
	}
	if r.Hdoc == nil {
		return Review
	}
	var src strings.Builder
	for _, part := range r.Hdoc.Parts {
		lit, ok := part.(*syntax.Lit)
		if !ok {
			return Deny
		}
		src.WriteString(lit.Value)
	}
	body := src.String()
	// With an unquoted delimiter the outer shell consumes these escapes
	// before the inner shell parses stdin. Quoted delimiters preserve them.
	quoted := false
	for _, part := range r.Word.Parts {
		lit, ok := part.(*syntax.Lit)
		if !ok || strings.Contains(lit.Value, "\\") {
			quoted = true
			break
		}
	}
	if !quoted {
		body = strings.NewReplacer("\\\\", "\\", "\\$", "$", "\\`", "`", "\\\n", "").Replace(body)
	}
	if r.Op == syntax.DashHdoc {
		lines := strings.Split(body, "\n")
		for i := range lines {
			lines[i] = strings.TrimLeft(lines[i], "\t")
		}
		body = strings.Join(lines, "\n")
	}
	return a.script(body, cwd, blocked, nil)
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
		if recursive && strings.TrimRight(strings.TrimPrefix(operand, dynamicWord), "*") == "/" {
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
