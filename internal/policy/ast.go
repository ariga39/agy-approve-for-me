//go:build !windows

package policy

import (
	"slices"
	"strings"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
)

const (
	maxShellBytes = 64 << 10
	maxShellNodes = 16384
	maxShellDepth = 96
	maxShellWork  = 65536
	maxShellDirs  = 32
)

// Nested source, wrapper dispatch and alternate directory candidates share
// one analysis. No parser diagnostics or fragments leave the policy.
type shellAnalysis struct {
	*PolicyOutcome
	home                            string
	blocked                         pathCheck
	nodes, depth, nestedBytes, work int
	result                          Result
}

func (a *shellAnalysis) parse(src string) *syntax.File {
	if len(src) > maxShellBytes || strings.IndexByte(src, 0) >= 0 {
		a.result = Deny
		return nil
	}
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(src), "")
	if err != nil {
		// Incomplete control structures can hide a destructive command.
		a.result = DestructiveCommand
		return nil
	}
	return file
}

func (a *shellAnalysis) script(src, cwd string, blocked pathCheck, stdin *syntax.Redirect) Result {
	previous := a.blocked
	a.blocked = blocked
	defer func() { a.blocked = previous }()
	a.nestedBytes += len(src)
	if a.nestedBytes > maxShellBytes || a.depth >= maxShellDepth {
		return Deny
	}
	a.trackDir(cwd)
	if f := a.parse(src); f != nil {
		a.visitNode(f, []string{cwd}, stdin)
	}
	return a.result
}

func mergeDirs(dirs, more []string) []string {
	dirs = slices.Clip(dirs)
	for _, d := range more {
		if !slices.Contains(dirs, d) {
			dirs = append(dirs, d)
		}
	}
	return dirs
}

// Only the matching exit status reaches the next side of && or ||.
// A sequential statement can run after either outcome.
type cwdStates struct{ ok, fail []string }

func (s cwdStates) all() []string { return mergeDirs(s.fail, s.ok) }

func (a *shellAnalysis) sequence(stmts []*syntax.Stmt, dirs []string, stdin *syntax.Redirect) cwdStates {
	state := cwdStates{dirs, dirs}
	for _, stmt := range stmts {
		state = a.visitNode(stmt, state.all(), stdin)
	}
	return state
}

// Revisit the loop only for new working directories. Each iteration
// consumes the same node and directory budgets as the outer traversal.
func (a *shellAnalysis) loop(dirs []string, cond, body []*syntax.Stmt, stdin *syntax.Redirect) []string {
	for pending := dirs; len(pending) > 0 && a.result == Review; {
		next := pending
		for _, stmt := range cond {
			next = a.visitNode(stmt, next, stdin).all()
		}
		for _, stmt := range body {
			next = a.visitNode(stmt, next, stdin).all()
			// A direct break exits with the directories reached so far.
			if call, ok := stmt.Cmd.(*syntax.CallExpr); ok && !stmt.Background && len(stmt.Redirs) == 0 && len(call.Args) == 1 {
				if name, known := shellWord(call.Args[0], a.home); known && name == "break" {
					return mergeDirs(dirs, next)
				}
			}
		}
		old := len(dirs)
		dirs = mergeDirs(dirs, next)
		if len(dirs) > maxShellDirs {
			a.result = Deny
			break
		}
		pending = dirs[old:]
	}
	return dirs
}

func (a *shellAnalysis) visit(node syntax.Node, dirs []string) {
	a.visitNode(node, dirs, nil)
}

// Walk only immediate children here so each subtree can have its own cwd.
// syntax.Walk in v3.12 omits parameter slice arithmetic.
func (a *shellAnalysis) visitNode(node syntax.Node, dirs []string, stdin *syntax.Redirect) cwdStates {
	if node == nil || a.result != Review {
		return cwdStates{dirs, dirs}
	}
	a.nodes++
	if a.nodes > maxShellNodes || a.depth >= maxShellDepth || len(dirs) > maxShellDirs {
		a.result = Deny
		return cwdStates{dirs, dirs}
	}
	a.depth++
	defer func() { a.depth-- }()
	before := dirs
	switch n := node.(type) {
	case *syntax.TimeClause:
		// Bash parses the time keyword separately. Retain utility option
		// handling for hosts that dispatch an external time instead.
		if n.Stmt == nil {
			return cwdStates{dirs, dirs}
		}
		stmt := *n.Stmt
		if c, ok := stmt.Cmd.(*syntax.CallExpr); ok {
			call := *c
			prefix := &syntax.Word{Parts: []syntax.WordPart{&syntax.Lit{Value: "time"}}}
			call.Args = append([]*syntax.Word{prefix}, call.Args...)
			stmt.Cmd = &call
		}
		return a.visitNode(&stmt, dirs, stdin)
	case *syntax.Stmt:
		for _, r := range n.Redirs {
			a.visit(r, dirs)
			if r.N == nil || r.N.Value == "0" {
				switch r.Op {
				case syntax.Hdoc, syntax.DashHdoc, syntax.WordHdoc:
					stdin = r
				case syntax.RdrIn, syntax.DplIn, syntax.RdrInOut:
					stdin = nil
				}
			}
		}
		next := a.visitNode(n.Cmd, dirs, stdin)
		if n.Background {
			return cwdStates{dirs, dirs}
		}
		if n.Negated {
			next.ok, next.fail = next.fail, next.ok
		}
		return next
	case *syntax.BinaryCmd:
		left := a.visitNode(n.X, dirs, stdin)
		switch n.Op {
		case syntax.AndStmt:
			right := a.visitNode(n.Y, left.ok, stdin)
			return cwdStates{right.ok, mergeDirs(left.fail, right.fail)}
		case syntax.OrStmt:
			right := a.visitNode(n.Y, left.fail, stdin)
			return cwdStates{mergeDirs(left.ok, right.ok), right.fail}
		default:
			a.visit(n.Y, dirs)
			return cwdStates{dirs, dirs}
		}
	case *syntax.Block:
		return a.sequence(n.Stmts, dirs, stdin)
	case *syntax.IfClause:
		if len(n.Cond) == 0 {
			return a.sequence(n.Then, dirs, stdin)
		}
		cond := a.sequence(n.Cond, dirs, stdin)
		then := a.sequence(n.Then, cond.ok, stdin)
		other := cwdStates{ok: cond.fail}
		if n.Else != nil {
			other = a.visitNode(n.Else, cond.fail, stdin)
		}
		return cwdStates{mergeDirs(then.ok, other.ok), mergeDirs(then.fail, other.fail)}
	case *syntax.CaseClause:
		a.visit(n.Word, dirs)
		entry, resume := before, before
		for _, item := range n.Items {
			exit := a.visitNode(item, entry, stdin).all()
			dirs = mergeDirs(dirs, exit)
			switch item.Op {
			case syntax.Resume:
				// A later pattern can fail to match, even if its body ends in ;;.
				resume = mergeDirs(resume, exit)
				entry = resume
			case syntax.Fallthrough:
				entry = mergeDirs(resume, exit)
			default:
				entry = resume
			}
		}
		return cwdStates{dirs, dirs}
	case *syntax.ParamExp:
		if n.Slice != nil {
			a.visit(n.Slice.Offset, dirs)
			a.visit(n.Slice.Length, dirs)
		}
	case *syntax.ForClause:
		a.visit(n.Loop, dirs)
		dirs = a.loop(dirs, nil, n.Do, stdin)
		return cwdStates{dirs, dirs}
	case *syntax.WhileClause:
		dirs = a.loop(dirs, n.Cond, n.Do, stdin)
		return cwdStates{dirs, dirs}
	case *syntax.ExtGlob:
		// Its pattern is opaque text, potentially containing substitutions.
		a.result = Deny
		return cwdStates{dirs, dirs}
	}
	syntax.Walk(node, func(child syntax.Node) bool {
		if child == node {
			return true
		}
		if child != nil {
			dirs = a.visitNode(child, dirs, stdin).all()
		}
		return false
	})
	if a.result != Review {
		return cwdStates{before, before}
	}
	switch n := node.(type) {
	case *syntax.Subshell, *syntax.CmdSubst, *syntax.ProcSubst, *syntax.CoprocClause, *syntax.FuncDecl:
		return cwdStates{before, before}
	case *syntax.ArrayElem:
		if n.Value != nil {
			a.checkWord(n.Value, dirs)
		}
	case *syntax.WordIter:
		for _, w := range n.Items {
			a.checkWord(w, dirs)
		}
	case *syntax.UnaryTest:
		if w, ok := n.X.(*syntax.Word); ok {
			a.checkWord(w, dirs)
		}
	case *syntax.BinaryTest:
		for _, x := range []syntax.TestExpr{n.X, n.Y} {
			if w, ok := x.(*syntax.Word); ok {
				a.checkWord(w, dirs)
			}
		}
	case *syntax.DeclClause:
		for _, v := range n.Args {
			if v.Value != nil {
				a.checkWord(v.Value, dirs)
			}
		}
	case *syntax.Redirect:
		if n.Op != syntax.Hdoc && n.Op != syntax.DashHdoc && n.Op != syntax.WordHdoc {
			a.checkWord(n.Word, dirs)
		}
	case *syntax.CallExpr:
		return cwdStates{a.call(n, dirs, stdin), dirs}
	}
	return cwdStates{dirs, dirs}
}

func (a *shellAnalysis) checkWord(w *syntax.Word, dirs []string) {
	value, known := shellWord(w, a.home)
	if !known && strings.HasPrefix(value, "$") {
		if _, suffix, ok := strings.Cut(value, "/"); ok && a.blocked(unknownDir+"/"+suffix, literalWord) != Review {
			a.result = Deny
			return
		}
	}
	for _, dir := range dirs {
		if value != "" && a.blocked(absolute(a.home, dir, value), literalWord) != Review {
			a.result = Deny
			return
		}
	}
}

func (a *shellAnalysis) call(n *syntax.CallExpr, dirs []string, stdin *syntax.Redirect) []string {
	words := make([]string, 0, len(n.Assigns)+len(n.Args))
	for _, assign := range n.Assigns {
		if assign.Name == nil {
			a.result = Deny
			return dirs
		}
		value := ""
		if assign.Value != nil {
			value, _ = shellWord(assign.Value, a.home)
		}
		words = append(words, assign.Name.Value+"="+value)
	}
	for _, arg := range n.Args {
		word, known := shellWord(arg, a.home)
		if !known {
			word = dynamicWord + word
		}
		words = append(words, word)
	}
	argv := words[len(n.Assigns):]
	for len(argv) > 0 && (argv[0] == "command" || argv[0] == "builtin" || argv[0] == "time") {
		argv = argv[1:]
		for len(argv) > 0 && argv[0] == "-p" {
			argv = argv[1:]
		}
		if len(argv) > 0 && argv[0] == "--" {
			argv = argv[1:]
		}
	}
	var next []string
	for _, cwd := range dirs {
		a.result = a.blockedSegment(words, a.home, cwd, a.blocked, stdin)
		if a.result != Review {
			return dirs
		}
		if len(argv) > 0 && argv[0] == "cd" {
			if strings.Contains(strings.Join(argv, " "), dynamicWord) {
				next = mergeDirs(next, []string{cwd, unknownDir})
				continue
			}
			cwd = changeDir(a.home, cwd, argv[1:])
			if cwd != unknownDir {
				a.trackDir(cwd)
			}
		}
		next = mergeDirs(next, []string{cwd})
	}
	return next
}

// NUL is rejected before parsing. Keep unknown slots distinct from empty
// arguments even as wrapper handlers slice argv.
const dynamicWord = "\x00"
const unknownDir = "\x00cwd"

func shellWord(w *syntax.Word, home string) (string, bool) {
	var b strings.Builder
	known := true
	var parts func([]syntax.WordPart, bool)
	parts = func(list []syntax.WordPart, quoted bool) {
		for _, part := range list {
			switch p := part.(type) {
			case *syntax.Lit:
				s := p.Value
				if !quoted && b.Len() == 0 && strings.HasPrefix(s, "~") {
					if s == "~" || strings.HasPrefix(s, "~/") {
						b.WriteString(home)
						s = s[1:]
					} else {
						known = false
					}
				}
				if !quoted && strings.Contains(s, "{") && (strings.Contains(s, ",") || strings.Contains(s, "..")) {
					known = false
				}
				for i := 0; i < len(s); i++ {
					if s[i] == '\\' && i+1 < len(s) && (!quoted || strings.ContainsRune("$`\\\"\n", rune(s[i+1]))) {
						i++
						if s[i] == '\n' {
							continue
						}
					} else if !quoted && strings.ContainsRune("*?[", rune(s[i])) {
						known = false
					}
					b.WriteByte(s[i])
				}
			case *syntax.SglQuoted:
				if p.Dollar {
					known = false
					// Decode escapes only for positive path checks. Format with nil
					// arguments performs no printf substitutions or host expansion.
					// Terminate trailing numeric escapes and truncate at the first NUL.
					value, _, _ := expand.Format(&expand.Config{}, p.Value+"\x00", nil)
					value, _, _ = strings.Cut(value, "\x00")
					b.WriteString(value)
				} else {
					b.WriteString(p.Value)
				}
			case *syntax.DblQuoted:
				if p.Dollar {
					known = false
				}
				parts(p.Parts, true)
			case *syntax.ParamExp:
				if p.Param.Value == "HOME" && !p.Excl && !p.Length && p.Index == nil && p.Exp == nil && p.Slice == nil && p.Repl == nil && p.Names == 0 {
					b.WriteString(home)
				} else {
					known = false
					b.WriteString("$" + p.Param.Value)
				}
			default:
				known = false
			}
		}
	}
	parts(w.Parts, false)
	return b.String(), known
}
