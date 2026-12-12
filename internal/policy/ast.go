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

func (a *shellAnalysis) script(src, cwd string, blocked pathCheck) Result {
	previous := a.blocked
	a.blocked = blocked
	defer func() { a.blocked = previous }()
	a.nestedBytes += len(src)
	if a.nestedBytes > maxShellBytes || a.depth >= maxShellDepth {
		return Deny
	}
	a.trackDir(cwd)
	if f := a.parse(src); f != nil {
		a.visit(f, []string{cwd})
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

// Revisit the loop only for new working directories. Each iteration
// consumes the same node and directory budgets as the outer traversal.
func (a *shellAnalysis) loop(dirs []string, cond, body []*syntax.Stmt, stdin *syntax.Redirect) []string {
	for pending := dirs; len(pending) > 0 && a.result == Review; {
		next := pending
		for _, stmt := range cond {
			next = mergeDirs(next, a.visitNode(stmt, next, stdin))
		}
		for _, stmt := range body {
			next = mergeDirs(next, a.visitNode(stmt, next, stdin))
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

func (a *shellAnalysis) visit(node syntax.Node, dirs []string) []string {
	return a.visitNode(node, dirs, nil)
}

// Walk only immediate children here so each subtree can have its own cwd.
// syntax.Walk in v3.12 omits parameter slice arithmetic.
func (a *shellAnalysis) visitNode(node syntax.Node, dirs []string, stdin *syntax.Redirect) []string {
	if node == nil || a.result != Review {
		return dirs
	}
	a.nodes++
	if a.nodes > maxShellNodes || a.depth >= maxShellDepth || len(dirs) > maxShellDirs {
		a.result = Deny
		return dirs
	}
	a.depth++
	defer func() { a.depth-- }()
	before := dirs
	switch n := node.(type) {
	case *syntax.TimeClause:
		// Bash parses the time keyword separately. Retain utility option
		// handling for hosts that dispatch an external time instead.
		if n.Stmt == nil {
			return dirs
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
			return dirs
		}
		if n.Negated {
			return mergeDirs(dirs, next)
		}
		return next
	case *syntax.BinaryCmd:
		left := a.visitNode(n.X, dirs, stdin)
		switch n.Op {
		case syntax.AndStmt:
			right := a.visitNode(n.Y, left, stdin)
			return mergeDirs(mergeDirs(dirs, left), right)
		case syntax.OrStmt:
			return mergeDirs(left, a.visitNode(n.Y, mergeDirs(dirs, left), stdin))
		default:
			a.visit(n.Y, dirs)
			return dirs
		}
	case *syntax.IfClause:
		for _, s := range n.Cond {
			dirs = mergeDirs(dirs, a.visitNode(s, dirs, stdin))
		}
		other := mergeDirs(before, dirs)
		if n.Else != nil {
			other = a.visitNode(n.Else, other, stdin)
		}
		for _, s := range n.Then {
			dirs = mergeDirs(dirs, a.visitNode(s, dirs, stdin))
		}
		return mergeDirs(dirs, other)
	case *syntax.CaseClause:
		a.visit(n.Word, dirs)
		entry, resume := before, before
		for _, item := range n.Items {
			exit := a.visitNode(item, entry, stdin)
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
		return dirs
	case *syntax.ParamExp:
		if n.Slice != nil {
			a.visit(n.Slice.Offset, dirs)
			a.visit(n.Slice.Length, dirs)
		}
	case *syntax.ForClause:
		a.visit(n.Loop, dirs)
		return a.loop(dirs, nil, n.Do, stdin)
	case *syntax.WhileClause:
		return a.loop(dirs, n.Cond, n.Do, stdin)
	case *syntax.ExtGlob:
		// Its pattern is opaque text, potentially containing substitutions.
		a.result = Deny
		return dirs
	}
	syntax.Walk(node, func(child syntax.Node) bool {
		if child == node {
			return true
		}
		if _, ok := child.(*syntax.Stmt); ok {
			// Unconditional sequencing can continue after a failed cd.
			dirs = mergeDirs(dirs, a.visitNode(child, dirs, stdin))
		} else if child != nil {
			dirs = a.visitNode(child, dirs, stdin)
		}
		return false
	})
	if a.result != Review {
		return before
	}
	switch n := node.(type) {
	case *syntax.Subshell, *syntax.CmdSubst, *syntax.ProcSubst, *syntax.CoprocClause, *syntax.FuncDecl:
		return before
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
		return a.call(n, dirs, stdin)
	}
	return dirs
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
