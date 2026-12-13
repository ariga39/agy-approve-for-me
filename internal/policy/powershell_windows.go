package policy

import (
	"path/filepath"
	"strings"
	"unicode"

	ts "github.com/odvcencio/gotreesitter"
	"github.com/odvcencio/gotreesitter/grammars/powershell"
)

// The grammar owns token boundaries. Keep partially understood calls for
// positive checks, but require full source coverage for inspection evidence.
type psCommand struct {
	name string
	args []string
}

type psScript struct {
	source   string
	lang     *ts.Language
	commands []psCommand
	literal  bool
}

func (a *windowsAnalysis) parse(src string, depth int) (*psScript, Result) {
	a.bytes += len(src)
	if a.bytes > maxShellBytes || depth >= maxShellDepth || strings.IndexByte(src, 0) >= 0 {
		return nil, Deny
	}
	input := nativeParseSource(src)
	p := &psScript{source: src, lang: powershell.Language(), literal: input == src && !strings.ContainsAny(src, "‘’“”–—―|")}
	tree, err := ts.NewParser(p.lang).Parse([]byte(input))
	if err != nil || tree == nil {
		return nil, DestructiveCommand
	}
	defer tree.Release()
	root := tree.RootNode()
	if tree.ParseStoppedEarly() || root == nil || root.HasError() {
		return nil, DestructiveCommand
	}
	if !p.walk(root, depth, &a.nodes) {
		return nil, Deny
	}
	p.literal = p.literal && len(p.commands) == 1
	return p, Review
}

// Like Codex's native-option masking, preserve byte ranges and always read
// values from the original source. Only plain invocations are eligible.
// The grammar mistakes ./ for dot sourcing and an attached comma delimiter
// on a native short option for the start of a PowerShell array.
func nativeParseSource(src string) string {
	if strings.ContainsAny(src, "$@'\"`();|&<>#{}\r\n") {
		return src
	}
	if strings.HasPrefix(src, "./") || strings.HasPrefix(src, "../") {
		exe, _, _ := strings.Cut(src, " ")
		src = filepath.FromSlash(exe) + src[len(exe):]
	}
	if i := strings.Index(src, ", "); i >= 3 && src[i-3:i-1] == " -" && src[i-1] < 128 && unicode.IsLetter(rune(src[i-1])) {
		src = src[:i] + "_" + src[i+1:]
	}
	return src
}

func (p *psScript) text(n *ts.Node) string {
	return p.source[n.StartByte():n.EndByte()]
}

func (p *psScript) walk(n *ts.Node, depth int, nodes *int) bool {
	*nodes++
	if *nodes > maxShellNodes || depth >= maxShellDepth || n == nil || n.IsError() || n.IsMissing() ||
		n.StartByte() > n.EndByte() || int(n.EndByte()) > len(p.source) {
		return false
	}
	kind := n.Type(p.lang)
	if n.IsNamed() {
		switch kind {
		case "program", "statement_list", "pipeline", "pipeline_chain", "command", "command_name",
			"command_elements", "command_argument_sep", "command_parameter", "generic_token",
			"array_literal_expression", "unary_expression", "string_literal", "verbatim_string_characters",
			"expandable_string_literal", "integer_literal", "decimal_integer_literal":
		default:
			// This also excludes comments (#requires), declarations and redirects.
			p.literal = false
		}
	}
	for i := 0; i < n.ChildCount(); i++ {
		if !p.walk(n.Child(i), depth+1, nodes) {
			return false
		}
	}
	switch kind {
	case "command":
		p.command(n)
	case "redirected_file_name":
		target, _ := psValue(strings.TrimSpace(p.text(n)))
		p.commands = append(p.commands, psCommand{args: []string{target}})
	}
	return true
}

func (p *psScript) command(n *ts.Node) {
	var cmd psCommand
	end := n.StartByte()
	p.literal = p.literal && strings.TrimSpace(p.source[:end]) == "" && strings.TrimSpace(p.source[n.EndByte():]) == ""
	for _, child := range n.Children() {
		switch child.Type(p.lang) {
		case "command_name", "command_name_expr":
			var ok bool
			cmd.name, ok = psValue(p.text(child))
			p.literal = p.literal && ok && child.StartByte() == end && independentName(cmd.name)
			end = child.EndByte()
		case "command_elements":
			for _, elem := range child.Children() {
				switch elem.Type(p.lang) {
				case "command_argument_sep", "redirection", "comment", ",":
					continue
				case "array_literal_expression":
					if elem.NamedChildCount() > 1 {
						p.literal = false
						for _, item := range elem.Children() {
							if item.Type(p.lang) == "unary_expression" {
								word, _ := psValue(p.text(item))
								cmd.args = append(cmd.args, word)
							}
						}
						continue
					}
				case "generic_token", "command_parameter":
				default:
					p.literal = false
				}
				word, ok := psValue(p.text(elem))
				if strings.HasPrefix(word, "-") && elem.Type(p.lang) != "command_parameter" {
					p.literal = false
				}
				p.literal = p.literal && ok && elem.StartByte() > end &&
					strings.Trim(p.source[end:elem.StartByte()], " \t") == "" && independentArgument(word)
				end = elem.EndByte()
				cmd.args = append(cmd.args, word)
			}
		default:
			p.literal = false
		}
	}
	p.literal = p.literal && end <= n.EndByte() && strings.TrimSpace(p.source[end:n.EndByte()]) == ""
	p.commands = append(p.commands, cmd)
}

// Mirror Codex's independence boundary even for strings that can be
// interpreted using shell state. A dependent script still gets hazard checks.
func independentName(name string) bool {
	switch strings.ToLower(name) {
	case "using", "set-alias", "sal", "new-alias", "nal", "set-item", "si", "new-item", "ni":
		return false
	}
	return true
}

func independentArgument(arg string) bool {
	lower := strings.ToLower(arg)
	for _, marker := range []string{"start-process", "invoke-item", "shellexecute", "shell.application"} {
		if strings.Contains(lower, marker) {
			return false
		}
	}
	return true
}

// Decode one CST-delimited value. A false result retains the spelling for
// positive path checks only. Never evaluate expressions or interpolate data.
func psValue(raw string) (string, bool) {
	if len(raw) >= 2 && raw[0] == '\'' && raw[len(raw)-1] == '\'' {
		s := raw[1 : len(raw)-1]
		return strings.ReplaceAll(s, "''", "'"), s != "" && !strings.Contains(strings.ReplaceAll(s, "''", ""), "'")
	}
	quoted := len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"'
	if quoted {
		raw = raw[1 : len(raw)-1]
	}
	if strings.Contains(raw, "`e") || strings.Contains(raw, "`u{") {
		return raw, false
	}
	var b strings.Builder
	escaped := false
	for _, ch := range raw {
		switch {
		case escaped:
			if i := strings.IndexRune("0abfnrtv", ch); i >= 0 {
				ch = rune("\x00\a\b\f\n\r\t\v"[i])
			}
			escaped = false
		case ch == '`':
			escaped = true
			continue
		case ch == '$' || ch == '"' || !quoted && strings.ContainsRune("@'(){}[];|&><,# \t\r\n", ch):
			return raw, false
		}
		b.WriteRune(ch)
	}
	word := b.String()
	if escaped || word == "" || strings.IndexByte(word, 0) >= 0 {
		return raw, false
	}
	if !quoted {
		if strings.HasPrefix(word, "-") && strings.Contains(word, ":") {
			return word, false
		}
		if word[0] >= '0' && word[0] <= '9' && (strings.Trim(word, "0123456789") != "" || len(word) > 1 && word[0] == '0') {
			return word, false
		}
	}
	return word, true
}
