package policy

import (
	"strings"

	ts "github.com/odvcencio/gotreesitter"
	"github.com/odvcencio/gotreesitter/grammars/powershell"
)

const (
	maxShellNodes = 16384
	maxShellDepth = 96
)

type psCommand struct {
	name string
	args []string
}

type psScript struct {
	source   string
	lang     *ts.Language
	operands []string
	commands int
	nodes    int
}

func inspectionOperands(src string) ([]string, bool) {
	if strings.ContainsAny(src, "‘’“”–—―") {
		return nil, false
	}
	p := psScript{source: src, lang: powershell.Language()}
	tree, err := ts.NewParser(p.lang).Parse([]byte(src))
	if err != nil || tree == nil {
		return nil, false
	}
	defer tree.Release()
	root := tree.RootNode()
	if tree.ParseStopReason() != ts.ParseStopAccepted || root == nil || root.HasError() {
		return nil, false
	}
	valid := p.walk(root, 0)
	return p.operands, valid && p.commands == 1 && !strings.Contains(src, "|")
}

func (p *psScript) text(n *ts.Node) string {
	return p.source[n.StartByte():n.EndByte()]
}

func (p *psScript) walk(n *ts.Node, depth int) bool {
	p.nodes++
	if p.nodes > maxShellNodes || depth >= maxShellDepth || n == nil ||
		n.StartByte() > n.EndByte() || int(n.EndByte()) > len(p.source) {
		return false
	}
	if n.IsError() || n.IsMissing() {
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
			return false
		}
	}
	// Visit sibling stages even if one cannot establish a literal inspection.
	valid := true
	for i := 0; i < n.ChildCount(); i++ {
		if !p.walk(n.Child(i), depth+1) {
			if p.nodes > maxShellNodes {
				return false
			}
			valid = false
		}
	}
	return valid && (kind != "command" || p.command(n))
}

func (p *psScript) command(n *ts.Node) bool {
	var cmd psCommand
	end := n.StartByte()
	for _, child := range n.Children() {
		switch child.Type(p.lang) {
		case "command_name":
			if child.StartByte() != end {
				return false
			}
			cmd.name = p.text(child)
			end = child.EndByte()
		case "command_elements":
			for _, elem := range child.Children() {
				kind := elem.Type(p.lang)
				switch kind {
				case "command_argument_sep":
					continue
				case "array_literal_expression":
					if elem.NamedChildCount() != 1 {
						return false
					}
				case "generic_token", "command_parameter":
				default:
					return false
				}
				word, ok := psValue(p.text(elem))
				if !ok || strings.HasPrefix(word, "-") && kind != "command_parameter" ||
					elem.StartByte() <= end || strings.Trim(p.source[end:elem.StartByte()], " \t") != "" {
					return false
				}
				end = elem.EndByte()
				cmd.args = append(cmd.args, word)
			}
		default:
			return false
		}
	}
	if end > n.EndByte() || strings.TrimSpace(p.source[end:n.EndByte()]) != "" {
		return false
	}
	paths, ok := cmd.inspectionOperands()
	p.operands = append(p.operands, paths...)
	p.commands++
	return ok && strings.TrimSpace(p.source[:n.StartByte()]) == "" && strings.TrimSpace(p.source[n.EndByte():]) == ""
}

// Decode one CST-delimited literal without evaluating expressions.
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
