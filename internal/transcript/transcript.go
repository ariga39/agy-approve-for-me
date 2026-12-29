package transcript

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/evidence"
	"github.com/ariga39/agy-approve-for-me/internal/pathutil"
	"github.com/ariga39/agy-approve-for-me/internal/strictjson"
)

type Session struct{ ConversationID, RootConversationID, TranscriptPath string }
type Turn struct {
	Role string `json:"role"`
	Text string `json:"text"`
}

// Keep recent proposals independently of the required user history in each log.
const (
	maxAssistantTurns = 8
	maxAssistantBytes = 32768
	truncated         = "\n<truncated />"
)

type LogEvidence struct {
	os.FileInfo
	turns   []Turn
	omitted int
}

// Preserved compares each log in order so a retry cannot attach a human
// confirmation to a changed proposal. Only the oldest assistant turns can
// leave the window as more responses arrive.
func (log LogEvidence) Preserved(next LogEvidence) bool {
	if !os.SameFile(log.FileInfo, next.FileInfo) || next.Size() < log.Size() || next.omitted < log.omitted {
		return false
	}
	skip := next.omitted - log.omitted
	i := 0
	for _, turn := range log.turns {
		if skip > 0 && turn.Role == "assistant" {
			skip--
			continue
		}
		if i >= len(next.turns) || next.turns[i] != turn {
			return false
		}
		i++
	}
	return true
}

var uuid = regexp.MustCompile(`(?i)^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
var (
	ErrInvalid    = errors.New("incomplete conversation history")
	ErrOverBudget = errors.New("history over budget")
	ErrUntrusted  = errors.New("untrusted history")
)

func ValidID(id string) bool { return uuid.MatchString(id) }

func Log(brain, id string) string {
	return filepath.Join(brain, id, ".system_generated/logs/transcript_full.jsonl")
}

func Read(home string, s Session, p config.Policy) ([]Turn, error) {
	return ReadEvidence(home, s, p, nil)
}

func trustError(err error) error {
	if os.IsNotExist(err) {
		return ErrInvalid
	}
	return ErrUntrusted
}

func ReadEvidence(home string, s Session, p config.Policy, logs *[]LogEvidence) ([]Turn, error) {
	if !ValidID(s.ConversationID) || s.RootConversationID != "" && !ValidID(s.RootConversationID) || !pathutil.Absolute(s.TranscriptPath) || !pathutil.Equal(filepath.Clean(s.TranscriptPath), s.TranscriptPath) {
		return nil, ErrUntrusted
	}
	brain := filepath.Join(home, ".gemini/antigravity-cli/brain")
	canonical, e := evidence.BrainPath(brain)
	if e != nil {
		return nil, trustError(e)
	}
	if _, e := evidence.Stat(canonical, evidence.Directory); e != nil {
		return nil, trustError(e)
	}
	// Resolve only the prefix. Session directories and the leaf cannot redirect.
	prefix := s.TranscriptPath
	for range 4 {
		prefix = filepath.Dir(prefix)
	}
	root, e := evidence.BrainPath(prefix)
	if e != nil || !pathutil.Equal(root, canonical) || !pathutil.Equal(s.TranscriptPath, Log(prefix, s.ConversationID)) {
		return nil, ErrUntrusted
	}
	var turns []Turn
	left := p.MaxUserHistoryBytes
	read := func(id, role string) error {
		path := Log(canonical, id)
		for dir := filepath.Dir(path); !pathutil.Equal(dir, canonical); dir = filepath.Dir(dir) {
			if _, err := evidence.Stat(dir, evidence.Directory); err != nil {
				return trustError(err)
			}
		}
		f, before, err := evidence.Open(path, evidence.Regular)
		if err != nil {
			return trustError(err)
		}
		defer f.Close()
		if id == s.ConversationID && !pathutil.Equal(path, s.TranscriptPath) {
			supplied, err := evidence.Stat(s.TranscriptPath, evidence.Regular)
			if err != nil || !os.SameFile(supplied, before) {
				return ErrUntrusted
			}
		}
		start, oldest := len(turns), len(turns)
		budget := left
		digest := sha256.New()
		cached, err := resume(f, before, role, p.Relays, digest)
		if err != nil {
			return err
		}
		left -= cached.humanBytes
		if left < 0 {
			return ErrOverBudget
		}
		turns = append(turns, cached.turns...)
		assistants := cached.omitted
		for _, t := range cached.turns {
			if t.Role == "assistant" {
				assistants++
			}
		}
		reader := bufio.NewReader(io.TeeReader(f, digest))
		retain := func(turn Turn) error {
			if turn.Role == "assistant" {
				assistants++
				if assistants > maxAssistantTurns {
					for turns[oldest].Role != "assistant" {
						oldest++
					}
					turns = slices.Delete(turns, oldest, oldest+1)
				}
			} else {
				left -= len(turn.Text)
				if left < 0 {
					return ErrOverBudget
				}
			}
			turns = append(turns, turn)
			return nil
		}
		consumed := cached.consumed
		records := consumed > 0
		for {
			line, e := reader.ReadBytes('\n')
			if e != nil && e != io.EOF {
				return ErrInvalid
			}
			consumed += int64(len(line))
			if len(bytes.TrimSpace(line)) > 0 {
				records = true
				turn, err := parse(line, role, p)
				if err != nil {
					return err
				}
				if turn != nil {
					if err := retain(*turn); err != nil {
						return err
					}
				}
			}
			if e == io.EOF {
				file, err := evidence.Stat(path, evidence.Regular)
				if !records || err != nil || !os.SameFile(before, file) {
					return ErrInvalid
				}
				// Growth is normal. Consume any additional records before
				// accepting EOF, but reject truncation or in-place rewrites.
				if file.Size() < max(before.Size(), consumed) || file.Size() == before.Size() && !file.ModTime().Equal(before.ModTime()) {
					return ErrInvalid
				}
				if file.Size() > consumed {
					if len(line) > 0 {
						return ErrInvalid
					}
					continue
				}
				log := LogEvidence{file, turns[start:], max(0, assistants-maxAssistantTurns)}
				// An unterminated final record can still change on append.
				if len(line) == 0 {
					remember(path, role, p.Relays, log, consumed, budget-left, digest)
				}
				if logs != nil {
					*logs = append(*logs, log)
				}
				return nil
			}
		}
	}
	rootID := s.ConversationID
	child := s.RootConversationID != "" && !strings.EqualFold(s.RootConversationID, s.ConversationID)
	if child {
		rootID = s.RootConversationID
	}
	if e := read(rootID, "human-user"); e != nil {
		return nil, e
	}
	if !slices.ContainsFunc(turns, func(t Turn) bool { return t.Role == "human-user" || t.Role == RestrictionOnly }) {
		return nil, ErrInvalid
	}
	// Child transcripts may contain only system and planner records.
	if child {
		if e := read(s.ConversationID, "subagent-task"); e != nil {
			return nil, e
		}
	}
	return turns, nil
}

func requestText(body string) string {
	body = strings.TrimSpace(body)
	rest, wrapped := strings.CutPrefix(body, "<USER_REQUEST>")
	if !wrapped {
		return body
	}
	// Peel host trailers from the end so quoted closing tags stay in the request.
	for {
		if request, ok := strings.CutSuffix(rest, "</USER_REQUEST>"); ok {
			return request
		}
		var tag string
		switch {
		case strings.HasSuffix(rest, "</ADDITIONAL_METADATA>"):
			tag = "<ADDITIONAL_METADATA>"
		case strings.HasSuffix(rest, "</USER_SETTINGS_CHANGE>"):
			tag = "<USER_SETTINGS_CHANGE>"
		default:
			return body
		}
		i := strings.LastIndex(rest, tag)
		if i < 0 {
			return body
		}
		rest = strings.TrimRightFunc(rest[:i], unicode.IsSpace)
	}
}

var relayTag = regexp.MustCompile(`<hc(?:\s+[^<>]*)?>|</hc>`)

// RestrictionOnly preserves possible prohibitions without treating a peer's
// close/reopen sequence as an authenticated human instruction.
const RestrictionOnly = "restriction-only"

// The host mixes prose and nested relay envelopes in one text field. Only
// the relay delimiters are markup. Arbitrary user prose need not be XML.
func splitRelays(body string, assistant bool) (text string, ambiguous bool) {
	tags := relayTag.FindAllStringIndex(body, -1)
	if len(tags) == 0 {
		return strings.TrimSpace(body), false
	}
	var spans [][2]int
	var depth, start int
	bare := true
	for _, tag := range tags {
		if body[tag[0]+1] != '/' {
			bare = bare && body[tag[0]:tag[1]] == "<hc>"
			if depth == 0 {
				start = tag[0]
			}
			depth++
			continue
		}
		if depth == 0 {
			ambiguous = true
			continue
		}
		depth--
		if depth == 0 {
			spans = append(spans, [2]int{start, tag[1]})
		}
	}
	if depth > 0 {
		// Bare tags in prose are common. An attributed opener, or a
		// partially nested envelope, can hide an unfinished peer message.
		if depth == len(tags) && (assistant || bare) {
			return strings.TrimSpace(body), false
		}
		ambiguous = true
		spans = append(spans, [2]int{start, len(body)})
	}
	if len(spans) == 0 {
		return strings.TrimSpace(body), ambiguous
	}

	first, last := spans[0][0], spans[len(spans)-1][1]
	prefix := strings.TrimRightFunc(body[:first], unicode.IsSpace)
	tail := strings.TrimLeftFunc(body[last:], unicode.IsSpace)
	var fragments []string
	for i := 1; i < len(spans); i++ {
		gap := strings.TrimSpace(body[spans[i-1][1]:spans[i][0]])
		if gap != "" {
			ambiguous = true
			fragments = append(fragments, gap)
		}
	}
	if ambiguous {
		return strings.TrimSpace(prefix + "\n" + strings.Join(fragments, "\n") + "\n" + tail), true
	}
	left, right := body[len(prefix):first], body[last:len(body)-len(tail)]
	sep := ""
	if strings.Contains(left, "\n") || strings.Contains(right, "\n") {
		sep = "\n"
	} else if left != "" || right != "" {
		sep = " "
	}
	return strings.TrimSpace(prefix + sep + tail), false
}

func contentText(raw json.RawMessage) (string, error) {
	var text string
	if len(raw) > 0 && raw[0] == '"' && json.Unmarshal(raw, &text) == nil {
		return text, nil
	}
	var parts []struct {
		Type    string
		Text    *string
		Thought bool
	}
	if json.Unmarshal(raw, &parts) != nil || len(parts) == 0 {
		return "", ErrInvalid
	}
	var b strings.Builder
	for _, part := range parts {
		if part.Type != "text" || part.Text == nil || part.Thought {
			continue
		}
		// Preserve delimiters even when split between adjacent text parts.
		b.WriteString(*part.Text)
	}
	return b.String(), nil
}

func parse(line []byte, role string, p config.Policy) (*Turn, error) {
	line = bytes.TrimSpace(line)
	if len(line) == 0 || line[0] != '{' || strictjson.CheckFields(line, strictjson.Fields{"type": {}}) != nil {
		return nil, ErrInvalid
	}
	var header struct{ Type string }
	if json.Unmarshal(line, &header) != nil || header.Type == "" {
		return nil, ErrInvalid
	}
	switch header.Type {
	case "USER_INPUT":
		return parseTurn(line, role, p)
	case "PLANNER_RESPONSE":
		// Planner records can be opaque or contain no visible response.
		turn, _ := parseTurn(line, "assistant", p)
		return turn, nil
	default:
		return nil, nil
	}
}

func parseTurn(line []byte, role string, p config.Policy) (*Turn, error) {
	var record struct {
		Source  string
		Content json.RawMessage
	}
	if strictjson.CheckFields(line, strictjson.Fields{"source": {}, "content": {}}) != nil || json.Unmarshal(line, &record) != nil || record.Source == "" {
		return nil, ErrInvalid
	}
	assistant := role == "assistant"
	if assistant && record.Source != "MODEL" || !assistant && record.Source != "USER_EXPLICIT" {
		return nil, nil
	}
	fields := strictjson.Fields{"type": {}, "text": {}, "thought": {}}
	if strictjson.CheckFields(record.Content, fields) != nil {
		return nil, ErrInvalid
	}
	body, err := contentText(record.Content)
	if err != nil {
		return nil, ErrInvalid
	}
	// Filter complete text before clipping, including split relay delimiters.
	if !assistant {
		body = requestText(body)
	}
	body, ambiguous := splitRelays(body, assistant)
	if body == "" && !ambiguous {
		return nil, nil
	}
	for _, pattern := range p.Relays {
		if match := pattern.FindStringIndex(body); match != nil {
			if match[0] == 0 && match[1] == len(body) {
				return nil, nil
			}
			ambiguous = true
			body = strings.TrimSpace(pattern.ReplaceAllLiteralString(body, "\n"))
		}
	}
	if ambiguous {
		if assistant {
			return nil, nil
		}
		if role == "human-user" {
			role = RestrictionOnly
		}
		if body == "" {
			body = "<truncated />"
		}
	}
	if assistant && len(body) > maxAssistantBytes {
		end := maxAssistantBytes - len(truncated)
		for !utf8.RuneStart(body[end]) {
			end--
		}
		body = body[:end] + truncated
	}
	// A cached substring must not retain an entire metadata trailer.
	return &Turn{role, strings.Clone(body)}, nil
}
