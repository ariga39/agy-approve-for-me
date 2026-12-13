package transcript

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ariga39/agy-approve-for-me/internal/config"
	"github.com/ariga39/agy-approve-for-me/internal/evidence"
	"github.com/ariga39/agy-approve-for-me/internal/strictjson"
)

type Session struct{ ConversationID, RootConversationID, TranscriptPath string }
type Turn struct {
	Role string `json:"role"`
	Text string `json:"text"`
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

func ReadEvidence(home string, s Session, p config.Policy, logs *[]os.FileInfo) ([]Turn, error) {
	if runtime.GOOS == "windows" {
		s.TranscriptPath = config.Expand(home, s.TranscriptPath)
	}
	if !ValidID(s.ConversationID) || s.RootConversationID != "" && !ValidID(s.RootConversationID) || !filepath.IsAbs(s.TranscriptPath) || !evidence.SamePath(filepath.Clean(s.TranscriptPath), s.TranscriptPath) {
		return nil, ErrUntrusted
	}
	brain := filepath.Join(home, ".gemini/antigravity-cli/brain")
	if evidence.ValidatePath(brain) != nil || evidence.ValidatePath(s.TranscriptPath) != nil {
		return nil, ErrUntrusted
	}
	canonical, e := filepath.EvalSymlinks(brain)
	if e != nil {
		return nil, ErrInvalid
	}
	if evidence.CheckDir(canonical) != nil {
		return nil, ErrUntrusted
	}
	// Resolve only the prefix. Session directories and the leaf cannot redirect.
	prefix := s.TranscriptPath
	for range 4 {
		prefix = filepath.Dir(prefix)
	}
	root, e := filepath.EvalSymlinks(prefix)
	if e != nil || !evidence.SamePath(root, canonical) || !evidence.SamePath(s.TranscriptPath, Log(prefix, s.ConversationID)) {
		return nil, ErrUntrusted
	}
	child := s.RootConversationID != "" && !evidence.SamePath(s.RootConversationID, s.ConversationID)
	var turns []Turn
	left := p.MaxUserHistoryBytes
	read := func(id, role string) error {
		path := Log(canonical, id)
		for dir := filepath.Dir(path); dir != canonical; dir = filepath.Dir(dir) {
			if err := evidence.CheckDir(dir); err != nil {
				if os.IsNotExist(err) {
					return ErrInvalid
				}
				return ErrUntrusted
			}
		}
		f, e := evidence.Open(path, evidence.Regular)
		if os.IsNotExist(e) {
			return ErrInvalid
		}
		if e != nil {
			return ErrUntrusted
		}
		defer f.Close()
		before, err := f.Stat()
		if err != nil {
			return ErrInvalid
		}
		if id == s.ConversationID {
			supplied, err := os.Lstat(s.TranscriptPath)
			if err != nil || !os.SameFile(supplied, before) {
				return ErrUntrusted
			}
		}
		reader := bufio.NewReader(f)
		var consumed int64
		records := false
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
					left -= len(turn.Text)
					if left < 0 {
						return ErrOverBudget
					}
					turns = append(turns, *turn)
				}
			}
			if e == io.EOF {
				file, err := evidence.Recheck(f, evidence.Regular, before)
				if !records || err != nil {
					return ErrInvalid
				}
				// Growth is normal. Consume any additional records before
				// accepting EOF, but reject truncation or in-place rewrites.
				if file.Size() < max(before.Size(), consumed) || file.Size() == before.Size() && !file.ModTime().Equal(before.ModTime()) {
					return ErrInvalid
				}
				if file.Size() > consumed {
					continue
				}
				if logs != nil {
					*logs = append(*logs, file)
				}
				return nil
			}
		}
	}
	role := "human-user"
	if child {
		if e := read(s.RootConversationID, role); e != nil {
			return nil, e
		}
		if len(turns) == 0 {
			return nil, ErrInvalid
		}
		role = "subagent-task"
	}
	// Child transcripts may contain only system and planner records.
	if e := read(s.ConversationID, role); e != nil {
		return nil, e
	}
	if len(turns) == 0 {
		return nil, ErrInvalid
	}
	return turns, nil
}

var relayOpen = regexp.MustCompile(`^<hc(?:\s+[A-Za-z_][A-Za-z0-9_.:-]*="[^"<>]*")*>`)
var relayMarker = regexp.MustCompile(`</?hc`)
var ambiguousEnvelope = regexp.MustCompile(`(?m)(?:^[^\S\n]*<|</)(?:USER_REQUEST|ADDITIONAL_METADATA|USER_SETTINGS_CHANGE)\b`)

var envelopeMarker = regexp.MustCompile(`</?(?:USER_REQUEST|ADDITIONAL_METADATA|USER_SETTINGS_CHANGE)\b`)
var trailerOpen = regexp.MustCompile(`^<(ADDITIONAL_METADATA|USER_SETTINGS_CHANGE)>`)

func requestText(body string) (string, error) {
	body = strings.TrimSpace(body)
	if rest, wrapped := strings.CutPrefix(body, "<USER_REQUEST>"); wrapped {
		request, tail, ok := strings.Cut(rest, "</USER_REQUEST>")
		if !ok {
			return "", ErrInvalid
		}
		seen := map[string]bool{}
		for tail = strings.TrimSpace(tail); tail != ""; tail = strings.TrimSpace(tail) {
			tag := trailerOpen.FindStringSubmatch(tail)
			if tag == nil || seen[tag[1]] {
				return "", ErrInvalid
			}
			seen[tag[1]] = true
			content, rest, ok := strings.Cut(tail[len(tag[0]):], "</"+tag[1]+">")
			if !ok || envelopeMarker.MatchString(content) {
				return "", ErrInvalid
			}
			tail = rest
		}
		body = strings.TrimSpace(request)
	}
	return body, nil
}

var mentionPairs = map[rune]rune{
	'`': '`', '\'': '\'', '"': '"', '(': ')', '[': ']', '{': '}',
	'（': '）', '「': '」', '『': '』', '《': '》', '【': '】', '“': '”', '‘': '’',
}

// A bare mention is prose only when the whole turn is free of relay
// attributes and closing tags. Never mix the literal and relay grammars.
func bareMentions(body string) bool {
	for {
		loc := relayMarker.FindStringIndex(body)
		if loc == nil {
			return true
		}
		prefix := body[:loc[0]]
		if strings.TrimSpace(prefix[strings.LastIndexByte(prefix, '\n')+1:]) == "" {
			return false
		}
		rest, ok := strings.CutPrefix(body[loc[0]:], "<hc>")
		if !ok {
			return false
		}
		if rest == "" {
			return true
		}
		before, _ := utf8.DecodeLastRuneInString(prefix)
		after, size := utf8.DecodeRuneInString(rest)
		if close, paired := mentionPairs[before]; !paired || close != after {
			return strings.ContainsRune(".!?。！？", after) && strings.TrimSpace(rest[size:]) == ""
		}
		body = rest
	}
}

// Consume one uninterrupted relay block. After human text resumes, even
// a balanced second span could be a peer's forged close and reopen.
func stripRelays(body string) (string, error) {
	if ambiguousEnvelope.MatchString(body) {
		return "", ErrInvalid
	}
	loc := relayMarker.FindStringIndex(body)
	if loc == nil || !strings.Contains(body, "</hc") && bareMentions(body) {
		return body, nil
	}

	prefix, tail := body[:loc[0]], body[loc[0]:]
	leading := prefix == ""
	if !leading && strings.TrimSpace(prefix[strings.LastIndexByte(prefix, '\n')+1:]) != "" {
		// Native notifications can attach directly to the end of prose.
		// Only accept a single attributed span ending the entire turn.
		last, _ := utf8.DecodeLastRuneInString(prefix)
		if unicode.IsSpace(last) || !strings.HasPrefix(tail, `<hc from="`) || !strings.HasSuffix(tail, "</hc>") || strings.Contains(tail, "\n") {
			return "", ErrInvalid
		}
	}
	for {
		open := relayOpen.FindString(tail)
		inner, rest, closed := strings.Cut(tail[len(open):], "</hc>")
		if open == "" || !closed || relayMarker.MatchString(inner) {
			return "", ErrInvalid
		}
		if !leading {
			line, _, _ := strings.Cut(rest, "\n")
			if strings.TrimSpace(line) != "" {
				return "", ErrInvalid
			}
		}
		tail = strings.TrimSpace(rest)
		if !strings.HasPrefix(tail, "<hc") {
			break
		}
	}
	if relayMarker.MatchString(tail) || ambiguousEnvelope.MatchString(tail) {
		return "", ErrInvalid
	}
	return strings.TrimSpace(strings.TrimSpace(prefix) + "\n" + tail), nil
}

func contentText(raw json.RawMessage) (string, error) {
	var text string
	if len(raw) > 0 && raw[0] == '"' && json.Unmarshal(raw, &text) == nil {
		return text, nil
	}
	var parts []struct {
		Type string
		Text *string
	}
	if json.Unmarshal(raw, &parts) != nil || len(parts) == 0 {
		return "", ErrInvalid
	}
	var b strings.Builder
	for _, part := range parts {
		if part.Type != "text" || part.Text == nil {
			return "", ErrInvalid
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
	if header.Type != "USER_INPUT" {
		return nil, nil
	}

	var record struct {
		Source  string
		Content json.RawMessage
	}
	if strictjson.CheckFields(line, strictjson.Fields{"source": {}, "content": {}}) != nil || json.Unmarshal(line, &record) != nil || record.Source == "" {
		return nil, ErrInvalid
	}
	if record.Source != "USER_EXPLICIT" {
		return nil, nil
	}
	if strictjson.CheckFields(record.Content, strictjson.Fields{"type": {}, "text": {}}) != nil {
		return nil, ErrInvalid
	}
	body, err := contentText(record.Content)
	if err != nil {
		return nil, ErrInvalid
	}
	body, err = requestText(body)
	if err != nil {
		return nil, err
	}
	body, err = stripRelays(body)
	if err != nil || body == "" {
		return nil, err
	}
	for _, pattern := range p.Relays {
		if match := pattern.FindStringIndex(body); match != nil {
			if match[0] != 0 || match[1] != len(body) {
				return nil, ErrInvalid
			}
			return nil, nil
		}
	}
	return &Turn{role, body}, nil
}
