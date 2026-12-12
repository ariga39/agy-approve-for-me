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
	"strings"
	"syscall"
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
	if !ValidID(s.ConversationID) || s.RootConversationID != "" && !ValidID(s.RootConversationID) || !filepath.IsAbs(s.TranscriptPath) || filepath.Clean(s.TranscriptPath) != s.TranscriptPath {
		return nil, ErrUntrusted
	}
	brain := filepath.Join(home, ".gemini/antigravity-cli/brain")
	canonical, e := filepath.EvalSymlinks(brain)
	if e != nil {
		return nil, ErrInvalid
	}
	info, e := os.Stat(canonical)
	if e != nil || !info.IsDir() || !evidence.Trusted(info) {
		return nil, ErrUntrusted
	}
	// Resolve only the prefix. Session directories and the leaf cannot redirect.
	prefix := s.TranscriptPath
	for range 4 {
		prefix = filepath.Dir(prefix)
	}
	root, e := filepath.EvalSymlinks(prefix)
	if e != nil || root != canonical || s.TranscriptPath != Log(prefix, s.ConversationID) {
		return nil, ErrUntrusted
	}
	child := s.RootConversationID != "" && s.RootConversationID != s.ConversationID
	var turns []Turn
	left := p.MaxUserHistoryBytes
	read := func(id, role string) error {
		path := Log(canonical, id)
		for dir := filepath.Dir(path); dir != canonical; dir = filepath.Dir(dir) {
			d, err := os.Lstat(dir)
			if err != nil {
				return ErrInvalid
			}
			if !d.IsDir() || !evidence.Trusted(d) {
				return ErrUntrusted
			}
		}
		leaf := path
		if id == s.ConversationID {
			leaf = s.TranscriptPath
		}
		supplied, err := os.Lstat(leaf)
		if err != nil {
			return ErrInvalid
		}
		if !supplied.Mode().IsRegular() || !evidence.Trusted(supplied) {
			return ErrUntrusted
		}
		f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if e != nil {
			return ErrInvalid
		}
		defer f.Close()
		before, err := f.Stat()
		if err != nil || !before.Mode().IsRegular() || !os.SameFile(supplied, before) || !evidence.Trusted(before) {
			return ErrUntrusted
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
				file, err := os.Lstat(path)
				if !records || err != nil || !os.SameFile(before, file) || !evidence.Trusted(file) {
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
var relayMarker = regexp.MustCompile(`</?hc\b`)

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
	// Inline opening tags can be prose. A leading envelope or unmatched
	// closing delimiter cannot be attributed to a human safely.
	for _, tag := range envelopeMarker.FindAllStringIndex(body, -1) {
		if tag[0] == 0 || strings.HasPrefix(body[tag[0]:], "</") {
			return "", ErrInvalid
		}
	}
	return body, nil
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
	if len(line) == 0 || line[0] != '{' || !utf8.Valid(line) {
		return nil, ErrInvalid
	}
	var record struct {
		Source, Type string
		Content      json.RawMessage
	}
	if json.Unmarshal(line, &record) != nil || record.Type == "" {
		return nil, ErrInvalid
	}
	// Even a duplicate type that overwrote USER_INPUT must not hide a turn.
	if record.Type != "USER_INPUT" && !bytes.Contains(line, []byte("USER_INPUT")) && !bytes.Contains(line, []byte(`\u`)) {
		return nil, nil
	}
	if strictjson.CheckFields(line, strictjson.Fields{"type": {}, "source": {}, "content": {"type": {}, "text": {}}}) != nil {
		return nil, ErrInvalid
	}
	if record.Type != "USER_INPUT" {
		return nil, nil
	}
	if record.Source == "" {
		return nil, ErrInvalid
	}
	if record.Source != "USER_EXPLICIT" {
		return nil, nil
	}
	body, err := contentText(record.Content)
	if err != nil {
		return nil, ErrInvalid
	}
	body, err = requestText(body)
	if err != nil {
		return nil, err
	}
	if body == "" {
		return nil, nil
	}
	if strings.HasPrefix(body, "</hc") {
		return nil, ErrInvalid
	}
	if strings.HasPrefix(body, "<hc") {
		for body != "" {
			opening := relayOpen.FindString(body)
			inner, rest, closed := strings.Cut(body[len(opening):], "</hc>")
			if opening == "" || !closed || relayMarker.MatchString(inner) {
				return nil, ErrInvalid
			}
			body = strings.TrimSpace(rest)
		}
		return nil, nil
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
