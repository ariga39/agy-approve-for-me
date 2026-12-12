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
	"unicode/utf8"

	"github.com/ariga39/agy-approve-for-me/internal/config"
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
	brain := filepath.Join(home, ".gemini/antigravity-cli/brain")
	if !ValidID(s.ConversationID) || s.TranscriptPath != Log(brain, s.ConversationID) {
		return nil, ErrUntrusted
	}
	if st, err := os.Lstat(brain); err == nil && st.Mode()&os.ModeSymlink != 0 {
		return nil, ErrUntrusted
	}
	canonical, e := filepath.EvalSymlinks(brain)
	if e != nil {
		return nil, ErrInvalid
	}
	child := s.RootConversationID != "" && s.RootConversationID != s.ConversationID
	var turns []Turn
	left := p.MaxUserHistoryBytes
	read := func(id, role string) error {
		if !ValidID(id) {
			return ErrUntrusted
		}
		path := Log(canonical, id)
		resolved, e := filepath.EvalSymlinks(path)
		if e != nil {
			if st, err := os.Lstat(path); err == nil && st.Mode()&os.ModeSymlink != 0 {
				return ErrUntrusted
			}
			return ErrInvalid
		}
		if resolved != path {
			return ErrUntrusted
		}
		f, e := os.Open(path)
		if e != nil {
			return ErrInvalid
		}
		defer f.Close()
		reader := bufio.NewReader(f)
		for {
			line, e := reader.ReadBytes('\n')
			if e != nil && e != io.EOF {
				return ErrInvalid
			}
			if len(line) > 0 {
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

func parse(line []byte, role string, p config.Policy) (*Turn, error) {
	line = bytes.TrimSpace(line)
	if len(line) == 0 || line[0] != '{' || !utf8.Valid(line) || !json.Valid(line) {
		return nil, ErrInvalid
	}
	if !bytes.Contains(line, []byte(`"USER_INPUT"`)) && !bytes.Contains(line, []byte(`\u`)) {
		if !bytes.Contains(line, []byte(`"type"`)) {
			return nil, ErrInvalid
		}
		return nil, nil
	}
	var record struct {
		Source, Type string
		Content      json.RawMessage
	}
	if json.Unmarshal(line, &record) != nil {
		return nil, ErrInvalid
	}
	if record.Type == "" {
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
	var body string
	if json.Unmarshal(record.Content, &body) != nil {
		return nil, ErrInvalid
	}
	body = strings.TrimSpace(body)
	if strings.HasPrefix(body, "<USER_REQUEST>") {
		end := strings.LastIndex(body, "</USER_REQUEST>")
		if end < len("<USER_REQUEST>") {
			return nil, ErrInvalid
		}
		body = strings.TrimSpace(body[len("<USER_REQUEST>"):end])
	}
	if body == "" {
		return nil, ErrInvalid
	}
	for _, r := range p.Relays {
		if r.MatchString(body) {
			return nil, nil
		}
	}
	return &Turn{role, body}, nil
}
