package triage

import (
	"encoding/json"
	"errors"
	"os"
	"sort"
	"time"

	"github.com/wrouesnel/agent-secrets/pkg/catalog"
)

// Mark records, outside the configuration, that an entry is broken, has a
// note or is ask-only: a reviewer who finds a revoked token can say so without editing
// config. A mark overrides the configuration's status rules for its entry.
type Mark struct {
	Broken bool   `json:"broken,omitempty"`
	Note   string `json:"note,omitempty"`
	// AskOnly makes the entry listed but not usable, with this note on
	// what to do instead, such as using a proxy that adds it.
	AskOnly string    `json:"ask_only,omitempty"`
	By      string    `json:"by,omitempty"`
	At      time.Time `json:"at"`
}

// Marks returns the marks by entry id.
func (m *Manager) Marks() (map[string]Mark, error) {
	data, err := m.dir("marks.json").ReadFile()
	if errors.Is(err, os.ErrNotExist) {
		return map[string]Mark{}, nil
	}
	if err != nil {
		return nil, err
	}
	marks := map[string]Mark{}
	return marks, json.Unmarshal(data, &marks)
}

// SetMark marks an entry, or with clear removes its mark.
func (m *Manager) SetMark(id string, mark Mark, clear bool) error {
	marks, err := m.Marks()
	if err != nil {
		return err
	}
	if clear {
		delete(marks, id)
	} else {
		mark.At = m.now()
		marks[id] = mark
	}
	data, err := json.MarshalIndent(marks, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(m.dir("marks.json"), data)
}

// ApplyMarks sets the marked entries' status in the catalog, and returns
// the ids of marks whose entry no longer exists.
func ApplyMarks(c *catalog.Catalog, marks map[string]Mark) []string {
	var stale []string
	for id, mk := range marks {
		e := c.Find(id)
		if e == nil {
			stale = append(stale, id)
			continue
		}
		e.Broken, e.Note = mk.Broken, mk.Note
		if mk.AskOnly != "" {
			e.AskOnly = mk.AskOnly
		}
	}
	sort.Strings(stale)
	return stale
}
