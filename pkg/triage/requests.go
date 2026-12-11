package triage

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/chigopher/pathlib"

	"github.com/wrouesnel/agent-secrets/pkg/channel"
)

// RequestRecord tracks a request_secret call. Its status is refreshed by
// resolving the query again, so it shows "fulfilled" as soon as a matching
// secret appears, however it got there.
type RequestRecord struct {
	channel.Request
	Status  string           `json:"status"`
	Created time.Time        `json:"created"`
	Results []channel.Result `json:"results,omitempty"`
}

func (m *Manager) requestPath(id string) (*pathlib.Path, error) {
	if !idRe.MatchString(id) || id[0] != 'r' {
		return nil, fmt.Errorf("invalid request id %q", id)
	}
	return m.dir("requests", id+".json"), nil
}

// NewRequestID returns a fresh request id.
func NewRequestID() string { return newID("r-") }

// SaveRequest writes a request record (0600).
func (m *Manager) SaveRequest(r *RequestRecord) error {
	p, err := m.requestPath(r.ID)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(p, data)
}

// GetRequest loads a request record.
func (m *Manager) GetRequest(id string) (*RequestRecord, error) {
	p, err := m.requestPath(id)
	if err != nil {
		return nil, err
	}
	data, err := p.ReadFile()
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("no request %s", id)
	}
	if err != nil {
		return nil, err
	}
	var r RequestRecord
	return &r, json.Unmarshal(data, &r)
}
