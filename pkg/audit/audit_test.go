package audit

import (
	"bufio"
	"encoding/json"
	"testing"
	"time"

	"github.com/chigopher/pathlib"
	"github.com/spf13/afero"
)

func TestRecordAppendsJSONLines(t *testing.T) {
	fs := afero.NewMemMapFs()
	l := New(fs, "/state/agent-secrets")
	l.Record(Event{Action: "exec", Entry: "github-pat@github.com", Outcome: "ok"})
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	l.Record(Event{Time: at, Action: "find", Outcome: "not_found"})

	p := pathlib.NewPath(l.Path(), pathlib.PathWithAfero(fs))
	fi, err := p.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("log mode %v, want 0600", fi.Mode().Perm())
	}
	f, err := p.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var evs []Event
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var ev Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatalf("line %q: %v", sc.Text(), err)
		}
		evs = append(evs, ev)
	}
	if len(evs) != 2 {
		t.Fatalf("%d events", len(evs))
	}
	if evs[0].Time.IsZero() || evs[0].Entry != "github-pat@github.com" {
		t.Errorf("first event %+v", evs[0])
	}
	if !evs[1].Time.Equal(at) || evs[1].Outcome != "not_found" {
		t.Errorf("second event %+v", evs[1])
	}
}

func TestRecordNeverBlocks(t *testing.T) {
	var nilLog *Log
	nilLog.Record(Event{Action: "exec"}) // a nil log is a no-op

	// A read-only filesystem fails every write; Record still returns.
	l := New(afero.NewReadOnlyFs(afero.NewMemMapFs()), "/state")
	l.Record(Event{Action: "exec"})
	l.Record(Event{Action: "exec"})
	if !l.warned {
		t.Error("write failure not reported")
	}
}
