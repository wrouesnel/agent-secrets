package broker

import (
	"fmt"
	"sort"
	"strings"

	"github.com/wrouesnel/agent-secrets/pkg/catalog"
	"github.com/wrouesnel/agent-secrets/pkg/recipe"
)

// The compact views are what agents get by default: enough to choose and
// use a secret, in as few tokens as possible. Backend attributes, labels,
// origins and the full recipe list are in the verbose views.

// CompactEntry is one usable entry.
type CompactEntry struct {
	ID          string `json:"id"`
	Type        string `json:"type"`
	Service     string `json:"service,omitempty"`
	Description string `json:"description,omitempty"`
	Broken      bool   `json:"broken,omitempty"`
	Note        string `json:"note,omitempty"`
	AskOnly     string `json:"ask_only,omitempty"`
}

// AskOnlyGroup is a set of entries that exist but can't be used here,
// grouped by the note that says whom to ask.
type AskOnlyGroup struct {
	IDs   string `json:"ids"`
	Count int    `json:"count"`
	Note  string `json:"note"`
}

// ListResult is the compact listing.
type ListResult struct {
	Entries []CompactEntry `json:"entries"`
	AskOnly []AskOnlyGroup `json:"ask_only,omitempty"`
	// Total is how many usable entries matched; when it is more than were
	// returned, More says how to see the rest and Summary counts them by
	// backend and type, to narrow the filter by.
	Total    int          `json:"total"`
	More     string       `json:"more,omitempty"`
	Summary  *ListSummary `json:"summary,omitempty"`
	Problems []string     `json:"problems,omitempty"`
}

// ListSummary counts matching entries, so a caller can narrow a list that
// was cut short.
type ListSummary struct {
	Backends map[string]int `json:"backends"`
	Types    map[string]int `json:"types"`
}

// maxSummaryKeys bounds each count map in a list summary.
const maxSummaryKeys = 15

// topCounts keeps the maxSummaryKeys largest counts and adds the rest up
// under "(others)".
func topCounts(m map[string]int) map[string]int {
	if len(m) <= maxSummaryKeys {
		return m
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if m[keys[i]] != m[keys[j]] {
			return m[keys[i]] > m[keys[j]]
		}
		return keys[i] < keys[j]
	})
	out := map[string]int{}
	for i, k := range keys {
		if i < maxSummaryKeys {
			out[k] = m[k]
		} else {
			out["(others)"] += m[k]
		}
	}
	return out
}

// maxAskOnlyGroups bounds the ask-only groups in a limited list.
const maxAskOnlyGroups = 10

// maxProblems bounds the problems a list carries; check-config has them all.
const maxProblems = 10

// ListCompact lists entries compactly, with ask-only entries grouped. With
// limit > 0 at most limit entries are returned, from offset.
func (b *Broker) ListCompact(f Filter, limit, offset int) *ListResult {
	res := &ListResult{Entries: []CompactEntry{}, Problems: b.Catalog.Problems}
	if len(res.Problems) > maxProblems {
		res.Problems = append(append([]string(nil), res.Problems[:maxProblems]...),
			fmt.Sprintf("and %d more: run agent-secrets check-config", len(b.Catalog.Problems)-maxProblems))
	}
	groups := map[string][]string{}
	var notes []string
	var all []*catalog.Entry
	for _, e := range b.List(f) {
		if e.AskOnly != "" {
			if _, ok := groups[e.AskOnly]; !ok {
				notes = append(notes, e.AskOnly)
			}
			id := e.ID
			if e.Service != "" && !strings.Contains(e.ID, e.Service) {
				id += " (" + e.Service + ")"
			}
			groups[e.AskOnly] = append(groups[e.AskOnly], id)
			continue
		}
		all = append(all, e.Entry)
	}
	res.Total = len(all)
	offset = max(0, min(offset, len(all)))
	end := len(all)
	if limit > 0 && offset+limit < end {
		end = offset + limit
	}
	for _, e := range all[offset:end] {
		res.Entries = append(res.Entries, compact(e))
	}
	if end < len(all) || offset > 0 {
		sum := &ListSummary{Backends: map[string]int{}, Types: map[string]int{}}
		for _, e := range all {
			sum.Backends[e.Backend]++
			sum.Types[e.Type]++
		}
		sum.Backends, sum.Types = topCounts(sum.Backends), topCounts(sum.Types)
		res.Summary = sum
	}
	if end < len(all) {
		res.More = fmt.Sprintf("showing %d-%d of %d: narrow with query words, type, service or backend (see summary), or set offset %d for the next page", offset+1, end, len(all), end)
	}
	for i, note := range notes {
		if limit > 0 && i == maxAskOnlyGroups {
			n := 0
			for _, rest := range notes[i:] {
				n += len(groups[rest])
			}
			res.AskOnly = append(res.AskOnly, AskOnlyGroup{IDs: "others", Count: n,
				Note: fmt.Sprintf("%d more groups of entries that can't be used here; narrow the filter to see them", len(notes)-i)})
			break
		}
		ids := groups[note]
		res.AskOnly = append(res.AskOnly, AskOnlyGroup{IDs: idPattern(ids), Count: len(ids), Note: note})
	}
	return res
}

func compact(e *catalog.Entry) CompactEntry {
	desc := e.Description
	if desc == "" {
		desc = e.Label
	}
	return CompactEntry{ID: e.ID, Type: e.Type, Service: e.Service, Description: desc, Broken: e.Broken, Note: e.Note, AskOnly: e.AskOnly}
}

// idPattern summarises ids, each optionally followed by " (service)": up
// to six are listed in full; beyond that, a shared prefix ending at a "/"
// with "*", or the first five and a count.
func idPattern(ids []string) string {
	sorted := append([]string(nil), ids...)
	sort.Strings(sorted)
	if len(sorted) <= 6 {
		return strings.Join(sorted, ", ")
	}
	first, last := sorted[0], sorted[len(sorted)-1]
	n := 0
	for n < len(first) && n < len(last) && first[n] == last[n] {
		n++
	}
	if i := strings.LastIndex(first[:n], "/"); i > 0 && !strings.Contains(first[:i], " ") {
		return first[:i+1] + "*"
	}
	return strings.Join(sorted[:5], ", ") + fmt.Sprintf(", and %d more", len(sorted)-5)
}

// CompactFind is a resolution and the one way to use it that most callers
// need.
type CompactFind struct {
	ID          string   `json:"id"`
	Type        string   `json:"type"`
	Service     string   `json:"service,omitempty"`
	Description string   `json:"description,omitempty"`
	Exec        string   `json:"exec"`
	Vars        []string `json:"vars,omitempty"`
	Git         string   `json:"git,omitempty"`
	Get         string   `json:"get,omitempty"`
	Note        string   `json:"note,omitempty"`
	Warning     string   `json:"warning,omitempty"`
}

// FindCompact resolves q and returns the compact view.
func (b *Broker) FindCompact(q catalog.Query) (*CompactFind, error) {
	full, err := b.Find(q)
	if err != nil {
		return nil, err
	}
	e := full.Entry
	out := &CompactFind{ID: e.ID, Type: full.Issued, Service: e.Service, Description: compact(e).Description,
		Note: full.Note, Warning: warning(full.Resolution)}
	for _, u := range full.Usage {
		switch u.Recipe {
		case recipe.Env:
			out.Exec, out.Vars = u.Command, u.Vars
		case recipe.GitCredential:
			// Only when git credentials were asked for: a PAT that can
			// also serve git is used through exec like any other.
			if q.Type == "git-host-credential" {
				out.Git = u.Command
			}
		case recipe.Value:
			out.Get = u.Command
		}
	}
	return out, nil
}
