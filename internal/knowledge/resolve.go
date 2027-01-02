package knowledge

// resolve.go provides exact-or-prefix id resolution for the knowledge graph.
//
// The engine renders 8-char "short ids" (fullID[:8]) to the model in case
// files and RECON MAPs; the model then hands those short ids back to tools
// (record_fact, get_node, inspect). Full ids are "<tag>_<hex>" (see
// model.go: EntityID, newID), so the type tag is embedded in every id and a
// plain exact-or-prefix string match disambiguates across record kinds with
// no separate tag routing. Only exact and unambiguous-prefix matches count -
// a miss is an honest miss and a collision is surfaced, never a fuzzy guess.

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// ErrIDNotFound reports a query that matched no id exactly or by prefix.
// Callers usually translate it into their own "<kind> not found" message.
var ErrIDNotFound = errors.New("id not found")

// AmbiguousIDError reports a short id that matched more than one record. It
// carries the candidate full ids so a tool can tell the model exactly which
// ids to disambiguate between.
type AmbiguousIDError struct {
	Query   string
	Matches []string
}

func (e *AmbiguousIDError) Error() string {
	return fmt.Sprintf("short id %q matches %d records (%s); use the full id",
		e.Query, len(e.Matches), strings.Join(e.Matches, ", "))
}

// resolveID returns the id that exactly equals query, else the single id that
// has query as a prefix. Exact match always wins. A query that matches
// nothing returns ErrIDNotFound; two or more prefix matches return an
// *AmbiguousIDError listing the candidates. ids may be a single record family
// or the union across families (the embedded tag keeps families disjoint).
func resolveID(query string, ids []string) (string, error) {
	q := strings.TrimSpace(query)
	if q == "" {
		return "", ErrIDNotFound
	}
	// Exact match always wins - a full id is never treated as a prefix of a
	// longer one.
	for _, id := range ids {
		if id == q {
			return id, nil
		}
	}
	var matches []string
	for _, id := range ids {
		if strings.HasPrefix(id, q) {
			matches = append(matches, id)
		}
	}
	switch len(matches) {
	case 0:
		return "", ErrIDNotFound
	case 1:
		return matches[0], nil
	default:
		sort.Strings(matches) // stable, reproducible candidate list
		return "", &AmbiguousIDError{Query: q, Matches: matches}
	}
}

// ---- Snapshot read wrappers (the read paths already hold a snapshot) -------

// ResolveEntityID resolves query to a full entity id.
func (s *Snapshot) ResolveEntityID(query string) (string, error) {
	ids := make([]string, 0, len(s.Entities))
	for _, e := range s.Entities {
		ids = append(ids, e.ID)
	}
	return resolveID(query, ids)
}

// ResolveAttemptID resolves query to a full attempt id.
func (s *Snapshot) ResolveAttemptID(query string) (string, error) {
	ids := make([]string, 0, len(s.Attempts))
	for _, a := range s.Attempts {
		ids = append(ids, a.ID)
	}
	return resolveID(query, ids)
}

// ResolveEvidenceID resolves query to a full evidence id.
func (s *Snapshot) ResolveEvidenceID(query string) (string, error) {
	ids := make([]string, 0, len(s.Evidence))
	for _, ev := range s.Evidence {
		ids = append(ids, ev.ID)
	}
	return resolveID(query, ids)
}

// ResolveNodeID resolves query to a full id across every node family
// (entities, findings, evidence, relations, hypotheses, attempts). The
// embedded tag keeps the families disjoint, so a prefix can match at most one
// family's ids.
func (s *Snapshot) ResolveNodeID(query string) (string, error) {
	ids := make([]string, 0,
		len(s.Entities)+len(s.Findings)+len(s.Evidence)+
			len(s.Relations)+len(s.Hypotheses)+len(s.Attempts))
	for _, e := range s.Entities {
		ids = append(ids, e.ID)
	}
	for _, f := range s.Findings {
		ids = append(ids, f.ID)
	}
	for _, ev := range s.Evidence {
		ids = append(ids, ev.ID)
	}
	for _, r := range s.Relations {
		ids = append(ids, r.ID)
	}
	for _, h := range s.Hypotheses {
		ids = append(ids, h.ID)
	}
	for _, a := range s.Attempts {
		ids = append(ids, a.ID)
	}
	return resolveID(query, ids)
}

// ---- State write wrapper (runs inside the service mutation, race-free) -----

// resolveEntityID resolves query to a full entity id against live state. Used
// by the evidence writer so the model can cite the short entity ids the case
// file renders.
func (st *State) resolveEntityID(query string) (string, error) {
	ids := make([]string, 0, len(st.Entities))
	for id := range st.Entities {
		ids = append(ids, id)
	}
	return resolveID(query, ids)
}
