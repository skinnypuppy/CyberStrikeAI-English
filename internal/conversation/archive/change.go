// Package archive coordinates ordinary conversation history changes. It does
// not read message contents or require access to projects or the ledger.
package archive

import (
	"errors"
	"fmt"
	"strings"
)

var ErrRunning = errors.New("conversation is running a task")

// IDs validates the operation before the first write and retains input order.
func IDs(raw []string, archived, summarize bool) ([]string, error) {
	if summarize && !archived {
		return nil, errors.New("ledger summarization cannot run at the same time as unarchiving")
	}
	limit := 100
	if summarize {
		limit = 20
	}
	ids := make([]string, 0, min(len(raw), limit))
	seen := make(map[string]bool, cap(ids))
	for _, value := range raw {
		id := strings.TrimSpace(value)
		if id == "" || seen[id] {
			continue
		}
		if len(ids) == limit {
			return nil, fmt.Errorf("a single batch operation supports at most %d conversations", limit)
		}
		seen[id] = true
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return nil, errors.New("select at least one conversation")
	}
	return ids, nil
}

// Changes passes the saved record back to the caller without importing the
// storage model. A restore is allowed even when the record is busy.
type Changes[T any] struct {
	Running func(string) bool
	Save    func(string, bool) (*T, error)
}

func (s Changes[T]) Set(id string, archived bool) (*T, error) {
	if archived && s.Running(id) {
		return nil, ErrRunning
	}
	return s.Save(id, archived)
}

type Failure struct {
	ID    string `json:"id"`
	Error string `json:"error"`
}

type Result struct {
	Succeeded []string  `json:"succeeded"`
	Failed    []Failure `json:"failed"`
}

// Batch checks access before inspecting status. A failed item never stops the
// remaining independent writes, and empty results serialize as arrays.
func (s Changes[T]) Batch(ids []string, archived bool, allowed func(string) bool) Result {
	result := Result{Succeeded: make([]string, 0, len(ids)), Failed: []Failure{}}
	for _, id := range ids {
		if !allowed(id) {
			result.Failed = append(result.Failed, Failure{ID: id, Error: "no permission to modify conversation"})
		} else if _, err := s.Set(id, archived); err != nil {
			result.Failed = append(result.Failed, Failure{ID: id, Error: err.Error()})
		} else {
			result.Succeeded = append(result.Succeeded, id)
		}
	}
	return result
}
