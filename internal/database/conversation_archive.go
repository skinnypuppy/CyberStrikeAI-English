package database

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"cyberstrike-ai/internal/conversation"
)

const (
	ConversationArchiveActive   = conversation.Active
	ConversationArchiveArchived = conversation.Archived
	ConversationArchiveAll      = conversation.All
)

var (
	ErrConversationNotFound                   = errors.New("conversation does not exist")
	ErrConversationArchiveBusy                = errors.New("the conversation's linked task is executing or pending cleanup checks; stop it and confirm the status before archiving")
	ErrWebShellConversationArchiveUnsupported = errors.New("WebShell terminal-only sessions do not support archiving")
)

// ParseConversationArchiveFilter keeps the original database API for callers.
func ParseConversationArchiveFilter(raw string) (string, error) {
	return conversation.ParseArchiveFilter(raw)
}

func resolveConversationArchiveFilter(filters ...string) string {
	if len(filters) == 0 {
		return ConversationArchiveActive
	}
	mode, err := ParseConversationArchiveFilter(filters[0])
	if err != nil {
		return ConversationArchiveActive
	}
	return mode
}

func appendConversationArchiveFilter(where string, args []interface{}, archiveMode, alias string) (string, []interface{}) {
	col := "archived"
	if alias != "" {
		col = alias + ".archived"
	}
	switch archiveMode {
	case ConversationArchiveArchived:
		return where + fmt.Sprintf(" AND COALESCE(%s, 0) != 0", col), args
	case ConversationArchiveAll:
		return where, args
	default:
		return where + fmt.Sprintf(" AND COALESCE(%s, 0) = 0", col), args
	}
}

func parseNullableDBTime(raw sql.NullString) *time.Time {
	if !raw.Valid || strings.TrimSpace(raw.String) == "" {
		return nil
	}
	t := parseDBTime(raw.String)
	if t.IsZero() {
		return nil
	}
	return &t
}

// IsConversationArchived returns whether the conversation exists and is currently archived.
func (db *DB) IsConversationArchived(id string) (bool, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return false, ErrConversationNotFound
	}
	var archived int
	err := db.QueryRow(`SELECT COALESCE(archived, 0) FROM conversations WHERE id = ?`, id).Scan(&archived)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrConversationNotFound
	}
	if err != nil {
		return false, err
	}
	return archived != 0, nil
}

// CheckConversationAssessmentBusy blocks archiving a conversation whose linked deep
// assessment step is actively running, pausing, uncertain, or awaiting cleanup verification.
func (db *DB) CheckConversationAssessmentBusy(conversationID string) error {
	conversationID = strings.TrimSpace(conversationID)
	if db == nil || conversationID == "" {
		return nil
	}
	rows, err := db.Query(`
		SELECT d.status, d.payload, s.step_id
		FROM deep_assessment_sessions s
		JOIN deep_assessments d ON d.id = s.task_id
		WHERE s.conversation_id = ?
	`, conversationID)
	if err != nil {
		return err
	}
	defer rows.Close()

	type stepState struct {
		ID             string `json:"id"`
		Status         string `json:"status"`
		ConversationID string `json:"conversation_id"`
	}
	type taskPayload struct {
		Status   string      `json:"status"`
		Archived bool        `json:"archived"`
		Steps    []stepState `json:"steps"`
	}

	for rows.Next() {
		var dbStatus, rawPayload, stepID string
		if err := rows.Scan(&dbStatus, &rawPayload, &stepID); err != nil {
			return err
		}
		var payload taskPayload
		if json.Unmarshal([]byte(rawPayload), &payload) != nil {
			if dbStatus == "running" || dbStatus == "pausing" || dbStatus == "recovering" {
				return ErrConversationArchiveBusy
			}
			continue
		}
		for _, st := range payload.Steps {
			if st.ID != stepID && st.ConversationID != conversationID {
				continue
			}
			switch strings.ToLower(strings.TrimSpace(st.Status)) {
			case "running", "pausing", "uncertain", "cleanup_unconfirmed":
				return ErrConversationArchiveBusy
			}
		}
	}
	return rows.Err()
}

// SetConversationArchived sets or clears the archived flag on a conversation without
// mutating updated_at or deleting underlying messages, tool receipts, or Pi sessions.
func (db *DB) SetConversationArchived(id string, archived bool) (*Conversation, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, ErrConversationNotFound
	}
	if archived {
		if err := db.CheckConversationAssessmentBusy(id); err != nil {
			return nil, err
		}
	}
	tx, err := db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var wsID sql.NullString
	err = tx.QueryRow(`SELECT webshell_connection_id FROM conversations WHERE id = ?`, id).Scan(&wsID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrConversationNotFound
	}
	if err != nil {
		return nil, err
	}
	if archived && wsID.Valid && strings.TrimSpace(wsID.String) != "" {
		return nil, ErrWebShellConversationArchiveUnsupported
	}

	if archived {
		now := time.Now().UTC()
		if _, err := tx.Exec(
			`UPDATE conversations SET archived = 1, archived_at = COALESCE(archived_at, ?) WHERE id = ?`,
			now, id,
		); err != nil {
			return nil, fmt.Errorf("failed to archive conversation: %w", err)
		}
		// Detach active robot pointer so subsequent robot messages open a fresh session.
		if _, err := tx.Exec(`DELETE FROM robot_user_sessions WHERE conversation_id = ?`, id); err != nil {
			return nil, fmt.Errorf("failed to unbind the conversation: %w", err)
		}
	} else {
		if _, err := tx.Exec(
			`UPDATE conversations SET archived = 0, archived_at = NULL WHERE id = ?`,
			id,
		); err != nil {
			return nil, fmt.Errorf("failed to restore archive conversation: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return db.GetConversationLite(id)
}
