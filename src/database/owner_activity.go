package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

type ownerTokenActivity struct {
	OwnerID string
	At      time.Time
}

func (s *Store) recordOwnerActivity(record *OwnerToken, now time.Time) bool {
	if s == nil || record == nil || record.ID == "" || record.OwnerID == "" {
		return false
	}
	now = time.Unix(now.UTC().Unix(), 0).UTC()
	s.ownerActivityMu.Lock()
	if s.ownerActivity == nil {
		s.ownerActivity = make(map[string]ownerTokenActivity)
	}
	if s.ownerLastSeen == nil {
		s.ownerLastSeen = make(map[string]time.Time)
	}
	s.ownerLastSeen[record.OwnerID] = now
	if activity, queued := s.ownerActivity[record.ID]; queued {
		record.LastUsed = &activity.At
		s.ownerActivityMu.Unlock()
		return false
	}
	if record.LastUsed == nil || !record.LastUsed.After(now.Add(-time.Minute)) {
		s.ownerActivity[record.ID] = ownerTokenActivity{OwnerID: record.OwnerID, At: now}
		record.LastUsed = &now
		s.ownerActivityMu.Unlock()
		return true
	}
	s.ownerActivityMu.Unlock()
	return false
}

// FlushOwnerActivity persists buffered token and owner activity in one transaction.
func (s *Store) FlushOwnerActivity(ctx context.Context) error {
	if s == nil || s.writeDB == nil {
		return errors.New("owner activity database is unavailable")
	}
	s.ownerActivityMu.Lock()
	tokens := make(map[string]ownerTokenActivity, len(s.ownerActivity))
	for id, activity := range s.ownerActivity {
		tokens[id] = activity
	}
	owners := make(map[string]time.Time, len(s.ownerLastSeen))
	for id, at := range s.ownerLastSeen {
		owners[id] = at
	}
	s.ownerActivityMu.Unlock()
	if len(tokens) == 0 && len(owners) == 0 {
		return nil
	}
	if err := s.Write(ctx, func(tx *sql.Tx) error {
		statement := fmt.Sprintf(`UPDATE api_tokens SET last_used_at=? WHERE %s=? AND owner_id=? AND revoked_at IS NULL AND (last_used_at IS NULL OR last_used_at<?)`, s.tokenIDColumnName())
		for id, activity := range tokens {
			if _, err := tx.ExecContext(ctx, statement, activity.At.Unix(), id, activity.OwnerID, activity.At.Add(-time.Minute).Unix()); err != nil {
				return fmt.Errorf("flush token activity: %w", err)
			}
		}
		for id, at := range owners {
			if _, err := tx.ExecContext(ctx, `UPDATE owners SET last_seen_at=? WHERE id=?`, at.Unix(), id); err != nil {
				return fmt.Errorf("flush owner activity: %w", err)
			}
		}
		return nil
	}); err != nil {
		return err
	}
	s.ownerActivityMu.Lock()
	for id, activity := range tokens {
		if current, ok := s.ownerActivity[id]; ok && current == activity {
			delete(s.ownerActivity, id)
		}
	}
	for id, at := range owners {
		if current, ok := s.ownerLastSeen[id]; ok && current.Equal(at) {
			delete(s.ownerLastSeen, id)
		}
	}
	s.ownerActivityMu.Unlock()
	return nil
}

func (s *Store) discardOwnerTokenActivity(ownerID string) {
	if s == nil || ownerID == "" {
		return
	}
	s.ownerActivityMu.Lock()
	for id, activity := range s.ownerActivity {
		if activity.OwnerID == ownerID {
			delete(s.ownerActivity, id)
		}
	}
	s.ownerActivityMu.Unlock()
}
