package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// WebhookDelivery is a summary-only durable delivery record. Payloads never contain configured URLs or signing secrets.
type WebhookDelivery struct {
	ID        string
	Role      string
	Transport string
	Event     string
	Payload   []byte
	Attempt   int
	Next      time.Time
	Created   time.Time
}

// EnqueueWebhookDelivery stores a delivery without logging its payload.
func (s *Store) EnqueueWebhookDelivery(ctx context.Context, delivery WebhookDelivery) error {
	if s == nil || delivery.ID == "" || delivery.Role == "" || delivery.Transport == "" || delivery.Event == "" || len(delivery.Payload) == 0 {
		return errors.New("invalid webhook delivery")
	}
	if delivery.Created.IsZero() {
		delivery.Created = time.Now().UTC()
	}
	if delivery.Next.IsZero() {
		delivery.Next = delivery.Created
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO webhook_deliveries(id,role,transport,event,payload,attempt,next_attempt,created_at) VALUES(?,?,?,?,?,?,?,?)`, delivery.ID, delivery.Role, delivery.Transport, delivery.Event, delivery.Payload, delivery.Attempt, delivery.Next.UTC().Unix(), delivery.Created.UTC().Unix())
		return err
	})
}

// DueWebhookDeliveries returns at most limit due deliveries in stable order.
func (s *Store) DueWebhookDeliveries(ctx context.Context, now time.Time, limit int) (result []WebhookDelivery, returnErr error) {
	if s == nil || s.readDB == nil || limit < 1 || limit > 500 {
		return nil, errors.New("invalid webhook delivery query")
	}
	rows, err := s.queryContext(ctx, `SELECT id,role,transport,event,payload,attempt,next_attempt,created_at FROM webhook_deliveries WHERE next_attempt<=? ORDER BY next_attempt,created_at,id LIMIT ?`, now.UTC().Unix(), limit)
	if err != nil {
		return nil, fmt.Errorf("query due webhook deliveries: %w", err)
	}
	defer func() {
		if err := rows.Close(); err != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("close due webhook deliveries: %w", err))
		}
	}()
	for rows.Next() {
		var item WebhookDelivery
		var next, created int64
		if err := rows.Scan(&item.ID, &item.Role, &item.Transport, &item.Event, &item.Payload, &item.Attempt, &next, &created); err != nil {
			return nil, fmt.Errorf("scan webhook delivery: %w", err)
		}
		item.Next, item.Created = time.Unix(next, 0).UTC(), time.Unix(created, 0).UTC()
		result = append(result, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate webhook deliveries: %w", err)
	}
	return result, nil
}

// UpdateWebhookDelivery schedules a retry for a retained delivery.
func (s *Store) UpdateWebhookDelivery(ctx context.Context, id string, attempt int, next time.Time) error {
	if s == nil || id == "" || attempt < 1 || next.IsZero() {
		return errors.New("invalid webhook delivery retry")
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE webhook_deliveries SET attempt=?,next_attempt=? WHERE id=?`, attempt, next.UTC().Unix(), id)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err == nil && count != 1 {
			return sql.ErrNoRows
		}
		return err
	})
}

// DeleteWebhookDelivery removes a delivered or exhausted event.
func (s *Store) DeleteWebhookDelivery(ctx context.Context, id string) error {
	if s == nil || id == "" {
		return errors.New("invalid webhook delivery id")
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM webhook_deliveries WHERE id=?`, id)
		return err
	})
}
