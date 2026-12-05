package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

var ErrIPBlockNotFound = errors.New("IP block not found")

type IPBlock struct {
	IP           string     `json:"ip"`
	CIDR         string     `json:"cidr,omitempty"`
	Type         string     `json:"type"`
	Reason       string     `json:"reason"`
	BlockedAt    time.Time  `json:"blocked_at"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	OffenseCount int        `json:"offense_count"`
	AutoBlocked  bool       `json:"auto_blocked"`
}

// AddTemporaryIPBlock persists or extends a flood-triggered IP block.
func (s *Store) AddTemporaryIPBlock(ctx context.Context, ip, reason string, now, expires time.Time) (IPBlock, error) {
	if s == nil || ip == "" || reason == "" || !expires.After(now) {
		return IPBlock{}, errors.New("invalid temporary IP block")
	}
	var result IPBlock
	var blockedAt, expiresAt int64
	err := s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO ip_blocks(ip,reason,blocked_at,expires_at,offense_count,auto_blocked) VALUES(?,?,?,?,1,1)
			ON CONFLICT(ip) DO UPDATE SET reason=excluded.reason,expires_at=MAX(ip_blocks.expires_at,excluded.expires_at),offense_count=ip_blocks.offense_count+1,auto_blocked=1`, ip, reason, now.UTC().Unix(), expires.UTC().Unix())
		if err != nil {
			return fmt.Errorf("save temporary IP block: %w", err)
		}
		return tx.QueryRowContext(ctx, `SELECT ip,reason,blocked_at,expires_at,offense_count,auto_blocked FROM ip_blocks WHERE ip=?`, ip).
			Scan(&result.IP, &result.Reason, &blockedAt, &expiresAt, &result.OffenseCount, &result.AutoBlocked)
	})
	if err != nil {
		return IPBlock{}, err
	}
	result.Type = "temporary"
	result.BlockedAt = time.Unix(blockedAt, 0).UTC()
	expiresAtTime := time.Unix(expiresAt, 0).UTC()
	result.ExpiresAt = &expiresAtTime
	return result, nil
}

// ActiveIPBlock returns an unexpired persisted block for one normalized IP.
func (s *Store) ActiveIPBlock(ctx context.Context, ip string, now time.Time) (IPBlock, error) {
	var result IPBlock
	var blockedAt, expiresAt int64
	err := s.queryRowContext(ctx, `SELECT ip,reason,blocked_at,expires_at,offense_count,auto_blocked FROM ip_blocks WHERE ip=? AND expires_at>?`, ip, now.UTC().Unix()).
		Scan(&result.IP, &result.Reason, &blockedAt, &expiresAt, &result.OffenseCount, &result.AutoBlocked)
	if errors.Is(err, sql.ErrNoRows) {
		return IPBlock{}, ErrIPBlockNotFound
	}
	if err != nil {
		return IPBlock{}, fmt.Errorf("read active IP block: %w", err)
	}
	result.Type = "temporary"
	result.BlockedAt = time.Unix(blockedAt, 0).UTC()
	expiresAtTime := time.Unix(expiresAt, 0).UTC()
	result.ExpiresAt = &expiresAtTime
	return result, nil
}

// ListIPBlocks returns a stable snapshot for scheduled expiry and allowlist cleanup.
func (s *Store) ListIPBlocks(ctx context.Context) ([]IPBlock, error) {
	rows, err := s.queryContext(ctx, `SELECT ip,reason,blocked_at,expires_at,offense_count,auto_blocked FROM ip_blocks ORDER BY ip`)
	if err != nil {
		return nil, fmt.Errorf("list IP blocks: %w", err)
	}
	defer func() { _ = rows.Close() }()
	blocks := make([]IPBlock, 0)
	for rows.Next() {
		var block IPBlock
		var blockedAt, expiresAt int64
		if err := rows.Scan(&block.IP, &block.Reason, &blockedAt, &expiresAt, &block.OffenseCount, &block.AutoBlocked); err != nil {
			return nil, fmt.Errorf("scan IP block: %w", err)
		}
		block.Type = "temporary"
		block.BlockedAt = time.Unix(blockedAt, 0).UTC()
		expiresAtTime := time.Unix(expiresAt, 0).UTC()
		block.ExpiresAt = &expiresAtTime
		blocks = append(blocks, block)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close IP block rows: %w", err)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate IP blocks: %w", err)
	}
	return blocks, nil
}

// DeleteIPBlocks removes the selected temporary blocks in one transaction.
func (s *Store) DeleteIPBlocks(ctx context.Context, ips []string) (int64, error) {
	if len(ips) == 0 {
		return 0, nil
	}
	var deleted int64
	err := s.Write(ctx, func(tx *sql.Tx) error {
		for _, ip := range ips {
			result, err := tx.ExecContext(ctx, `DELETE FROM ip_blocks WHERE ip=?`, ip)
			if err != nil {
				return err
			}
			count, err := result.RowsAffected()
			if err != nil {
				return err
			}
			deleted += count
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("delete temporary IP blocks: %w", err)
	}
	return deleted, nil
}
