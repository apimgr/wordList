package database

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

var ErrCaptchaChallengeNotFound = errors.New("captcha challenge not found")

// CreateCaptchaChallenge stores only the challenge identifier and answer hash.
func (s *Store) CreateCaptchaChallenge(ctx context.Context, id, answerHash string, expiresAt time.Time) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO captcha_challenges(id,answer_hash,expires_at) VALUES(?,?,?)`, id, answerHash, expiresAt.UTC().Unix())
		return err
	})
}

// ConsumeCaptchaChallenge deletes a challenge before returning its hash, so it is single-use.
func (s *Store) ConsumeCaptchaChallenge(ctx context.Context, id string, now time.Time) (string, error) {
	var answerHash string
	err := s.Write(ctx, func(tx *sql.Tx) error {
		var expiresAt int64
		if err := tx.QueryRowContext(ctx, `SELECT answer_hash,expires_at FROM captcha_challenges WHERE id=?`, id).Scan(&answerHash, &expiresAt); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrCaptchaChallengeNotFound
			}
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM captcha_challenges WHERE id=?`, id); err != nil {
			return err
		}
		if !time.Unix(expiresAt, 0).After(now) {
			return ErrCaptchaChallengeNotFound
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return answerHash, nil
}

// PurgeExpiredCaptchaChallenges removes stale single-use challenges.
func (s *Store) PurgeExpiredCaptchaChallenges(ctx context.Context, now time.Time) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM captcha_challenges WHERE expires_at<=?`, now.UTC().Unix())
		return err
	})
}
