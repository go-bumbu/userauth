// Package db provides a GORM-backed session.Store. One row per session in the
// user_sessions table; this package owns the model and its auto-migration, so a
// setup running the stateless cookie flavour never creates the table.
//
// Persistence only: ID generation, the deadlines and the write throttle are
// service/session's business.
package db

import (
	"errors"
	"time"

	"github.com/go-bumbu/userauth/service/session"
	"gorm.io/gorm"
)

// sessionModel stores one session per row. ID is the SHA-256 hex digest of the
// identifier the client holds — the identifier itself is never stored, so this
// table cannot be replayed as a set of live sessions.
//
// The user_id index serves listing and revoke-all; the absolute_expires_at index
// serves the janitor's scan.
type sessionModel struct {
	ID                string `gorm:"primaryKey;size:64"`
	UserID            string `gorm:"index;not null"`
	CreatedAt         time.Time
	LastSeenAt        time.Time
	IdleExpiresAt     time.Time
	AbsoluteExpiresAt time.Time `gorm:"index"`
	Renew             bool
}

func (sessionModel) TableName() string { return "user_sessions" }

// Store is a GORM-backed session.Store.
type Store struct {
	db *gorm.DB
}

var _ session.Store = (*Store)(nil)

// New creates a Store and auto-migrates the user_sessions table.
func New(db *gorm.DB) (*Store, error) {
	if db == nil {
		return nil, errors.New("session db store: db handle is required")
	}
	if err := db.AutoMigrate(&sessionModel{}); err != nil {
		return nil, err
	}
	return &Store{db: db}, nil
}

func (s *Store) Insert(rec session.Record) error {
	m := toModel(rec)
	return s.db.Create(&m).Error
}

func (s *Store) Get(id string) (session.Record, error) {
	var m sessionModel
	err := s.db.First(&m, "id = ?", id).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return session.Record{}, session.ErrSessionNotFound
		}
		return session.Record{}, err
	}
	return toRecord(m), nil
}

func (s *Store) ListByUser(userID string) ([]session.Record, error) {
	var rows []sessionModel
	if err := s.db.Where("user_id = ?", userID).
		Order("created_at ASC, id ASC").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]session.Record, 0, len(rows))
	for _, m := range rows {
		out = append(out, toRecord(m))
	}
	return out, nil
}

func (s *Store) Touch(id string, lastSeen, idleExpiresAt time.Time) error {
	res := s.db.Model(&sessionModel{}).Where("id = ?", id).
		Updates(map[string]any{
			"last_seen_at":    lastSeen,
			"idle_expires_at": idleExpiresAt,
		})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return session.ErrSessionNotFound
	}
	return nil
}

// Delete removes the record. An absent record is not an error, so two
// simultaneous logouts both succeed.
func (s *Store) Delete(id string) error {
	return s.db.Where("id = ?", id).Delete(&sessionModel{}).Error
}

// DeleteByUser removes the user's sessions except exceptID, in one statement:
// a list-then-delete loop would let a session created mid-loop survive a
// "log out everywhere".
func (s *Store) DeleteByUser(userID, exceptID string) (int, error) {
	q := s.db.Where("user_id = ?", userID)
	if exceptID != "" {
		q = q.Where("id <> ?", exceptID)
	}
	res := q.Delete(&sessionModel{})
	return int(res.RowsAffected), res.Error
}

func (s *Store) PurgeExpired(now time.Time) (int, error) {
	res := s.db.Where("idle_expires_at <= ? OR absolute_expires_at <= ?", now, now).
		Delete(&sessionModel{})
	return int(res.RowsAffected), res.Error
}

func toModel(rec session.Record) sessionModel {
	return sessionModel{
		ID:                rec.ID,
		UserID:            rec.UserID,
		CreatedAt:         rec.CreatedAt,
		LastSeenAt:        rec.LastSeenAt,
		IdleExpiresAt:     rec.IdleExpiresAt,
		AbsoluteExpiresAt: rec.AbsoluteExpiresAt,
		Renew:             rec.Renew,
	}
}

func toRecord(m sessionModel) session.Record {
	return session.Record{
		ID:                m.ID,
		UserID:            m.UserID,
		CreatedAt:         m.CreatedAt,
		LastSeenAt:        m.LastSeenAt,
		IdleExpiresAt:     m.IdleExpiresAt,
		AbsoluteExpiresAt: m.AbsoluteExpiresAt,
		Renew:             m.Renew,
	}
}
