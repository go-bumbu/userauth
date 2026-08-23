// Package db provides a GORM-backed emailchange.Store over the
// user_pending_email_changes table, owning the model and its auto-migration.
//
// The table and its columns are the ones userstore/userdb created, unchanged: this
// package took over an existing table rather than replacing it, so moving to it
// needs no data migration.
package db

import (
	"errors"
	"time"

	"github.com/go-bumbu/userauth/flow/emailchange"
	"gorm.io/gorm"
)

// pendingEmailChangeModel stores one pending email change per user
// (user_pending_email_changes table, UserID = the user's canonical UUID).
//
// CodeHash is stored as given: the store never hashes, so the code lifecycle can
// belong to service/verificationcode without this table knowing the scheme.
type pendingEmailChangeModel struct {
	ID        uint      `gorm:"primaryKey"`
	UserID    string    `gorm:"uniqueIndex;not null"`
	NewEmail  string    `gorm:"not null"`
	CodeHash  string    `gorm:"not null"`
	ExpiresAt time.Time `gorm:"not null"`
	CreatedAt time.Time
}

func (pendingEmailChangeModel) TableName() string { return "user_pending_email_changes" }

// Store is a GORM-backed emailchange.Store.
type Store struct {
	db *gorm.DB
}

var _ emailchange.Store = (*Store)(nil)

// New creates a Store and auto-migrates the user_pending_email_changes table.
func New(gdb *gorm.DB) (*Store, error) {
	if gdb == nil {
		return nil, errors.New("emailchange: a gorm handle is required")
	}
	if err := gdb.AutoMigrate(&pendingEmailChangeModel{}); err != nil {
		return nil, err
	}
	return &Store{db: gdb}, nil
}

// Set implements emailchange.Store, replacing any previous change for the user in
// one transaction so a user never holds two.
func (s *Store) Set(p emailchange.Pending) error {
	return s.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("user_id = ?", p.UserID).Delete(&pendingEmailChangeModel{}).Error; err != nil {
			return err
		}
		return tx.Create(&pendingEmailChangeModel{
			UserID:    p.UserID,
			NewEmail:  p.NewEmail,
			CodeHash:  p.CodeHash,
			ExpiresAt: p.ExpiresAt,
		}).Error
	})
}

// Get implements emailchange.Store.
func (s *Store) Get(userID string) (emailchange.Pending, error) {
	m, err := s.live(userID)
	if err != nil {
		return emailchange.Pending{}, err
	}
	return emailchange.Pending{
		UserID:    m.UserID,
		NewEmail:  m.NewEmail,
		CodeHash:  m.CodeHash,
		ExpiresAt: m.ExpiresAt,
	}, nil
}

// Consume implements emailchange.Store.
func (s *Store) Consume(userID, codeHash string) (string, error) {
	m, err := s.live(userID)
	if err != nil {
		return "", err
	}
	if m.CodeHash != codeHash {
		// the request survives a wrong code: a typo must not cancel it
		return "", emailchange.ErrInvalidCode
	}
	if err := s.db.Delete(&m).Error; err != nil {
		return "", err
	}
	return m.NewEmail, nil
}

// PurgeUser removes the user's pending change, so a user delete can cascade here.
// It satisfies user.Purger.
func (s *Store) PurgeUser(userID string) error {
	return s.db.Where("user_id = ?", userID).Delete(&pendingEmailChangeModel{}).Error
}

// live loads the pending change if there is one and it has not expired, deleting
// it if it has: an expired row is dead weight, and the read is the only moment
// anything looks at it.
func (s *Store) live(userID string) (pendingEmailChangeModel, error) {
	var m pendingEmailChangeModel
	err := s.db.Where("user_id = ?", userID).First(&m).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return pendingEmailChangeModel{}, emailchange.ErrNoPendingChange
		}
		return pendingEmailChangeModel{}, err
	}
	if time.Now().UTC().After(m.ExpiresAt) {
		if err := s.db.Delete(&m).Error; err != nil {
			return pendingEmailChangeModel{}, err
		}
		return pendingEmailChangeModel{}, emailchange.ErrNoPendingChange
	}
	return m, nil
}
