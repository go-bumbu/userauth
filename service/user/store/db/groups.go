package db

import (
	"github.com/go-bumbu/userauth"
	"gorm.io/gorm"
)

// Groups implements user.Store. A user with no memberships — including an unknown
// user — yields an empty slice, not an error: absence of group data is a valid
// state, and callers have already resolved the user by the time they ask.
func (s *Store) Groups(id string) ([]string, error) {
	groups := []string{}
	err := s.db.Model(&groupModel{}).Where("user_id = ?", id).
		Order("group_name ASC").Pluck("group_name", &groups).Error
	return groups, err
}

// SetGroups implements user.Store: it replaces every membership in one
// transaction, and an empty slice removes them all. The user must exist — writing
// memberships for an ID nobody holds would leave rows no delete can ever reach,
// since the cascade is driven by deleting a user.
func (s *Store) SetGroups(id string, groups []string) error {
	return s.db.Transaction(func(tx *gorm.DB) error {
		var total int64
		if err := tx.Model(&userModel{}).Where("uuid = ?", id).Count(&total).Error; err != nil {
			return err
		}
		if total == 0 {
			return userauth.ErrUserNotFound
		}
		return setGroups(tx, id, groups)
	})
}

// setGroups is the shared write path; tx is the enclosing transaction. The input
// is already deduplicated and sorted by the service.
func setGroups(tx *gorm.DB, userID string, groups []string) error {
	if err := tx.Where("user_id = ?", userID).Delete(&groupModel{}).Error; err != nil {
		return err
	}
	for _, g := range groups {
		if err := tx.Create(&groupModel{UserID: userID, Group: g}).Error; err != nil {
			return err
		}
	}
	return nil
}
