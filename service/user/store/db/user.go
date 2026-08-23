package db

import (
	"github.com/go-bumbu/userauth"
	"github.com/go-bumbu/userauth/service/user"
	"gorm.io/gorm"
)

// Insert implements user.Store. The user row and its initial group memberships are
// written in one transaction, so an account never exists without the memberships
// it was created with.
func (s *Store) Insert(rec user.Record) error {
	return s.db.Transaction(func(tx *gorm.DB) error {
		return insert(tx, rec)
	})
}

// InsertIfEmpty implements user.Store. The emptiness check and the inserts share
// one transaction, which is what stops two concurrent callers from both seeding.
func (s *Store) InsertIfEmpty(recs []user.Record) (bool, error) {
	seeded := false
	err := s.db.Transaction(func(tx *gorm.DB) error {
		var total int64
		if err := tx.Model(&userModel{}).Count(&total).Error; err != nil {
			return err
		}
		if total > 0 {
			return nil
		}
		for _, rec := range recs {
			if err := insert(tx, rec); err != nil {
				return err
			}
		}
		seeded = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return seeded, nil
}

// insert is the shared write path; tx is the enclosing transaction.
func insert(tx *gorm.DB, rec user.Record) error {
	taken, err := loginIDTaken(tx, rec.LoginID, "")
	if err != nil {
		return err
	}
	if taken {
		return user.ErrLoginIDTaken
	}
	m := userModel{
		UUID:                 rec.ID,
		LoginID:              rec.LoginID,
		Name:                 rec.Name,
		Pw:                   rec.HashPw,
		Enabled:              rec.Enabled,
		PrimaryEmail:         rec.PrimaryEmail,
		PrimaryEmailVerified: rec.PrimaryEmailVerified,
		BackupEmail:          rec.BackupEmail,
		BackupEmailVerified:  rec.BackupEmailVerified,
	}
	if err := tx.Create(&m).Error; err != nil {
		return asLoginIDTaken(err)
	}
	return setGroups(tx, rec.ID, rec.Groups)
}

// loginIDTaken reports whether another user already holds the login ID. exceptUUID
// is the user being renamed, so re-submitting an unchanged login ID is not a
// collision with itself.
func loginIDTaken(tx *gorm.DB, loginID, exceptUUID string) (bool, error) {
	q := tx.Model(&userModel{}).Where("login_id = ?", loginID)
	if exceptUUID != "" {
		q = q.Where("uuid <> ?", exceptUUID)
	}
	var total int64
	if err := q.Count(&total).Error; err != nil {
		return false, err
	}
	return total > 0, nil
}

// Get implements user.Store.
func (s *Store) Get(id string) (user.Record, error) {
	return s.get("uuid = ?", id)
}

// GetByLogin implements user.Store.
func (s *Store) GetByLogin(loginID string) (user.Record, error) {
	return s.get("login_id = ?", loginID)
}

func (s *Store) get(query, arg string) (user.Record, error) {
	var m userModel
	if err := s.db.First(&m, query, arg).Error; err != nil {
		return user.Record{}, asNotFound(err)
	}
	groups, err := s.Groups(m.UUID)
	if err != nil {
		return user.Record{}, err
	}
	rec := toRecord(m)
	rec.Groups = groups
	return rec, nil
}

// Update implements user.Store. The row is read first so that an unknown user and
// a login-ID collision are reported as themselves rather than as a driver error,
// and so an all-nil patch can be a no-op without GORM rejecting an empty update.
func (s *Store) Update(id string, p user.Patch) error {
	return s.db.Transaction(func(tx *gorm.DB) error {
		var m userModel
		if err := tx.Where("uuid = ?", id).First(&m).Error; err != nil {
			return asNotFound(err)
		}
		if p.LoginID != nil && *p.LoginID != m.LoginID {
			taken, err := loginIDTaken(tx, *p.LoginID, id)
			if err != nil {
				return err
			}
			if taken {
				return user.ErrLoginIDTaken
			}
		}
		fields := patchFields(p)
		if len(fields) == 0 {
			return nil
		}
		if err := tx.Model(&userModel{}).Where("uuid = ?", id).Updates(fields).Error; err != nil {
			return asLoginIDTaken(err)
		}
		return nil
	})
}

// patchFields turns the non-nil patch fields into the columns to write. A patch
// that sets nothing yields an empty map, which the caller must not hand to GORM.
func patchFields(p user.Patch) map[string]interface{} {
	fields := make(map[string]interface{}, 8)
	if p.LoginID != nil {
		fields["login_id"] = *p.LoginID
	}
	if p.Name != nil {
		fields["name"] = *p.Name
	}
	if p.HashPw != nil {
		fields["pw"] = *p.HashPw
	}
	if p.Enabled != nil {
		fields["enabled"] = *p.Enabled
	}
	if p.PrimaryEmail != nil {
		fields["primary_email"] = *p.PrimaryEmail
	}
	if p.PrimaryEmailVerified != nil {
		fields["primary_email_verified"] = *p.PrimaryEmailVerified
	}
	if p.BackupEmail != nil {
		fields["backup_email"] = *p.BackupEmail
	}
	if p.BackupEmailVerified != nil {
		fields["backup_email_verified"] = *p.BackupEmailVerified
	}
	return fields
}

// Delete implements user.Store. The user row and its group memberships go in one
// transaction, so the login ID is reusable the moment it returns and no membership
// survives to be inherited by the next account with that ID.
//
// Satellite stores are not this store's business: service/user cascades into them
// after this returns.
func (s *Store) Delete(id string) error {
	return s.db.Transaction(func(tx *gorm.DB) error {
		res := tx.Where("uuid = ?", id).Delete(&userModel{})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return userauth.ErrUserNotFound
		}
		return tx.Where("user_id = ?", id).Delete(&groupModel{}).Error
	})
}

// List implements user.Store. Records carry no Groups: the service maps them to
// userauth.User, which has none, so loading them would be a query per row for a
// field nobody reads.
func (s *Store) List(limit, offset int) (user.Page, error) {
	var total int64
	if err := s.db.Model(&userModel{}).Count(&total).Error; err != nil {
		return user.Page{}, err
	}
	var rows []userModel
	q := s.db.Order("login_id ASC").Offset(offset)
	if limit > 0 {
		q = q.Limit(limit)
	}
	if err := q.Find(&rows).Error; err != nil {
		return user.Page{}, err
	}
	recs := make([]user.Record, 0, len(rows))
	for _, m := range rows {
		recs = append(recs, toRecord(m))
	}
	return user.Page{Records: recs, Total: int(total)}, nil
}

// Count implements user.Store.
func (s *Store) Count() (int64, error) {
	var total int64
	err := s.db.Model(&userModel{}).Count(&total).Error
	return total, err
}

// toRecord maps a stored row to the store contract's type.
func toRecord(m userModel) user.Record {
	return user.Record{
		ID:                   m.UUID,
		LoginID:              m.LoginID,
		Name:                 m.Name,
		HashPw:               m.Pw,
		Enabled:              m.Enabled,
		PrimaryEmail:         m.PrimaryEmail,
		PrimaryEmailVerified: m.PrimaryEmailVerified,
		BackupEmail:          m.BackupEmail,
		BackupEmailVerified:  m.BackupEmailVerified,
	}
}
