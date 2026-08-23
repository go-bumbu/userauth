package db

import "time"

// userModel is the database representation of a user (user_models table).
//
// UUID is the stable canonical identity: the service generates it at creation, it
// never changes, and it is what every other table — and the rest of the
// application: sessions, verifiers, satellite rows — keys on. LoginID is the
// mutable login identifier and is only used to find the user at login.
//
// Rows are always hard-deleted (no soft-delete column): a deleted user's login ID
// must be immediately reusable, and auth data should not linger.
type userModel struct {
	ID                   uint   `gorm:"primaryKey"`
	UUID                 string `gorm:"uniqueIndex;not null"`
	LoginID              string `gorm:"uniqueIndex;not null"`
	CreatedAt            time.Time
	UpdatedAt            time.Time
	Name                 string
	Pw                   string
	Enabled              bool
	PrimaryEmail         string
	PrimaryEmailVerified bool
	BackupEmail          string
	BackupEmailVerified  bool
}

// TableName pins the table this store has always used. It is explicit so that
// renaming the Go type never renames a consumer's table.
func (userModel) TableName() string { return "user_models" }

// groupModel stores one group membership per row (user_groups table, UserID = the
// user's canonical UUID). Group values are opaque to the library: they are
// identity facts ("who is this user"), never policy — what a membership permits is
// defined entirely by the consuming application.
//
// The column is group_name rather than "group" to keep raw SQL free of
// reserved-word quoting across dialects.
type groupModel struct {
	ID        uint   `gorm:"primaryKey"`
	UserID    string `gorm:"index:idx_user_group,unique;not null"`
	Group     string `gorm:"column:group_name;index:idx_user_group,unique;not null"`
	CreatedAt time.Time
}

func (groupModel) TableName() string { return "user_groups" }
