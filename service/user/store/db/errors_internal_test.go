package db

import (
	"errors"
	"fmt"
	"testing"

	"github.com/go-bumbu/userauth"
	"github.com/go-bumbu/userauth/service/user"
	"gorm.io/gorm"
)

// TestAsLoginIDTaken covers the path the pre-check normally spares us: two writers
// racing into the same login ID, where the unique index is what reports it. The
// translated error is the reliable signal; the message match is the fallback for
// consumers who did not open GORM with TranslateError.
func TestAsLoginIDTaken(t *testing.T) {
	tests := map[string]struct {
		err  error
		want error
	}{
		"nil stays nil": {nil, nil},
		"translated duplicate key": {
			fmt.Errorf("create user: %w", gorm.ErrDuplicatedKey),
			user.ErrLoginIDTaken,
		},
		"untranslated sqlite message": {
			errors.New("UNIQUE constraint failed: user_models.login_id"),
			user.ErrLoginIDTaken,
		},
		"untranslated mysql message": {
			errors.New("Error 1062: Duplicate entry 'alice' for key 'user_models.login_id'"),
			user.ErrLoginIDTaken,
		},
		"a unique violation on another column is not ours": {
			errors.New("UNIQUE constraint failed: user_models.uuid"),
			nil, // passed through unchanged
		},
		"an unrelated failure passes through": {
			errors.New("database is locked"),
			nil,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got := asLoginIDTaken(tc.err)
			if tc.want != nil {
				if !errors.Is(got, tc.want) {
					t.Fatalf("asLoginIDTaken(%v) = %v, want %v", tc.err, got, tc.want)
				}
				return
			}
			if tc.err == nil {
				if got != nil {
					t.Fatalf("asLoginIDTaken(nil) = %v, want nil", got)
				}
				return
			}
			if errors.Is(got, user.ErrLoginIDTaken) {
				t.Errorf("asLoginIDTaken(%v) claimed a login-ID collision", tc.err)
			}
			if got.Error() != tc.err.Error() {
				t.Errorf("asLoginIDTaken(%v) = %v, want it passed through", tc.err, got)
			}
		})
	}
}

func TestAsNotFound(t *testing.T) {
	if err := asNotFound(gorm.ErrRecordNotFound); !errors.Is(err, userauth.ErrUserNotFound) {
		t.Errorf("asNotFound(gorm.ErrRecordNotFound) = %v, want userauth.ErrUserNotFound", err)
	}
	other := errors.New("database is locked")
	if err := asNotFound(other); !errors.Is(err, other) {
		t.Errorf("asNotFound(%v) = %v, want it passed through", other, err)
	}
}
