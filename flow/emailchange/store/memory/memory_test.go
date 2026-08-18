package memory_test

import (
	"errors"
	"testing"
	"time"

	"github.com/go-bumbu/userauth/flow/emailchange"
	"github.com/go-bumbu/userauth/flow/emailchange/store/memory"
	"github.com/go-bumbu/userauth/flow/emailchange/storetest"
)

func TestConformance(t *testing.T) {
	storetest.Run(t, func(t *testing.T) emailchange.Store {
		t.Helper()
		return memory.New()
	})
}

func TestPurgeUser(t *testing.T) {
	s := memory.New()
	for _, userID := range []string{"user1", "user2"} {
		if err := s.Set(emailchange.Pending{
			UserID:    userID,
			NewEmail:  userID + "@example.com",
			CodeHash:  "hash",
			ExpiresAt: time.Now().UTC().Add(time.Minute),
		}); err != nil {
			t.Fatalf("Set %s: %v", userID, err)
		}
	}

	if err := s.PurgeUser("user1"); err != nil {
		t.Fatalf("PurgeUser: %v", err)
	}
	if _, err := s.Get("user1"); !errors.Is(err, emailchange.ErrNoPendingChange) {
		t.Errorf("Get after PurgeUser: err = %v, want emailchange.ErrNoPendingChange", err)
	}
	if _, err := s.Get("user2"); err != nil {
		t.Errorf("PurgeUser removed another user's change: %v", err)
	}
	// a cascade runs for users that may have nothing here
	if err := s.PurgeUser("nobody"); err != nil {
		t.Errorf("PurgeUser for a user with no pending change: %v", err)
	}
}
