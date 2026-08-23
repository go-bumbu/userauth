package memory

import (
	"testing"

	"github.com/go-bumbu/userauth/service/secondfactor"
)

func TestPurgeUser(t *testing.T) {
	s := New()
	if err := s.SetEnabled("u1", secondfactor.KindEmail, true); err != nil {
		t.Fatalf("SetEnabled u1 email: %v", err)
	}
	if err := s.SetEnabled("u1", secondfactor.KindSMS, true); err != nil {
		t.Fatalf("SetEnabled u1 sms: %v", err)
	}
	if err := s.SetEnabled("u2", secondfactor.KindTOTP, true); err != nil {
		t.Fatalf("SetEnabled u2 totp: %v", err)
	}

	if err := s.PurgeUser("u1"); err != nil {
		t.Fatalf("PurgeUser: %v", err)
	}

	if on, _ := s.Enabled("u1", secondfactor.KindEmail); on {
		t.Error("u1's email flag still set after purge")
	}
	if on, _ := s.Enabled("u1", secondfactor.KindSMS); on {
		t.Error("u1's sms flag still set after purge")
	}
	if on, _ := s.Enabled("u2", secondfactor.KindTOTP); !on {
		t.Error("u2's totp flag was affected by u1's purge")
	}
}
