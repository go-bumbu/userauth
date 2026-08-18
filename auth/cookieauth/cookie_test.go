package cookieauth_test

import (
	"bytes"
	"encoding/gob"
	"testing"
	"time"

	"github.com/go-bumbu/userauth/auth/cookieauth"
	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
)

func getTime(add string) time.Time {
	if add == "" {
		add = "0s"
	}
	dur, err := time.ParseDuration(add)
	if err != nil {
		panic(err)
	}
	return time.Now().Add(dur)
}

func TestProcessSessionData(t *testing.T) {
	tcs := []struct {
		name string
		in   cookieauth.SessionData
		want cookieauth.SessionData
	}{
		{
			name: "session valid",
			in: cookieauth.SessionData{
				UserData:   cookieauth.UserData{IsAuthenticated: true},
				Expiration: getTime("10m"), ForceReAuth: getTime("1m"),
			},
			want: cookieauth.SessionData{UserData: cookieauth.UserData{IsAuthenticated: true}},
		},
		{
			name: "session expired",
			in: cookieauth.SessionData{
				UserData:   cookieauth.UserData{IsAuthenticated: true},
				Expiration: getTime("-1s"),
			},
			want: cookieauth.SessionData{UserData: cookieauth.UserData{IsAuthenticated: false}},
		},
		{
			name: "session NOT expired, but hard logout",
			in: cookieauth.SessionData{
				UserData:   cookieauth.UserData{IsAuthenticated: true},
				Expiration: getTime("10m"), ForceReAuth: getTime("-1s"),
			},
			want: cookieauth.SessionData{UserData: cookieauth.UserData{IsAuthenticated: false}},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.in
			got.Verify()
			want := tc.want
			if diff := cmp.Diff(want, got, cmpopts.IgnoreFields(cookieauth.SessionData{}, "Expiration", "ForceReAuth")); diff != "" {
				t.Errorf("Content mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

// TestGobWireFormatBackwardCompatibility pins the gob encoding of SessionData
// across the addition of UserData.SessionID. This is a regression test: the
// branch added a field to a gob-encoded struct that goes into existing
// consumers' cookies, and old→new and new→old both must decode cleanly, or
// users get logged out on upgrade.
//
// The legacy types are declared locally rather than using a frozen blob, so
// their shape can be verified against `git show 0c7038e:auth/cookieauth/cookie.go`
// in one command, and the test fails if someone reorders or retypes a field.
func TestGobWireFormatBackwardCompatibility(t *testing.T) {
	// legacySessionData is the pre-branch SessionData shape, frozen at commit 0c7038e
	// (the branch point). UserData is embedded with NO SessionID field. The field sets are:
	//   UserData: UserId, DeviceID, IsAuthenticated
	//   SessionData: UserData (embedded), Expiration, RenewExpiration, ForceReAuth, LastUpdate
	//
	// Verify these against: git show 0c7038e:auth/cookieauth/cookie.go
	//
	// Adding SessionID here would make this test vacuous — it would encode and decode
	// with the same shape and pass regardless of backward compatibility, which is the
	// failure mode that actually occurred.
	//
	// Gob encodes field names in the wire format. When we encode this and decode into
	// cookieauth.SessionData, gob matches fields by name and ignores unknown fields.
	type legacySessionData struct {
		UserData struct {
			UserId          string
			DeviceID        string
			IsAuthenticated bool
		}
		Expiration      time.Time
		RenewExpiration bool
		ForceReAuth     time.Time
		LastUpdate      time.Time
	}

	t.Run("old to new", func(t *testing.T) {
		// Encode a pre-branch SessionData (no SessionID in UserData)
		old := legacySessionData{
			Expiration:      time.Date(2026, 8, 19, 0, 0, 0, 0, time.UTC),
			RenewExpiration: true,
			ForceReAuth:     time.Date(2026, 8, 20, 0, 0, 0, 0, time.UTC),
			LastUpdate:      time.Date(2026, 8, 18, 0, 0, 0, 0, time.UTC),
		}
		old.UserData.UserId = "test-user"
		old.UserData.DeviceID = ""
		old.UserData.IsAuthenticated = true

		var buf bytes.Buffer
		enc := gob.NewEncoder(&buf)
		if err := enc.Encode(&old); err != nil {
			t.Fatalf("encode legacy: %v", err)
		}

		// Decode into current SessionData
		var current cookieauth.SessionData
		dec := gob.NewDecoder(bytes.NewReader(buf.Bytes()))
		if err := dec.Decode(&current); err != nil {
			t.Fatalf("decode into current: %v", err)
		}

		// Assert pre-branch fields survived
		if current.UserId != "test-user" {
			t.Errorf("UserId: got %q, want test-user", current.UserId)
		}
		if !current.IsAuthenticated {
			t.Error("IsAuthenticated: got false, want true")
		}
		if !current.RenewExpiration {
			t.Error("RenewExpiration: got false, want true")
		}
		if !current.Expiration.Equal(old.Expiration) {
			t.Errorf("Expiration: got %v, want %v", current.Expiration, old.Expiration)
		}
		if !current.ForceReAuth.Equal(old.ForceReAuth) {
			t.Errorf("ForceReAuth: got %v, want %v", current.ForceReAuth, old.ForceReAuth)
		}
		if !current.LastUpdate.Equal(old.LastUpdate) {
			t.Errorf("LastUpdate: got %v, want %v", current.LastUpdate, old.LastUpdate)
		}

		// The new field must be zero-valued when decoding old data
		if current.SessionID != "" {
			t.Errorf("SessionID: got %q, want empty (zero value for added field)", current.SessionID)
		}
	})

	t.Run("new to old", func(t *testing.T) {
		// Encode a current SessionData (with SessionID)
		current := cookieauth.SessionData{
			UserData: cookieauth.UserData{
				UserId:          "test-user",
				DeviceID:        "device123",
				SessionID:       "session-abc-123",
				IsAuthenticated: true,
			},
			Expiration:      time.Date(2026, 8, 19, 0, 0, 0, 0, time.UTC),
			RenewExpiration: true,
			ForceReAuth:     time.Date(2026, 8, 20, 0, 0, 0, 0, time.UTC),
			LastUpdate:      time.Date(2026, 8, 18, 0, 0, 0, 0, time.UTC),
		}

		var buf bytes.Buffer
		enc := gob.NewEncoder(&buf)
		if err := enc.Encode(&current); err != nil {
			t.Fatalf("encode current: %v", err)
		}

		// Decode into legacy SessionData (rollback scenario)
		var old legacySessionData
		dec := gob.NewDecoder(bytes.NewReader(buf.Bytes()))
		if err := dec.Decode(&old); err != nil {
			t.Fatalf("decode into legacy: %v", err)
		}

		// Assert pre-branch fields survived
		if old.UserData.UserId != "test-user" {
			t.Errorf("UserId: got %q, want test-user", old.UserData.UserId)
		}
		if old.UserData.DeviceID != "device123" {
			t.Errorf("DeviceID: got %q, want device123", old.UserData.DeviceID)
		}
		if !old.UserData.IsAuthenticated {
			t.Error("IsAuthenticated: got false, want true")
		}
		if !old.RenewExpiration {
			t.Error("RenewExpiration: got false, want true")
		}
		if !old.Expiration.Equal(current.Expiration) {
			t.Errorf("Expiration: got %v, want %v", old.Expiration, current.Expiration)
		}
		if !old.ForceReAuth.Equal(current.ForceReAuth) {
			t.Errorf("ForceReAuth: got %v, want %v", old.ForceReAuth, current.ForceReAuth)
		}
		if !old.LastUpdate.Equal(current.LastUpdate) {
			t.Errorf("LastUpdate: got %v, want %v", old.LastUpdate, current.LastUpdate)
		}

		// SessionID should be silently dropped (gob ignores unknown fields)
	})
}
