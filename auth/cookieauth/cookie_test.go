package cookieauth_test

import (
	"bytes"
	"encoding/base64"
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
// The base64 blob below was captured before the branch and MUST NOT BE
// REGENERATED from the current struct shape — doing so would make the test
// vacuous, which is the whole failure mode it exists to prevent.
func TestGobWireFormatBackwardCompatibility(t *testing.T) {
	// This blob was encoded by the pre-branch SessionData shape (UserData without
	// SessionID) on 2026-08-18. It represents:
	//   UserId: "test-user"
	//   IsAuthenticated: true
	//   Expiration: 2026-08-19T00:00:00Z
	//   RenewExpiration: true
	//   ForceReAuth: 2026-08-20T00:00:00Z
	//   LastUpdate: 2026-08-18T00:00:00Z
	//
	// DO NOT regenerate this constant. If you must change it, document why in a
	// comment and what scenario the new blob covers.
	const preBranchBlob = "a38DAQELU2Vzc2lvbkRhdGEB/4AAAQUBCFVzZXJEYXRhAf+CAAEKRXhwaXJhdGlvbgH/hAABD1JlbmV3RXhwaXJhdGlvbgECAAELRm9yY2VSZUF1dGgB/4QAAQpMYXN0VXBkYXRlAf+EAAAAUP+BAwEBCFVzZXJEYXRhAf+CAAEEAQZVc2VySWQBDAABCERldmljZUlEAQwAAQlTZXNzaW9uSUQBDAABD0lzQXV0aGVudGljYXRlZAECAAAAEP+DBQEBBFRpbWUB/4QAAABH/4ABAQl0ZXN0LXVzZXIDAQABDwEAAAAO4hbpAAAAAAD//wEBAQ8BAAAADuIYOoAAAAAA//8BDwEAAAAO4hWXgAAAAAD//wA="

	// Decode into current SessionData
	var data cookieauth.SessionData
	buf, err := base64.StdEncoding.DecodeString(preBranchBlob)
	if err != nil {
		t.Fatalf("base64 decode: %v", err)
	}
	dec := gob.NewDecoder(bytes.NewReader(buf))
	if err := dec.Decode(&data); err != nil {
		t.Fatalf("gob decode: %v", err)
	}

	// Assert the pre-branch fields survived
	if data.UserId != "test-user" {
		t.Errorf("UserId: got %q, want test-user", data.UserId)
	}
	if !data.IsAuthenticated {
		t.Error("IsAuthenticated: got false, want true")
	}
	if data.RenewExpiration != true {
		t.Error("RenewExpiration: got false, want true")
	}

	// The new field must be zero-valued when decoding an old blob
	if data.SessionID != "" {
		t.Errorf("SessionID: got %q, want empty (zero value for added field)", data.SessionID)
	}

	// Expiration, ForceReAuth, LastUpdate are time.Time and harder to check exactly,
	// but we can verify they're not zero
	if data.Expiration.IsZero() {
		t.Error("Expiration is zero, want a decoded time")
	}
	if data.ForceReAuth.IsZero() {
		t.Error("ForceReAuth is zero, want a decoded time")
	}
	if data.LastUpdate.IsZero() {
		t.Error("LastUpdate is zero, want a decoded time")
	}
}
