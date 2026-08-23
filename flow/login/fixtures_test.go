package login_test

import (
	"github.com/go-bumbu/userauth"
	"github.com/go-bumbu/userauth/flow/login"
	"github.com/go-bumbu/userauth/service/secondfactor"
	totpsvc "github.com/go-bumbu/userauth/service/totp"
	totpmemory "github.com/go-bumbu/userauth/service/totp/store/memory"
)

// fakeUser is one account in the login tests' in-memory fixture. ID == LoginID,
// so tests assert on a readable identity; TOTPSecret/Email2FA presence drives
// second-factor availability.
type fakeUser struct {
	Id            string
	HashPw        string
	Enabled       bool
	TOTPSecret    string
	Email2FA      string
	EmailVerified bool
}

// fakeUsers is a read-only UserGetter and SecondFactorProvider over a static
// account list — the login tests' stand-in for a user store.
type fakeUsers struct{ Users []fakeUser }

func (f *fakeUsers) GetUser(id string) (userauth.User, error) {
	for _, u := range f.Users {
		if u.Id == id {
			return userauth.User{
				ID:                   u.Id,
				LoginID:              u.Id,
				HashPw:               u.HashPw,
				Enabled:              u.Enabled,
				PrimaryEmail:         u.Email2FA,
				PrimaryEmailVerified: u.EmailVerified,
			}, nil
		}
	}
	return userauth.User{}, userauth.ErrUserNotFound
}

func (f *fakeUsers) GetUserByLogin(loginID string) (userauth.User, error) { return f.GetUser(loginID) }

func (f *fakeUsers) AvailableSecondFactors(userID string) ([]secondfactor.Kind, error) {
	for _, u := range f.Users {
		if u.Id == userID {
			var out []secondfactor.Kind
			if u.TOTPSecret != "" {
				out = append(out, secondfactor.KindTOTP)
			}
			if u.Email2FA != "" {
				out = append(out, secondfactor.KindEmail)
			}
			return out, nil
		}
	}
	return nil, nil
}

// totpFactor builds a TOTP login factor over a real service/totp memory store,
// seeding each fixture user's secret as a confirmed enrolment.
func totpFactor(users *fakeUsers) login.TOTPFactor {
	store := totpmemory.New()
	svc, err := totpsvc.NewService(store, totpsvc.Opts{Issuer: "test"})
	if err != nil {
		panic(err)
	}
	for _, u := range users.Users {
		if u.TOTPSecret != "" {
			if err := store.Set(u.Id, totpsvc.Record{Secret: u.TOTPSecret, Enabled: true}); err != nil {
				panic(err)
			}
		}
	}
	return svc
}
