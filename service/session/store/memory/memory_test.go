package memory

import (
	"testing"

	"github.com/go-bumbu/userauth/service/session"
	"github.com/go-bumbu/userauth/service/session/storetest"
)

func TestConformance(t *testing.T) {
	storetest.Run(t, func(t *testing.T) session.Store {
		return New()
	})
}
