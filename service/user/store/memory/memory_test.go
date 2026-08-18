package memory_test

import (
	"strconv"
	"sync"
	"testing"

	"github.com/go-bumbu/userauth/service/user"
	"github.com/go-bumbu/userauth/service/user/store/memory"
	"github.com/go-bumbu/userauth/service/user/storetest"
)

func TestConformance(t *testing.T) {
	storetest.Run(t, func(t *testing.T) user.Store {
		t.Helper()
		return memory.New()
	})
}

// TestConcurrentInsertIfEmptySeedsOnce is the store side of the bootstrap
// guarantee: two processes starting at once must not both seed an admin account.
func TestConcurrentInsertIfEmptySeedsOnce(t *testing.T) {
	s := memory.New()

	const callers = 8
	var wg sync.WaitGroup
	seeded := make([]bool, callers)
	errs := make([]error, callers)
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			suffix := strconv.Itoa(i)
			seeded[i], errs[i] = s.InsertIfEmpty([]user.Record{{
				ID:      "id-" + suffix,
				LoginID: "admin-" + suffix,
				HashPw:  "$2a$04$hash",
				Enabled: true,
			}})
		}(i)
	}
	wg.Wait()

	winners := 0
	for i, ok := range seeded {
		if errs[i] != nil {
			t.Fatalf("caller %d: %v", i, errs[i])
		}
		if ok {
			winners++
		}
	}
	if winners != 1 {
		t.Errorf("%d callers seeded the store, want exactly 1", winners)
	}
	if total, err := s.Count(); err != nil || total != 1 {
		t.Errorf("Count = (%d, %v), want (1, nil)", total, err)
	}
}
