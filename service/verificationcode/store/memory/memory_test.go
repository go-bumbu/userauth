package memory

import (
	"testing"
	"time"

	"github.com/go-bumbu/userauth/internal/hashutil"
	"github.com/go-bumbu/userauth/service/verificationcode"
)

func TestStoreAndConsume(t *testing.T) {
	s := New()
	hash := hashutil.HashCodeSHA256("123456")
	if err := s.StoreCode("user1", hash, time.Now().Add(15*time.Minute)); err != nil {
		t.Fatalf("StoreCode failed: %v", err)
	}
	out, err := s.ConsumeCode("user1", hash, 5)
	if err != nil {
		t.Fatalf("ConsumeCode error: %v", err)
	}
	if out != verificationcode.Consumed {
		t.Fatalf("expected Consumed, got %v", out)
	}
}

func TestConsume_OneTime(t *testing.T) {
	s := New()
	hash := hashutil.HashCodeSHA256("123456")
	_ = s.StoreCode("user1", hash, time.Now().Add(15*time.Minute))

	if out, _ := s.ConsumeCode("user1", hash, 5); out != verificationcode.Consumed {
		t.Fatal("first consume should succeed")
	}
	if out, _ := s.ConsumeCode("user1", hash, 5); out != verificationcode.NoCode {
		t.Fatalf("second consume = %v, want NoCode — code consumed", out)
	}
}

func TestConsume_Expired(t *testing.T) {
	s := New()
	hash := hashutil.HashCodeSHA256("123456")
	_ = s.StoreCode("user1", hash, time.Now().Add(-1*time.Minute))

	if out, _ := s.ConsumeCode("user1", hash, 5); out != verificationcode.NoCode {
		t.Fatalf("expired code = %v, want NoCode", out)
	}
}

func TestConsume_WrongHash(t *testing.T) {
	s := New()
	_ = s.StoreCode("user1", hashutil.HashCodeSHA256("123456"), time.Now().Add(15*time.Minute))

	if out, _ := s.ConsumeCode("user1", hashutil.HashCodeSHA256("000000"), 5); out != verificationcode.Mismatch {
		t.Fatalf("wrong hash = %v, want Mismatch", out)
	}

	// A wrong attempt must not consume the still-valid code.
	if out, _ := s.ConsumeCode("user1", hashutil.HashCodeSHA256("123456"), 5); out != verificationcode.Consumed {
		t.Fatal("correct code should still consume after a wrong attempt")
	}
}

func TestConsume_UnknownUser(t *testing.T) {
	s := New()
	if out, _ := s.ConsumeCode("nobody", hashutil.HashCodeSHA256("123456"), 5); out != verificationcode.NoCode {
		t.Fatalf("unknown user = %v, want NoCode", out)
	}
}

func TestConsume_AttemptsExhausted(t *testing.T) {
	s := New()
	hash := hashutil.HashCodeSHA256("123456")
	wrong := hashutil.HashCodeSHA256("000000")
	_ = s.StoreCode("user1", hash, time.Now().Add(15*time.Minute))

	// two mismatches with attempts left, then the exhausting guess reports
	// NoCode: the code is gone
	for i := 0; i < 2; i++ {
		if out, _ := s.ConsumeCode("user1", wrong, 3); out != verificationcode.Mismatch {
			t.Fatalf("wrong guess %d = %v, want Mismatch", i+1, out)
		}
	}
	if out, _ := s.ConsumeCode("user1", wrong, 3); out != verificationcode.NoCode {
		t.Fatalf("exhausting wrong guess = %v, want NoCode", out)
	}
	if out, _ := s.ConsumeCode("user1", hash, 3); out != verificationcode.NoCode {
		t.Fatal("correct code should be invalid after attempts are exhausted")
	}
}

func TestStoreCode_ResetsAttempts(t *testing.T) {
	s := New()
	hash := hashutil.HashCodeSHA256("123456")
	wrong := hashutil.HashCodeSHA256("000000")
	_ = s.StoreCode("user1", hash, time.Now().Add(15*time.Minute))

	_, _ = s.ConsumeCode("user1", wrong, 3)
	_, _ = s.ConsumeCode("user1", wrong, 3)

	// Re-issuing replaces the code and its attempt count.
	hash2 := hashutil.HashCodeSHA256("222222")
	_ = s.StoreCode("user1", hash2, time.Now().Add(15*time.Minute))
	_, _ = s.ConsumeCode("user1", wrong, 3)
	if out, _ := s.ConsumeCode("user1", hash2, 3); out != verificationcode.Consumed {
		t.Fatal("new code should consume — attempts reset on re-issue")
	}
}

func TestStoreCode_OverwritesPrevious(t *testing.T) {
	s := New()
	hash1 := hashutil.HashCodeSHA256("111111")
	hash2 := hashutil.HashCodeSHA256("222222")
	_ = s.StoreCode("user1", hash1, time.Now().Add(15*time.Minute))
	_ = s.StoreCode("user1", hash2, time.Now().Add(15*time.Minute))

	if out, _ := s.ConsumeCode("user1", hash1, 5); out == verificationcode.Consumed {
		t.Fatal("old code should not consume after overwrite")
	}
	if out, _ := s.ConsumeCode("user1", hash2, 5); out != verificationcode.Consumed {
		t.Fatal("new code should consume")
	}
}
