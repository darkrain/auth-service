package modules

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/darkrain/auth-service/internal/service"
	"github.com/gin-gonic/gin"
)

// The code screen reads a sentence, not the service's own words (05.12).
func TestLocalizedVerificationErrorHidesServiceWords(t *testing.T) {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("POST", "/auth/contact_verifications/id/1?lang=en", nil)
	for _, raw := range []string{"invalid verification code", "verification code has expired", "too many verification attempts", "verification request not found"} {
		got := localizedVerificationError(c, errors.Join(service.ErrUnauthorized, errors.New(raw))).Error()
		if strings.Contains(strings.ToLower(got), "unauthorized") || strings.Contains(got, raw) {
			t.Fatalf("%q came through as %q", raw, got)
		}
	}
	other := errors.New("something else")
	if localizedVerificationError(c, other) != other {
		t.Fatal("an unrelated error must pass unchanged")
	}
}
