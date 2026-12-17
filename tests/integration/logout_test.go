package integration

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/darkrain/auth-service/internal/cache"
)

func TestLogout_Success(t *testing.T) {
	truncateTables(t)

	login := "logout@example.com"
	password := "Password1"
	deviceUID := "device-logout"

	registerUser(t, login, password)
	verifyUser(t, login, deviceUID)
	token := loginUser(t, login, password)

	// Logout
	w := doRequest("POST", "/auth/logout", nil, token)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on logout, got %d: %s", w.Code, w.Body.String())
	}
}

func TestLogout_SessionInvalidated(t *testing.T) {
	truncateTables(t)

	login := "session-invalidate@example.com"
	password := "Password1"
	deviceUID := "device-session-invalidate"

	registerUser(t, login, password)
	verifyUser(t, login, deviceUID)
	token := loginUser(t, login, password)

	// Verify token works before logout
	w := doRequest("GET", "/auth/me", nil, token)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on /auth/me before logout, got %d: %s", w.Code, w.Body.String())
	}

	// Logout
	w = doRequest("POST", "/auth/logout", nil, token)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on logout, got %d: %s", w.Code, w.Body.String())
	}

	// Token should now be invalid
	w = doRequest("GET", "/auth/me", nil, token)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d: %s", w.Code, w.Body.String())
	}
}

func TestLogout_NoToken(t *testing.T) {
	truncateTables(t)

	w := doRequest("POST", "/auth/logout", nil, "")
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d: %s", w.Code, w.Body.String())
	}
}

func TestLogout_InvalidToken(t *testing.T) {
	truncateTables(t)

	w := doRequest("POST", "/auth/logout", nil, "not-a-real-token")
	// Logout with invalid token should still succeed (idempotent) or return error
	// Our service does UPDATE sessions SET blocked=true WHERE token=$1 — 0 rows affected but no error
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for invalid token logout (idempotent), got %d: %s", w.Code, w.Body.String())
	}
}

func TestSessionRevocationWithCachedIdentity(t *testing.T) {
	truncateTables(t)
	const login, password = "cached-session@example.com", "Password1"
	registerUser(t, login, password)
	verifyUser(t, login, "device-cached-session")
	token := loginUser(t, login, password)

	ctx := context.Background()
	var session cache.SessionData
	err := testPool.QueryRowContext(ctx, `SELECT s.id, s.user_id, u.email, u.role, u.verify_status, s.auth_type
		FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = $1`, token).
		Scan(&session.SessionID, &session.UserID, &session.Email, &session.Role, &session.VerifyStatus, &session.AuthType)
	if err != nil {
		t.Fatal(err)
	}
	if err := testCache.SetSession(ctx, token, &session, time.Minute); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = testCache.DeleteSession(ctx, token) })

	if w := doRequest("GET", "/auth/me", nil, token); w.Code != http.StatusOK {
		t.Fatalf("active session returned %d: %s", w.Code, w.Body.String())
	}
	if _, err := testPool.ExecContext(ctx, "UPDATE sessions SET blocked = true WHERE id = $1", session.SessionID); err != nil {
		t.Fatal(err)
	}
	if w := doRequest("GET", "/auth/me", nil, token); w.Code != http.StatusUnauthorized {
		t.Fatalf("revoked session returned %d: %s", w.Code, w.Body.String())
	}
}
