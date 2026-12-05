package integration

import (
	"context"
	"net/http"
	"testing"

	"github.com/darkrain/auth-service/internal/db"
)

func TestRegister_Success_Email(t *testing.T) {
	truncateTables(t)

	w := doRequest("POST", "/auth/register", map[string]string{
		"login":    "user@example.com",
		"password": "Password1",
	}, "")

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}
	body := parseJSON(w)
	if body["message"] == nil {
		t.Errorf("expected message in response, got: %s", w.Body.String())
	}
}

func TestRegister_Success_Phone(t *testing.T) {
	truncateTables(t)

	w := doRequest("POST", "/auth/register", map[string]string{
		"login":    "+79001234567",
		"password": "Password1",
	}, "")

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}
}

func TestRegister_DuplicateEmail(t *testing.T) {
	truncateTables(t)

	token := registerUser(t, "dup@example.com", "Password1")
	verifyUser(t, "dup@example.com", "", token)

	w := doRequest("POST", "/auth/register", map[string]string{
		"login":    "dup@example.com",
		"password": "Password1",
	}, "")

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for duplicate, got %d: %s", w.Code, w.Body.String())
	}
	body := parseJSON(w)
	if body["error"] == nil {
		t.Errorf("expected error field in response")
	}
}

func TestRegister_WeakPassword_TooShort(t *testing.T) {
	truncateTables(t)

	w := doRequest("POST", "/auth/register", map[string]string{
		"login":    "short@example.com",
		"password": "a1",
	}, "")

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for short password, got %d: %s", w.Code, w.Body.String())
	}
	body := parseJSON(w)
	if body["code"] != "ERR_PASSWORD_TOO_SHORT" || body["error"] != "password must be at least 6 characters" {
		t.Fatalf("short password must have a stable code and message: %s", w.Body.String())
	}
}

func TestRegister_AllowsWeakPasswordAfterMinimumLength(t *testing.T) {
	truncateTables(t)

	w := doRequest("POST", "/auth/register", map[string]string{
		"login":    "nodigit@example.com",
		"password": "PasswordNoDigit",
	}, "")

	if w.Code != http.StatusCreated {
		t.Fatalf("expected weak password registration to succeed, got %d: %s", w.Code, w.Body.String())
	}
}

func TestRegister_EmptyLogin(t *testing.T) {
	truncateTables(t)

	w := doRequest("POST", "/auth/register", map[string]string{
		"login":    "",
		"password": "Password1",
	}, "")

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty login, got %d: %s", w.Code, w.Body.String())
	}
}

func TestRegister_EmptyPassword(t *testing.T) {
	truncateTables(t)

	w := doRequest("POST", "/auth/register", map[string]string{
		"login":    "user2@example.com",
		"password": "",
	}, "")

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty password, got %d: %s", w.Code, w.Body.String())
	}
}

func TestRegister_InvalidEmail(t *testing.T) {
	truncateTables(t)

	w := doRequest("POST", "/auth/register", map[string]string{
		"login":    "notanemail",
		"password": "Password1",
	}, "")

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid email, got %d: %s", w.Code, w.Body.String())
	}
	body := parseJSON(w)
	if body["error"] == nil {
		t.Errorf("expected error field in response")
	}
}

func TestRegister_InvalidEmailMissingAt(t *testing.T) {
	truncateTables(t)

	w := doRequest("POST", "/auth/register", map[string]string{
		"login":    "@domain.com",
		"password": "Password1",
	}, "")

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid email @domain.com, got %d: %s", w.Code, w.Body.String())
	}
}

func TestRegister_InvalidPhone_NoPlus(t *testing.T) {
	truncateTables(t)

	w := doRequest("POST", "/auth/register", map[string]string{
		"login":    "89991234567",
		"password": "Password1",
	}, "")

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid phone without +, got %d: %s", w.Code, w.Body.String())
	}
	body := parseJSON(w)
	if body["error"] == nil {
		t.Errorf("expected error field in response")
	}
}

func TestRegister_InvalidPhone_TooShort(t *testing.T) {
	truncateTables(t)

	w := doRequest("POST", "/auth/register", map[string]string{
		"login":    "+7",
		"password": "Password1",
	}, "")

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for too short phone, got %d: %s", w.Code, w.Body.String())
	}
}

func TestRegister_WithRole_Model(t *testing.T) {
	truncateTables(t)

	w := doRequest("POST", "/auth/register", map[string]interface{}{
		"login":    "rolemodel@example.com",
		"password": "Password1",
		"role":     "model",
	}, "")

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201 for role=model, got %d: %s", w.Code, w.Body.String())
	}
}

func TestRegister_WithRole_Admin_Forbidden(t *testing.T) {
	truncateTables(t)

	w := doRequest("POST", "/auth/register", map[string]interface{}{
		"login":    "adminrole@example.com",
		"password": "Password1",
		"role":     "admin",
	}, "")

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for role=admin, got %d: %s", w.Code, w.Body.String())
	}
	body := parseJSON(w)
	if code, ok := body["code"].(string); !ok || code != "ERR_ROLE_RESERVED" {
		t.Errorf("expected code ERR_ROLE_RESERVED, got: %s", w.Body.String())
	}
}

func TestRegister_WithRole_Unknown_Invalid(t *testing.T) {
	truncateTables(t)

	w := doRequest("POST", "/auth/register", map[string]interface{}{
		"login":    "unknownrole@example.com",
		"password": "Password1",
		"role":     "unknown_role",
	}, "")

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for role=unknown_role, got %d: %s", w.Code, w.Body.String())
	}
	body := parseJSON(w)
	if code, ok := body["code"].(string); !ok || code != "ERR_ROLE_INVALID" {
		t.Errorf("expected code ERR_ROLE_INVALID, got: %s", w.Body.String())
	}
}

func TestRegister_NoRole_DefaultsToFirstAllowedRole(t *testing.T) {
	truncateTables(t)

	w := doRequest("POST", "/auth/register", map[string]string{
		"login":    "norole@example.com",
		"password": "Password1",
	}, "")

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201 for empty role (default), got %d: %s", w.Code, w.Body.String())
	}
}

func TestExpiredRegistrationCleanupReleasesLogin(t *testing.T) {
	truncateTables(t)
	const login = "abandoned@example.com"
	registerUser(t, login, "Password1")

	if _, err := testPool.ExecContext(context.Background(), `
		UPDATE users SET creation_date=NOW() - INTERVAL '2 hours' WHERE email=$1`, login); err != nil {
		t.Fatal(err)
	}
	if _, err := testPool.ExecContext(context.Background(), `
		UPDATE sessions SET expire_date=NOW() - INTERVAL '1 minute' WHERE user_id=(SELECT id FROM users WHERE email=$1)`, login); err != nil {
		t.Fatal(err)
	}

	registrations, _, err := db.CleanupExpiredSessionsAndRegistrations(context.Background(), testPool, 30)
	if err != nil {
		t.Fatal(err)
	}
	if registrations != 1 {
		t.Fatalf("expected one abandoned registration to be deleted, got %d", registrations)
	}

	w := doRequest("POST", "/auth/register", map[string]string{
		"login": login, "password": "Password1",
	}, "")
	if w.Code != http.StatusCreated {
		t.Fatalf("released login must be reusable, got %d: %s", w.Code, w.Body.String())
	}
}

// docs#279: a registration whose code was never confirmed is not an account.
// Registering again with its email starts anew with a new code; the old
// attempt, its registration session and its codes are gone.
func TestRegister_UnconfirmedEmailRegistersAgain(t *testing.T) {
	truncateTables(t)
	ctx := context.Background()
	const login = "unconfirmed@example.com"
	firstToken := registerUser(t, login, "Password1")
	var firstID int64
	if err := testPool.QueryRowContext(ctx, `SELECT id FROM users WHERE email=$1`, login).Scan(&firstID); err != nil {
		t.Fatal(err)
	}

	// Right after the first code the contact is not sent another one.
	w := doRequest("POST", "/auth/register", map[string]string{"login": login, "password": "Password2"}, "")
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After while the first code is fresh, got %d: %s", w.Code, w.Body.String())
	}
	if code, _ := parseJSON(w)["code"].(string); code != "ERR_VERIFICATION_COOLDOWN" {
		t.Fatalf("expected ERR_VERIFICATION_COOLDOWN, got %s", w.Body.String())
	}

	if _, err := testPool.ExecContext(ctx, `UPDATE contact_verifications SET sent_ts = sent_ts - INTERVAL '2 minutes' WHERE user_id=$1`, firstID); err != nil {
		t.Fatal(err)
	}
	secondToken := registerUser(t, login, "Password2")
	var users, sessions int
	if err := testPool.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE email=$1`, login).Scan(&users); err != nil {
		t.Fatal(err)
	}
	if err := testPool.QueryRowContext(ctx, `SELECT count(*) FROM sessions WHERE user_id=$1`, firstID).Scan(&sessions); err != nil {
		t.Fatal(err)
	}
	if users != 1 || sessions != 0 {
		t.Fatalf("the first attempt must be gone: users=%d sessions of the first=%d", users, sessions)
	}
	// The first registration token no longer works; the new one confirms.
	stale := doRequest("PUT", "/auth/registration/contact", map[string]string{"login": "other@example.com", "device_uid": "d"}, firstToken)
	if stale.Code != http.StatusUnauthorized {
		t.Fatalf("the replaced registration token must be gone, got %d: %s", stale.Code, stale.Body.String())
	}
	verifyUser(t, login, "", secondToken)
	loginUser(t, login, "Password2")

	// A confirmed account is never replaced.
	w = doRequest("POST", "/auth/register", map[string]string{"login": login, "password": "Password3"}, "")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for a confirmed account, got %d: %s", w.Code, w.Body.String())
	}
}

// The same for a phone registration.
func TestRegister_UnconfirmedPhoneRegistersAgain(t *testing.T) {
	truncateTables(t)
	ctx := context.Background()
	const login = "+79990000077"
	registerUser(t, login, "Password1")
	if _, err := testPool.ExecContext(ctx, `UPDATE contact_verifications SET sent_ts = sent_ts - INTERVAL '2 minutes'`); err != nil {
		t.Fatal(err)
	}
	token := registerUser(t, login, "Password2")
	verifyUser(t, login, "", token)
	loginUser(t, login, "Password2")
}

// A confirmed account takes over a contact somebody left unconfirmed in a
// registration of their own.
func TestConfirmedAccountTakesContactFromPendingRegistration(t *testing.T) {
	truncateTables(t)
	ctx := context.Background()
	token := registerUser(t, "owner@example.com", "Password1")
	verifyUser(t, "owner@example.com", "", token)
	registerUser(t, "+79990000001", "Password1")

	account := loginUser(t, "owner@example.com", "Password1")
	requested := doRequest("PUT", "/auth/contact_verifications", map[string]interface{}{
		"contact_type": "phone", "recipient": "+79990000001", "device_uid": "take-over", "allow_fallback": true,
		"current_password": "Password1",
	}, account)
	if requested.Code != http.StatusOK {
		t.Fatalf("a pending registration must not hold the phone, got %d: %s", requested.Code, requested.Body.String())
	}
	requestID, _ := parseJSON(requested)["value"].(float64)
	confirmed := doRequest("POST", "/auth/contact_verifications/id/"+numberPath(requestID), map[string]string{"code": "222222"}, account)
	if confirmed.Code != http.StatusOK {
		t.Fatalf("confirmation: expected 200, got %d: %s", confirmed.Code, confirmed.Body.String())
	}
	var holders int
	if err := testPool.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE phone=$1`, "+79990000001").Scan(&holders); err != nil {
		t.Fatal(err)
	}
	if holders != 1 {
		t.Fatalf("expected the phone on the confirmed account only, got %d holders", holders)
	}
}
