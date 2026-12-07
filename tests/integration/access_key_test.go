package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/darkrain/auth-service/internal/config"
	"github.com/darkrain/auth-service/internal/handler"
	"github.com/darkrain/auth-service/internal/service"
	"github.com/gin-gonic/gin"
)

// The partners' registration by access key (theGHub1/docs#308): without a key
// or with one that is wrong, off, past its date or used up nobody registers,
// and all of these get the same answer; a good key is taken with the account
// and remembered; a one-time key sent twice at once lets one person in; a
// released unconfirmed registration frees its place.
func TestAffiliateAccessKeyRegistration(t *testing.T) {
	truncateTables(t)
	ctx := context.Background()
	partners := *testCfg
	partners.RegistrationBrand = "affiliate"
	partners.AllowedRoles = []string{"affiliate"}
	partners.AllowedLoginRoles = []string{"affiliate"}
	partners.RequireAccessKey = true
	partners.MessageBroker.PublishMode = "disabled"
	partners.RateLimit.Code.ResendCooldownSec = 0
	if err := partners.Validate(); err != nil {
		t.Fatal(err)
	}
	keys := map[string]int64{}
	for name, row := range map[string]string{
		"open":     `'OPEN-KEY-1', 'community', TRUE, NULL, NULL`,
		"once":     `'ONCE-KEY-1', 'individual', TRUE, 1, NULL`,
		"race":     `'RACE-KEY-1', 'individual', TRUE, 1, NULL`,
		"disabled": `'OFF-KEY-1', 'blogger', FALSE, NULL, NULL`,
		"expired":  `'OLD-KEY-1', 'direct', TRUE, NULL, now() - interval '1 minute'`,
	} {
		var id int64
		if err := testPool.QueryRow(`INSERT INTO affiliate_access_keys (name, code, kind, enabled, max_registrations, expires_at) VALUES ('` + name + `', ` + row + `) RETURNING id`).Scan(&id); err != nil {
			t.Fatal(err)
		}
		keys[name] = id
	}
	register := func(login, key string) error {
		_, err := service.Register(ctx, testPool, nil, &partners, service.RegisterRequest{Login: login, Password: "Password1", DeviceUID: "key-" + login, AccessKey: key})
		return err
	}
	keyOf := func(login string) int64 {
		var key int64
		_ = testPool.QueryRow(`SELECT reg.key_id FROM affiliate_key_registrations reg JOIN users u ON u.id = reg.user_id WHERE u.email = $1`, login).Scan(&key)
		return key
	}
	exists := func(login string) bool {
		var found bool
		_ = testPool.QueryRow(`SELECT EXISTS (SELECT 1 FROM users WHERE email = $1)`, login).Scan(&found)
		return found
	}

	if err := register("nokey@example.invalid", "  "); !errors.Is(err, service.ErrAccessKeyRequired) {
		t.Fatalf("registered without a key: %v", err)
	}
	for _, key := range []string{"NO-SUCH-KEY", "OFF-KEY-1", "OLD-KEY-1", "x", "drop table users"} {
		if err := register("bad@example.invalid", key); !errors.Is(err, service.ErrAccessKeyInvalid) {
			t.Fatalf("key %q let in: %v", key, err)
		}
	}
	if exists("nokey@example.invalid") || exists("bad@example.invalid") {
		t.Fatal("a refused registration left an account")
	}

	// Lower case and spaces are the same key.
	if err := register("open@example.invalid", " open-key-1 "); err != nil {
		t.Fatal(err)
	}
	if keyOf("open@example.invalid") != keys["open"] {
		t.Fatal("the account does not remember its key")
	}
	if err := register("once-a@example.invalid", "ONCE-KEY-1"); err != nil {
		t.Fatal(err)
	}
	if err := register("once-b@example.invalid", "ONCE-KEY-1"); !errors.Is(err, service.ErrAccessKeyInvalid) {
		t.Fatalf("a one-time key worked twice: %v", err)
	}
	// The first registration is never confirmed and is released: its place
	// on the key is free again.
	if _, err := service.ReleasePendingRegistrations(ctx, testPool, "email", "once-a@example.invalid", 0); err != nil {
		t.Fatal(err)
	}
	if err := register("once-b@example.invalid", "ONCE-KEY-1"); err != nil {
		t.Fatalf("a released registration kept its place: %v", err)
	}

	// Two registrations with one one-time key at the same moment.
	var wg sync.WaitGroup
	results := make([]error, 6)
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i] = register(fmt.Sprintf("race-%d@example.invalid", i), "RACE-KEY-1")
		}(i)
	}
	wg.Wait()
	passed := 0
	for _, err := range results {
		switch {
		case err == nil:
			passed++
		case !errors.Is(err, service.ErrAccessKeyInvalid):
			t.Fatalf("race: %v", err)
		}
	}
	var used int
	if err := testPool.QueryRow(`SELECT count(*) FROM affiliate_key_registrations WHERE key_id = $1`, keys["race"]).Scan(&used); err != nil {
		t.Fatal(err)
	}
	if passed != 1 || used != 1 {
		t.Fatalf("one-time key at once: %d passed, %d recorded", passed, used)
	}

	// A disabled key keeps the partners who came with it.
	if _, err := testPool.Exec(`UPDATE affiliate_access_keys SET enabled = FALSE WHERE id = $1`, keys["open"]); err != nil {
		t.Fatal(err)
	}
	if keyOf("open@example.invalid") != keys["open"] {
		t.Fatal("disabling a key took the partner away")
	}

	// Over HTTP: the same answer for every key that does not work, and the
	// key field is required.
	router := partnerRouter(&partners)
	for key, code := range map[string]string{"": "ERR_ACCESS_KEY_REQUIRED", "NO-SUCH-KEY": "ERR_ACCESS_KEY_INVALID", "OFF-KEY-1": "ERR_ACCESS_KEY_INVALID", "OLD-KEY-1": "ERR_ACCESS_KEY_INVALID", "ONCE-KEY-1": "ERR_ACCESS_KEY_INVALID"} {
		w := doRouterRequest(router, "POST", "/auth/register", map[string]string{"login": "http@example.invalid", "password": "Password1", "access_key": key})
		if w.Code != http.StatusBadRequest || parseJSON(w)["code"] != code {
			t.Fatalf("key %q: %d %s", key, w.Code, w.Body.String())
		}
	}

	// Another brand's instance asks for no key.
	if _, err := service.Register(ctx, testPool, nil, testCfg, service.RegisterRequest{Login: "model-nokey@example.invalid", Password: "Password1", Role: "model", DeviceUID: "model-nokey"}); err != nil {
		t.Fatalf("a brand without keys asked for one: %v", err)
	}
}

// partnerRouter serves the registration of an instance with cfg.
func partnerRouter(cfg *config.Config) *gin.Engine {
	r := gin.New()
	r.POST("/auth/register", handler.Register(testPool, nil, cfg))
	return r
}

func doRouterRequest(router *gin.Engine, method, path string, body interface{}) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}
