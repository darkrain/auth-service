package integration

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/darkrain/auth-service/internal/middleware"
	"github.com/darkrain/auth-service/internal/service"
	"github.com/gin-gonic/gin"
)

func TestRegistrationBrandAndDomainLoginPolicy(t *testing.T) {
	truncateTables(t)
	ctx := context.Background()
	top := *testCfg
	top.RegistrationBrand = "topmember"
	top.AllowedRoles = []string{"client"}
	top.AllowedLoginRoles = []string{"client", "admin", "system"}
	top.MessageBroker.PublishMode = "disabled"
	login, password := "brand@example.invalid", "Password1"
	_, err := service.Register(ctx, testPool, nil, &top, service.RegisterRequest{Login: login, Password: password, Role: "client", DeviceUID: "brand-fixture"})
	if err != nil {
		t.Fatal(err)
	}
	var brand string
	if err := testPool.QueryRow("SELECT registration_brand FROM users WHERE email=$1", login).Scan(&brand); err != nil || brand != "topmember" {
		t.Fatalf("brand=%q err=%v", brand, err)
	}
	if _, err := testPool.Exec("UPDATE users SET verify_status='verified',email_verified=true WHERE email=$1", login); err != nil {
		t.Fatal(err)
	}
	main := top
	main.RegistrationBrand = "iamfree"
	main.AllowedRoles = []string{"model", "agency", "manager"}
	main.AllowedLoginRoles = []string{"model", "agency", "manager", "admin", "system"}
	if _, err := service.Login(ctx, testPool, &main, nil, login, password, "fixture", "127.0.0.1"); !errors.Is(err, service.ErrForbidden) {
		t.Fatalf("main accepted TopMember: %v", err)
	}
	if err := service.ConfirmPasswordReset(ctx, testPool, &main, nil, login, "123456", "fixture", password); !errors.Is(err, service.ErrForbidden) {
		t.Fatalf("main accepted TopMember password reset: %v", err)
	}
	session, err := service.Login(ctx, testPool, &top, nil, login, password, "fixture", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	// Fill the shared Redis cache through the allowed domain, then try the same
	// token on the forbidden domain. Repeat after clearing cache for the SQL path.
	for _, useCache := range []bool{true, false} {
		for _, row := range []struct {
			roles []string
			want  int
		}{{top.AllowedLoginRoles, 200}, {main.AllowedLoginRoles, 403}} {
			r := gin.New()
			cache := testCache
			if !useCache {
				cache = nil
			}
			r.GET("/auth/me", middleware.Auth(testPool, cache, row.roles), func(c *gin.Context) { c.Status(200) })
			req := httptest.NewRequest(http.MethodGet, "/auth/me", nil)
			req.Header.Set("Authorization", "Bearer "+session.Token)
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if w.Code != row.want {
				t.Fatalf("cache=%v status=%d want=%d", useCache, w.Code, row.want)
			}
		}
	}
	if err := testPool.QueryRow("SELECT registration_brand FROM users WHERE email=$1", login).Scan(&brand); err != nil || brand != "topmember" {
		t.Fatal("login changed registration brand")
	}
}

// The partner programme's instance: the role is set by the server whatever the
// request says, the account is kept under its brand, and it signs in on its
// own domain only - as the other brands' accounts cannot sign in on it.
func TestAffiliateBrandRegistrationAndDomainLoginPolicy(t *testing.T) {
	truncateTables(t)
	ctx := context.Background()
	partners := *testCfg
	partners.RegistrationBrand = "affiliate"
	partners.AllowedRoles = []string{"affiliate"}
	partners.AllowedLoginRoles = []string{"affiliate"}
	partners.MessageBroker.PublishMode = "disabled"
	password := "Password1"
	for login, asked := range map[string]string{
		"affiliate-none@example.invalid":  "",
		"affiliate-own@example.invalid":   "affiliate",
		"affiliate-model@example.invalid": "model",
		"affiliate-admin@example.invalid": "admin",
	} {
		if _, err := service.Register(ctx, testPool, nil, &partners, service.RegisterRequest{Login: login, Password: password, Role: asked, DeviceUID: "affiliate-fixture-" + asked}); err != nil {
			t.Fatalf("register with role %q: %v", asked, err)
		}
		var role, brand string
		if err := testPool.QueryRow("SELECT role, registration_brand FROM users WHERE email=$1", login).Scan(&role, &brand); err != nil {
			t.Fatal(err)
		}
		if role != "affiliate" || brand != "affiliate" {
			t.Fatalf("asked %q: role=%q brand=%q", asked, role, brand)
		}
	}
	login := "affiliate-own@example.invalid"
	if _, err := testPool.Exec("UPDATE users SET verify_status='verified',email_verified=true WHERE email=$1", login); err != nil {
		t.Fatal(err)
	}
	for _, other := range []struct {
		brand string
		roles []string
	}{{"iamfree", []string{"model", "agency", "manager"}}, {"topmember", []string{"client"}}} {
		cfg := partners
		cfg.RegistrationBrand = other.brand
		cfg.AllowedRoles = other.roles
		cfg.AllowedLoginRoles = append(append([]string{}, other.roles...), "sudo", "admin", "system")
		if _, err := service.Login(ctx, testPool, &cfg, nil, login, password, "fixture", "127.0.0.1"); !errors.Is(err, service.ErrForbidden) {
			t.Fatalf("%s accepted an affiliate: %v", other.brand, err)
		}
		// Another brand's instance does not register the role either.
		if _, err := service.Register(ctx, testPool, nil, &cfg, service.RegisterRequest{Login: other.brand + "-affiliate@example.invalid", Password: password, Role: "affiliate", DeviceUID: "affiliate-fixture-" + other.brand}); !errors.Is(err, service.ErrValidation) {
			t.Fatalf("%s registered an affiliate: %v", other.brand, err)
		}
	}
	session, err := service.Login(ctx, testPool, &partners, nil, login, password, "fixture", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		roles []string
		want  int
	}{{partners.AllowedLoginRoles, 200}, {[]string{"model", "agency", "manager", "sudo", "admin", "system"}, 403}, {[]string{"client", "sudo", "admin", "system"}, 403}} {
		r := gin.New()
		r.GET("/auth/me", middleware.Auth(testPool, nil, row.roles), func(c *gin.Context) { c.Status(200) })
		req := httptest.NewRequest(http.MethodGet, "/auth/me", nil)
		req.Header.Set("Authorization", "Bearer "+session.Token)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != row.want {
			t.Fatalf("roles=%v status=%d want=%d", row.roles, w.Code, row.want)
		}
	}
}
