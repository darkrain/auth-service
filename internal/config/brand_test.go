package config

import "testing"

func TestLoginPolicyAllowsExistingNonRegistrationRoles(t *testing.T) {
	cfg := &Config{PasswordSalt: "fixture", PostgreSqlHost: "localhost", PostgreSqlDatabase: "fixture", RegistrationBrand: "iamfree", AllowedRoles: []string{"model"}, AllowedLoginRoles: []string{"model", "sudo", "admin", "system"}}
	cfg.PasswordResetCodeTTLMin = 5
	cfg.PasswordResetRateLimitPerHour = 5
	cfg.setMessageDefaults()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.IsValidRole("sudo") {
		t.Fatal("login policy must not enable sudo registration")
	}
	cfg.AllowedLoginRoles = []string{" "}
	if cfg.Validate() == nil {
		t.Fatal("accepted blank login role")
	}
}

func brandFixture(brand string, allowed, login []string) *Config {
	cfg := &Config{PasswordSalt: "fixture", PostgreSqlHost: "localhost", PostgreSqlDatabase: "fixture", RegistrationBrand: brand, AllowedRoles: allowed, AllowedLoginRoles: login}
	cfg.PasswordResetCodeTTLMin = 5
	cfg.PasswordResetRateLimitPerHour = 5
	cfg.setMessageDefaults()
	return cfg
}

func TestRegistrationBrandsAreAClosedList(t *testing.T) {
	for _, brand := range []string{"", "iamfree", "topmember", "affiliate"} {
		allowed := []string{"model"}
		if brand == "affiliate" {
			allowed = []string{"affiliate"}
		}
		if err := brandFixture(brand, allowed, nil).Validate(); err != nil {
			t.Fatalf("brand %q refused: %v", brand, err)
		}
	}
	for _, brand := range []string{"partners", "Affiliate", "iamfree "} {
		if brandFixture(brand, []string{"model"}, nil).Validate() == nil {
			t.Fatalf("unknown brand %q accepted", brand)
		}
	}
}

// The affiliate instance registers one role and lets nobody else in: the
// role is the server's, and an instance configured without it cannot start.
func TestAffiliateBrandRegistersOnlyItsRole(t *testing.T) {
	cfg := brandFixture("affiliate", []string{"affiliate"}, []string{"affiliate"})
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := cfg.RegistrationRole(); got != "affiliate" {
		t.Fatalf("registration role = %q", got)
	}
	if !cfg.IsValidRole("affiliate") || cfg.IsValidRole("client") || cfg.IsValidRole("model") {
		t.Fatal("the affiliate instance must register the affiliate role only")
	}
	if IsStaffRole("affiliate") {
		t.Fatal("affiliate is a public role")
	}
	if brandFixture("affiliate", []string{"client"}, nil).Validate() == nil {
		t.Fatal("an affiliate instance that cannot register affiliates passed validation")
	}
	for _, brand := range []string{"", "iamfree", "topmember"} {
		if role := brandFixture(brand, []string{"model"}, nil).RegistrationRole(); role != "" {
			t.Fatalf("brand %q forces role %q", brand, role)
		}
	}
}

// Access keys close the partners' registration only (theGHub1/docs#308): the
// flag on another brand would close the platform's own, so it cannot start.
func TestRequireAccessKeyIsTheAffiliateBrandsAlone(t *testing.T) {
	cfg := brandFixture("affiliate", []string{"affiliate"}, []string{"affiliate"})
	cfg.RequireAccessKey = true
	if err := cfg.Validate(); err != nil {
		t.Fatalf("affiliate brand with keys refused: %v", err)
	}
	for _, brand := range []string{"", "iamfree", "topmember"} {
		cfg := brandFixture(brand, []string{"model"}, nil)
		cfg.RequireAccessKey = true
		if cfg.Validate() == nil {
			t.Fatalf("brand %q accepted RequireAccessKey", brand)
		}
	}
}
