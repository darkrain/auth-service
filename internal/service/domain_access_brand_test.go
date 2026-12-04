package service

import "testing"

// A refusal on a foreign domain names the account's own site (docs#253).
func TestBrandOfRoleNamesTheAccountsSite(t *testing.T) {
	for role, want := range map[string]string{"client": "topmember", "affiliate": "affiliate", "model": "iamfree", "agency": "iamfree", "manager": "iamfree", "admin": "iamfree"} {
		if got := brandOfRole(role); got != want {
			t.Fatalf("%s: got %s, want %s", role, got, want)
		}
	}
}
