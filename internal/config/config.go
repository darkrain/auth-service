package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
)

type RateLimitIP struct {
	LoginMaxAttempts    int `json:"LoginMaxAttempts"`
	LoginWindowSec      int `json:"LoginWindowSec"`
	RegisterMaxAttempts int `json:"RegisterMaxAttempts"`
	RegisterWindowSec   int `json:"RegisterWindowSec"`
	SendCodeMaxAttempts int `json:"SendCodeMaxAttempts"`
	SendCodeWindowSec   int `json:"SendCodeWindowSec"`
}

type RateLimitDevice struct {
	LoginMaxAttempts    int `json:"LoginMaxAttempts"`
	LoginWindowSec      int `json:"LoginWindowSec"`
	SendCodeMaxAttempts int `json:"SendCodeMaxAttempts"`
	SendCodeWindowSec   int `json:"SendCodeWindowSec"`
	RegisterMaxAttempts int `json:"RegisterMaxAttempts"`
	RegisterWindowSec   int `json:"RegisterWindowSec"`
}

type RateLimitAccount struct {
	MaxFailedLogins int `json:"MaxFailedLogins"`
	LockDurationSec int `json:"LockDurationSec"`
}

type RateLimitCode struct {
	MaxAttempts       int `json:"MaxAttempts"`
	TTLSec            int `json:"TTLSec"`
	ResendCooldownSec int `json:"ResendCooldownSec"`
}

type RateLimit struct {
	IP      RateLimitIP      `json:"IP"`
	Device  RateLimitDevice  `json:"Device"`
	Account RateLimitAccount `json:"Account"`
	Code    RateLimitCode    `json:"Code"`
}

type TestAccount struct {
	Login string `json:"login"`
	Code  string `json:"code"`
}

type MessageBrokerConfig struct {
	Host         string                   `json:"Host"`
	User         string                   `json:"User"`
	Password     string                   `json:"Password"`
	ExchangeName string                   `json:"ExchangeName"`
	ExchangeKind string                   `json:"ExchangeKind"`
	PublishMode  string                   `json:"PublishMode"`
	RoutingKeys  MessageBrokerRoutingKeys `json:"RoutingKeys"`
}

type MessageBrokerRoutingKeys struct {
	DeliveryRequested string `json:"DeliveryRequested"`
}

type CodeDeliveryConfig struct {
	Email                   CodeDeliveryEmailConfig `json:"Email"`
	Phone                   CodeDeliveryPhoneConfig `json:"Phone"`
	PublishTestAccountCodes bool                    `json:"PublishTestAccountCodes"`
	// Locales lists the languages a request may ask its code messages in
	// ("en", "ru", ...) through the body's locale, the lang query parameter
	// or Accept-Language. Empty accepts any language tag.
	Locales []string `json:"Locales"`
}

type CodeDeliveryEmailConfig struct {
	DefaultProvider  string   `json:"DefaultProvider"`
	AllowedProviders []string `json:"AllowedProviders"`
}

type CodeDeliveryPhoneConfig struct {
	DefaultProviderChain []string `json:"DefaultProviderChain"`
	AllowedProviders     []string `json:"AllowedProviders"`
}

type Config struct {
	Host                          string              `json:"Host"`
	Port                          string              `json:"Port"`
	PasswordSalt                  string              `json:"PasswordSalt"`
	PasswordMinLength             int                 `json:"PasswordMinLength"`
	PasswordRequireDigits         bool                `json:"PasswordRequireDigits"`
	PasswordRequireSpecial        bool                `json:"PasswordRequireSpecial"`
	SystemUserEmail               string              `json:"SystemUserEmail"`
	SystemUserPassword            string              `json:"SystemUserPassword"`
	PostgreSqlHost                string              `json:"PostgreSqlHost"`
	PostgreSqlPort                string              `json:"PostgreSqlPort"`
	PostgreSqlUserName            string              `json:"PostgreSqlUserName"`
	PostgreSqlPassword            string              `json:"PostgreSqlPassword"`
	PostgreSqlDatabase            string              `json:"PostgreSqlDatabase"`
	RedisDatabaseNetwork          string              `json:"RedisDatabaseNetwork"`
	RedisDatabaseHost             string              `json:"RedisDatabaseHost"`
	RedisDatabasePort             string              `json:"RedisDatabasePort"`
	RedisPassword                 string              `json:"RedisPassword"`
	MessageBroker                 MessageBrokerConfig `json:"MessageBroker"`
	CodeDelivery                  CodeDeliveryConfig  `json:"CodeDelivery"`
	RateLimit                     RateLimit           `json:"RateLimit"`
	SessionTTLDays                int                 `json:"SessionTTLDays"`
	RegistrationTokenTTLMin       int                 `json:"RegistrationTokenTTLMin"`
	TwoFactorEnabled              bool                `json:"TwoFactorEnabled"`
	TwoFactorIssuer               string              `json:"TwoFactorIssuer"`
	TwoFactorEncryptionKey        string              `json:"TwoFactorEncryptionKey"`
	PasswordResetCodeTTLMin       int                 `json:"PasswordResetCodeTTLMin"`
	PasswordResetRateLimitPerHour int                 `json:"PasswordResetRateLimitPerHour"`
	TrustedProxies                []string            `json:"TrustedProxies"`
	AllowedOrigins                []string            `json:"AllowedOrigins"`
	PostgreSQLSSLMode             string              `json:"PostgreSQLSSLMode"`
	SwaggerEnabled                bool                `json:"SwaggerEnabled"`
	TestAccounts                  []TestAccount       `json:"TestAccounts"`
	AllowedRoles                  []string            `json:"AllowedRoles"`
	AllowedLoginRoles             []string            `json:"AllowedLoginRoles"`
	RegistrationBrand             string              `json:"RegistrationBrand"`
	// RequireAccessKey closes registration to visitors without a working
	// access key of the partner programme (theGHub1/docs#308). It is the
	// affiliate brand's alone: brand_runtime.configure_auth sets it for
	// auth-affiliate and nobody else.
	RequireAccessKey bool `json:"RequireAccessKey"`
}

func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("config: open %q: %w", path, err)
	}
	defer f.Close()

	var cfg Config
	if err := json.NewDecoder(f).Decode(&cfg); err != nil {
		return nil, fmt.Errorf("config: decode %q: %w", path, err)
	}

	// Default PostgreSQLSSLMode to "disable" if not set.
	if cfg.PostgreSQLSSLMode == "" {
		cfg.PostgreSQLSSLMode = "disable"
	}

	// Default PasswordResetCodeTTLMin
	if cfg.PasswordResetCodeTTLMin == 0 {
		cfg.PasswordResetCodeTTLMin = 15
	}

	// Default PasswordResetRateLimitPerHour
	if cfg.PasswordResetRateLimitPerHour == 0 {
		cfg.PasswordResetRateLimitPerHour = 3
	}
	if cfg.RateLimit.Code.ResendCooldownSec == 0 {
		cfg.RateLimit.Code.ResendCooldownSec = 60
	}
	if cfg.TwoFactorIssuer == "" {
		cfg.TwoFactorIssuer = "Auth Service"
	}
	cfg.setMessageDefaults()

	return &cfg, nil
}

func (c *Config) setMessageDefaults() {
	if c.MessageBroker.Host == "" {
		c.MessageBroker.Host = "127.0.0.1:5672"
	}
	if c.MessageBroker.User == "" {
		c.MessageBroker.User = "guest"
	}
	if c.MessageBroker.ExchangeName == "" {
		c.MessageBroker.ExchangeName = "messages.events"
	}
	if c.MessageBroker.ExchangeKind == "" {
		c.MessageBroker.ExchangeKind = "topic"
	}
	if c.MessageBroker.PublishMode == "" {
		c.MessageBroker.PublishMode = "required"
	}
	if c.MessageBroker.RoutingKeys.DeliveryRequested == "" {
		c.MessageBroker.RoutingKeys.DeliveryRequested = "message.delivery.requested"
	}
	if c.CodeDelivery.Email.DefaultProvider == "" {
		c.CodeDelivery.Email.DefaultProvider = "email"
	}
	if len(c.CodeDelivery.Email.AllowedProviders) == 0 {
		c.CodeDelivery.Email.AllowedProviders = []string{c.CodeDelivery.Email.DefaultProvider}
	}
	if len(c.CodeDelivery.Phone.DefaultProviderChain) == 0 {
		c.CodeDelivery.Phone.DefaultProviderChain = []string{"telegram", "whatsapp", "sms"}
	}
	if len(c.CodeDelivery.Phone.AllowedProviders) == 0 {
		c.CodeDelivery.Phone.AllowedProviders = append([]string(nil), c.CodeDelivery.Phone.DefaultProviderChain...)
	}
}

// Validate checks that critical config fields are present.
func (c *Config) Validate() error {
	if c.RegistrationBrand != "" && !IsRegistrationBrand(c.RegistrationBrand) {
		return fmt.Errorf("config: unknown RegistrationBrand")
	}
	// The affiliate brand registers one role, set by the server: an instance
	// that cannot register it would refuse every registration on its domain.
	if role := c.RegistrationRole(); role != "" && len(c.AllowedRoles) > 0 && !c.IsValidRole(role) {
		return fmt.Errorf("config: AllowedRoles must contain %q for RegistrationBrand %q", role, c.RegistrationBrand)
	}
	// Keys are the partner programme's: on another brand the flag would
	// close the platform's own registration.
	if c.RequireAccessKey && c.RegistrationBrand != BrandAffiliate {
		return fmt.Errorf("config: RequireAccessKey is for RegistrationBrand %q only", BrandAffiliate)
	}
	for _, role := range c.AllowedLoginRoles {
		if strings.TrimSpace(role) == "" {
			return fmt.Errorf("config: invalid AllowedLoginRoles entry")
		}
	}
	if c.PasswordSalt == "" {
		return errors.New("config: PasswordSalt must not be empty")
	}
	if c.PostgreSqlHost == "" || c.PostgreSqlDatabase == "" {
		return errors.New("config: DB host and name must not be empty")
	}
	// Warn about zero rate limit values (don't fatal)
	if c.RateLimit.IP.LoginMaxAttempts == 0 {
		log.Printf("WARNING: config: RateLimit.IP.LoginMaxAttempts is 0 (rate limiting disabled)")
	}
	if c.RateLimit.IP.RegisterMaxAttempts == 0 {
		log.Printf("WARNING: config: RateLimit.IP.RegisterMaxAttempts is 0 (rate limiting disabled)")
	}
	if c.RateLimit.IP.SendCodeMaxAttempts == 0 {
		log.Printf("WARNING: config: RateLimit.IP.SendCodeMaxAttempts is 0 (rate limiting disabled)")
	}
	if c.RateLimit.Account.MaxFailedLogins == 0 {
		log.Printf("WARNING: config: RateLimit.Account.MaxFailedLogins is 0 (account lockout disabled)")
	}
	if len(c.TestAccounts) > 0 {
		log.Printf("WARNING: TestAccounts is non-empty (%d accounts configured) — ensure this is not a production deployment", len(c.TestAccounts))
	}
	for i, ta := range c.TestAccounts {
		if ta.Login == "" {
			return fmt.Errorf("config: TestAccounts[%d].login must not be empty", i)
		}
		if ta.Code == "" {
			return fmt.Errorf("config: TestAccounts[%d].code must not be empty", i)
		}
	}
	if c.PasswordResetCodeTTLMin <= 0 {
		return errors.New("config: PasswordResetCodeTTLMin must be greater than 0")
	}
	if c.PasswordResetRateLimitPerHour <= 0 {
		return errors.New("config: PasswordResetRateLimitPerHour must be greater than 0")
	}
	if c.TwoFactorEnabled && c.TwoFactorEncryptionKey == "" {
		return errors.New("config: TwoFactorEncryptionKey must not be empty when TwoFactorEnabled is enabled")
	}
	if c.MessageBroker.Host == "" || c.MessageBroker.ExchangeName == "" || c.MessageBroker.ExchangeKind == "" || c.MessageBroker.RoutingKeys.DeliveryRequested == "" {
		return errors.New("config: MessageBroker configuration is incomplete")
	}
	switch c.MessageBroker.PublishMode {
	case "required", "best_effort", "disabled":
	default:
		return errors.New("config: MessageBroker.PublishMode must be required, best_effort, or disabled")
	}
	if len(c.CodeDelivery.Email.AllowedProviders) == 0 || len(c.CodeDelivery.Phone.AllowedProviders) == 0 || len(c.CodeDelivery.Phone.DefaultProviderChain) == 0 {
		return errors.New("config: CodeDelivery provider configuration is incomplete")
	}

	for _, role := range c.AllowedRoles {
		if IsStaffRole(role) {
			return fmt.Errorf("config: AllowedRoles must not contain reserved role %q", role)
		}
	}
	return nil
}

// BrandAffiliate is the partner programme's brand: its domain registers
// affiliates only, and the role is not the visitor's to choose.
const (
	BrandAffiliate = "affiliate"
	RoleAffiliate  = "affiliate"
)

// registrationBrands are the brands an instance may register accounts for.
// The database keeps the same list in users.registration_brand.
var registrationBrands = map[string]struct{}{"iamfree": {}, "topmember": {}, BrandAffiliate: {}}

// IsRegistrationBrand reports whether brand is one the platform knows.
func IsRegistrationBrand(brand string) bool {
	_, ok := registrationBrands[brand]
	return ok
}

// RegistrationRole is the role this instance gives every new account whatever
// the request says, or "" when the visitor chooses among AllowedRoles.
func (c *Config) RegistrationRole() string {
	if c.RegistrationBrand == BrandAffiliate {
		return RoleAffiliate
	}
	return ""
}

// staffRoles are assigned by an administrator, never chosen at registration.
// The API treats support as staff (it sees every support ticket), so a stand
// template that lists it in AllowedRoles lets anyone register as staff.
var staffRoles = map[string]struct{}{"admin": {}, "system": {}, "sudo": {}, "support": {}, "staff": {}}

// IsStaffRole reports whether role is a staff role that registration must never grant.
func IsStaffRole(role string) bool {
	_, ok := staffRoles[strings.ToLower(strings.TrimSpace(role))]
	return ok
}

func (c *Config) CodeProviderChain(recipientType string) []string {
	if recipientType == "email" {
		return []string{c.CodeDelivery.Email.DefaultProvider}
	}
	return append([]string(nil), c.CodeDelivery.Phone.DefaultProviderChain...)
}

func (c *Config) IsAllowedCodeProvider(recipientType, provider string) bool {
	if provider == "" {
		return true
	}
	allowed := c.CodeDelivery.Phone.AllowedProviders
	if recipientType == "email" {
		allowed = c.CodeDelivery.Email.AllowedProviders
	}
	for _, item := range allowed {
		if item == provider {
			return true
		}
	}
	return false
}

// IsValidRole returns true if the given role is a built-in reserved role (admin, system)
// or is listed in AllowedRoles.
func (c *Config) IsValidRole(role string) bool {
	if role == "admin" || role == "system" {
		return true
	}
	for _, r := range c.AllowedRoles {
		if r == role {
			return true
		}
	}
	return false
}
