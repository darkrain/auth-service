package modules

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/darkrain/auth-service/internal/broker"
	"github.com/darkrain/auth-service/internal/cache"
	"github.com/darkrain/auth-service/internal/config"
	"github.com/darkrain/auth-service/internal/delivery"
	"github.com/darkrain/auth-service/internal/handler"
	"github.com/darkrain/auth-service/internal/middleware"
	"github.com/darkrain/auth-service/internal/service"
	module "github.com/darkrain/request-generator"
	"github.com/darkrain/request-generator/actions"
	"github.com/darkrain/request-generator/fields"
	"github.com/darkrain/request-generator/renderer"
	"github.com/gin-gonic/gin"
	pg "github.com/go-jet/jet/v2/postgres"
)

type contactVerificationsTable struct {
	pg.Table
	ID                                                                     pg.ColumnInteger
	CreationDate, UpdateDate                                               pg.ColumnTimestampz
	UserID                                                                 pg.ColumnInteger
	ContactType, Recipient, DeviceUID, Provider, Purpose, Status, CodeHash pg.ColumnString
	AllowFallback                                                          pg.ColumnBool
	Counter                                                                pg.ColumnInteger
	SentTS, ExpiresAt, ConfirmedAt                                         pg.ColumnTimestampz
}

func contactTable() contactVerificationsTable {
	t := contactVerificationsTable{
		ID: pg.IntegerColumn("id"), CreationDate: pg.TimestampzColumn("creation_date"), UpdateDate: pg.TimestampzColumn("update_date"),
		UserID: pg.IntegerColumn("user_id"), ContactType: pg.StringColumn("contact_type"), Recipient: pg.StringColumn("recipient"),
		DeviceUID: pg.StringColumn("device_uid"), Provider: pg.StringColumn("provider"), Purpose: pg.StringColumn("purpose"),
		Status: pg.StringColumn("status"), CodeHash: pg.StringColumn("code_hash"), AllowFallback: pg.BoolColumn("allow_fallback"),
		Counter: pg.IntegerColumn("counter"), SentTS: pg.TimestampzColumn("sent_ts"), ExpiresAt: pg.TimestampzColumn("expires_at"), ConfirmedAt: pg.TimestampzColumn("confirmed_at"),
	}
	t.Table = pg.NewTable("public", "contact_verifications", "", t.ID, t.CreationDate, t.UpdateDate, t.UserID, t.ContactType, t.Recipient, t.DeviceUID, t.Provider, t.Purpose, t.Status, t.CodeHash, t.AllowFallback, t.Counter, t.SentTS, t.ExpiresAt, t.ConfirmedAt)
	return t
}

// ContactVerificationsModule exposes the standard generator CRUD contract.
// The browser can only request a code and submit a code; recipient ownership,
// code generation and contact updates stay on the server.
func ContactVerificationsModule(pool *sql.DB, conn broker.ChannelProvider, cacheClient *cache.Client, cfg *config.Config) *module.BaseModule {
	t := contactTable()
	permissions := authenticatedRoles(cfg)
	read := []pg.Column{t.ID, t.CreationDate, t.UpdateDate, t.ContactType, t.Recipient, t.Provider, t.AllowFallback, t.Purpose, t.Status, t.Counter, t.SentTS, t.ExpiresAt, t.ConfirmedAt}
	return &module.BaseModule{Name: "contact_verifications", Label: "contact_verifications.label", Table: t, PrimaryKey: t.ID, Path: "/auth", Fields: []fields.ModuleField{
		{Column: t.ID, Title: "contact_verifications.fields.id", Type: fields.ModuleFieldTypeInt, FormType: fields.ModuleFieldFormTypeOnlyView},
		{Column: t.UserID, Title: "contact_verifications.fields.user_id", Type: fields.ModuleFieldTypeInt, FormType: fields.ModuleFieldFormTypeHidden},
		{Column: t.ContactType, Title: "contact_verifications.fields.contact_type", Type: fields.ModuleFieldTypeString, FormType: fields.ModuleFieldFormTypeSelect, Options: []fields.ModuleFieldOptions{{Value: "email", Label: "contact_verifications.options.email"}, {Value: "phone", Label: "contact_verifications.options.phone"}}, Check: []fields.CheckRules{fields.RequiredRule(t.ContactType, []fields.Scenario{fields.ScenarioAdd})}},
		{Column: t.Recipient, Title: "contact_verifications.fields.recipient", Type: fields.ModuleFieldTypeString, FormType: fields.ModuleFieldFormTypeText, Check: []fields.CheckRules{fields.RequiredRule(t.Recipient, []fields.Scenario{fields.ScenarioAdd})}},
		{Column: t.DeviceUID, Title: "contact_verifications.fields.device_uid", Type: fields.ModuleFieldTypeString, FormType: fields.ModuleFieldFormTypeHidden, Check: []fields.CheckRules{fields.RequiredRule(t.DeviceUID, []fields.Scenario{fields.ScenarioAdd})}},
		{Column: t.Provider, Title: "contact_verifications.fields.provider", Type: fields.ModuleFieldTypeString, FormType: fields.ModuleFieldFormTypeSelect},
		{Column: t.AllowFallback, Title: "contact_verifications.fields.allow_fallback", Type: fields.ModuleFieldTypeString, FormType: fields.ModuleFieldFormTypeCheckBox},
		{Column: t.Purpose, Title: "contact_verifications.fields.purpose", Type: fields.ModuleFieldTypeString, FormType: fields.ModuleFieldFormTypeOnlyView},
		{Column: t.Status, Title: "contact_verifications.fields.status", Type: fields.ModuleFieldTypeString, FormType: fields.ModuleFieldFormTypeOnlyView, Presentation: &renderer.FieldPresentation{Renderer: renderer.RendererBadge}},
		{Column: t.CodeHash, Title: "contact_verifications.fields.code", Type: fields.ModuleFieldTypeString, FormType: fields.ModuleFieldFormTypeHidden},
		{Column: t.Counter, Title: "contact_verifications.fields.counter", Type: fields.ModuleFieldTypeInt, FormType: fields.ModuleFieldFormTypeOnlyView},
		{Column: t.SentTS, Title: "contact_verifications.fields.sent_at", Type: fields.ModuleFieldTypeString, FormType: fields.ModuleFieldFormTypeOnlyView},
		{Column: t.CreationDate, Title: "contact_verifications.fields.creation_date", Type: fields.ModuleFieldTypeString, FormType: fields.ModuleFieldFormTypeOnlyView},
		{Column: t.ExpiresAt, Title: "contact_verifications.fields.expires_at", Type: fields.ModuleFieldTypeString, FormType: fields.ModuleFieldFormTypeOnlyView},
	}, Actions: []actions.ModuleAction{
		actions.ListModuleAction{Label: "contact_verifications.actions.list", Columns: read, Permission: permissions, Auth: true, Where: owned(t), Filter: []pg.Column{t.ContactType, t.Status}, Sort: []pg.Column{t.CreationDate, t.ExpiresAt}, SortDefault: t.CreationDate, SortDefaultDirection: actions.SortDESC, Size: 20, Maxsize: 100},
		actions.ViewModuleAction{Label: "contact_verifications.actions.view", Columns: read, Permission: permissions, Auth: true, By: []pg.Column{t.ID}},
		actions.AddModuleAction{Label: "contact_verifications.actions.add", Columns: []pg.Column{t.UserID, t.ContactType, t.Recipient, t.DeviceUID, t.Provider, t.AllowFallback, t.Purpose, t.Status, t.CodeHash, t.Counter, t.SentTS, t.ExpiresAt}, Permission: permissions, Auth: true, BeforeAction: requestContactVerification(pool, conn, cacheClient, cfg)},
		actions.UpdateModuleAction{Label: "contact_verifications.actions.update", Columns: []pg.Column{t.Status, t.ConfirmedAt}, Permission: permissions, Auth: true, By: []pg.Column{t.ID}, Where: owned(t), BeforeAction: confirmContactVerification(pool, conn, cacheClient, cfg)},
	}, RoleWhere: []actions.RoleWhere{{Role: actions.RoleAll, Where: owned(t)}}, Defrec: actions.DefrecModuleAction{Label: "contact_verifications.actions.defrec"}, Render: renderer.Universal{
		List:   &renderer.ListPage{ID: "contact-verifications", Title: "contact_verifications.label", Filters: &renderer.Filters{Enabled: true, Primary: []string{"contact_type", "status"}}, Pagination: &renderer.Pagination{Mode: renderer.PaginationServer}},
		Form:   &renderer.FormPage{ID: "contact-verification-form", Title: "contact_verifications.label", Layout: renderer.LayoutOneColumn, Sections: []renderer.FormSection{{ID: "contact", Fields: []string{"contact_type", "recipient", "provider", "allow_fallback"}, Block: &renderer.Block{Type: renderer.BlockPanel}}}},
		Record: &renderer.RecordPage{ID: "contact-verification", Sections: []renderer.RecordSection{{ID: "details", Renderer: renderer.RecordRendererDisplay, Components: []renderer.DisplayComponent{{ID: "fields", Type: renderer.DisplayDataList, Fields: []string{"contact_type", "recipient", "provider", "allow_fallback", "status", "expires_at"}}}}}},
	}}
}

// Confirming your own phone or e-mail is not a role's privilege - every
// account has the page that asks for it. Staff roles are not registrable, so
// they never appear in AllowedRoles: support signed in and the page answered
// 403.
func authenticatedRoles(cfg *config.Config) []actions.Role {
	staff := []string{"admin", "system", "sudo", "support"}
	roles := make([]actions.Role, 0, len(cfg.AllowedRoles)+len(staff))
	seen := map[actions.Role]struct{}{}
	for _, role := range append(append([]string(nil), cfg.AllowedRoles...), staff...) {
		value := actions.Role(role)
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		roles = append(roles, value)
	}
	return roles
}

func owned(t contactVerificationsTable) func(*gin.Context) pg.BoolExpression {
	return func(c *gin.Context) pg.BoolExpression {
		id, ok := userID(c)
		if !ok {
			return t.UserID.EQ(pg.Int(-1))
		}
		return t.UserID.EQ(pg.Int64(id))
	}
}

// errRateLimited tells the generator that the hook has already answered 429.
var errRateLimited = fmt.Errorf("too many requests")

func requestContactVerification(pool *sql.DB, conn broker.ChannelProvider, cacheClient *cache.Client, cfg *config.Config) func(*gin.Context) error {
	return func(c *gin.Context) error {
		userID, ok := userID(c)
		if !ok {
			return fmt.Errorf("authentication is required")
		}
		input, err := body(c)
		if err != nil {
			return err
		}
		fallback, _ := input["allow_fallback"].(bool)
		request := service.ContactVerificationRequest{
			UserID: userID, ContactType: inputString(input, "contact_type"), Recipient: inputString(input, "recipient"),
			DeviceUID: inputString(input, "device_uid"), Provider: inputString(input, "provider"), AllowFallback: fallback,
			Purpose: "verification", Locale: requestLocale(c, cfg, input),
		}
		// Every request sends an e-mail or a paid phone message, so it has the
		// same IP and device limits as the other routes that send codes.
		if !middleware.AllowSendCode(c, cacheClient, conn, "/auth/contact_verifications", cfg, firstNonEmpty(c.GetHeader("X-Device-ID"), request.DeviceUID)) {
			return errRateLimited
		}
		if authType, _ := c.Get("auth_type"); authType == "registration" {
			if err := restrictRegistrationContact(c, &request); err != nil {
				return err
			}
		} else {
			// A login contact of a finished account is what password reset
			// trusts. Changing or adding one needs the owner again, not only a
			// session: the current password, and the authenticator code when
			// two-factor authentication is on.
			if err := service.VerifyStepUp(c.Request.Context(), pool, cfg, userID, inputString(input, "current_password"), inputString(input, "two_factor_code")); err != nil {
				message := localizedSecurityError(c, err)
				return accountActionError(c, message, map[string]string{accountSecurityErrorField(err, "current_password"): message})
			}
		}
		prepared, err := service.PrepareContactVerification(c.Request.Context(), pool, cfg, request)
		if err != nil {
			var recipientLimit *service.RecipientLimitError
			if errors.As(err, &recipientLimit) {
				message := fmt.Sprintf(module.Translate(c, "contact_verifications.errors.recipient_limit", "Codes were already sent to %d different contacts today. Try again tomorrow."), recipientLimit.Limit)
				c.JSON(http.StatusTooManyRequests, gin.H{"error": message, "code": handler.CodeTooManyRequests, "errors": gin.H{"recipient": message}})
				return err
			}
			if retryAfter := service.ResendRetryAfter(err); retryAfter > 0 {
				c.Header("Retry-After", strconv.Itoa(retryAfter))
				message := fmt.Sprintf(module.Translate(c, "contact_verifications.errors.resend_cooldown", "A verification code was sent recently. Try again in %d seconds."), retryAfter)
				c.JSON(http.StatusTooManyRequests, gin.H{"error": message, "code": handler.CodeVerificationCooldown, "retry_after": retryAfter})
			}
			return err
		}
		if err = service.PublishContactVerification(c.Request.Context(), conn, cfg, prepared); err != nil {
			return err
		}
		input = map[string]interface{}{
			"user_id": prepared.UserID, "contact_type": prepared.ContactType, "recipient": prepared.Recipient, "device_uid": prepared.DeviceUID,
			"provider": prepared.Provider, "allow_fallback": prepared.AllowFallback, "purpose": prepared.Purpose, "status": prepared.Status,
			"code_hash": prepared.CodeHash, "counter": prepared.Counter, "sent_ts": prepared.SentAt.Format(time.RFC3339Nano), "expires_at": prepared.ExpiresAt.Format(time.RFC3339Nano),
		}
		return replaceBody(c, input)
	}
}

// restrictRegistrationContact permits a short-lived registration token to
// resend only the code for the contact used to create its account.
func restrictRegistrationContact(c *gin.Context, request *service.ContactVerificationRequest) error {
	var registered string
	switch request.ContactType {
	case "email":
		value, _ := c.Get("email")
		registered = fmt.Sprint(value)
	case "phone":
		value, _ := c.Get("phone")
		registered = fmt.Sprint(value)
	default:
		return fmt.Errorf("registration contact type is invalid")
	}
	if strings.TrimSpace(registered) == "" || !strings.EqualFold(strings.TrimSpace(registered), strings.TrimSpace(request.Recipient)) {
		return fmt.Errorf("registration token can only resend the original contact verification")
	}
	request.Purpose = delivery.PurposeRegistrationVerification
	return nil
}

func confirmContactVerification(pool *sql.DB, conn broker.ChannelProvider, cacheClient *cache.Client, cfg *config.Config) func(*gin.Context) error {
	return func(c *gin.Context) error {
		userID, ok := userID(c)
		if !ok {
			return fmt.Errorf("authentication is required")
		}
		input, err := body(c)
		if err != nil {
			return err
		}
		verificationID, err := strconv.ParseInt(c.Param("value"), 10, 64)
		if err != nil {
			return fmt.Errorf("verification request not found")
		}
		limits := cfg.RateLimit
		if !middleware.Allow(c, cacheClient, conn, "/auth/contact_verifications/confirm", limits.IP.LoginMaxAttempts, limits.IP.LoginWindowSec,
			limits.Device.LoginMaxAttempts, limits.Device.LoginWindowSec, c.GetHeader("X-Device-ID")) {
			return errRateLimited
		}
		ctx := c.Request.Context()
		change, err := service.ConfirmContactVerification(ctx, pool, cfg, userID, verificationID, inputString(input, "code"))
		if err != nil {
			return localizedVerificationError(c, err)
		}
		token := contextToken(c)
		if change.Purpose != delivery.PurposeRegistrationVerification {
			// The new contact can reset the password, so other sessions must
			// not outlive the change.
			if err := service.RevokeOtherSessions(ctx, pool, cacheClient, userID, token); err != nil {
				return err
			}
		}
		if notice, ok := service.ContactChangeNotice(userID, change); ok {
			notice.Locale = requestLocale(c, cfg, input)
			if err := service.PublishContactChangeNotice(ctx, conn, cfg, notice); err != nil {
				log.Printf("contact change notice for user %d: %v", userID, err)
			}
		}
		if token != "" && cacheClient != nil {
			_ = cacheClient.DeleteSession(ctx, token)
		}
		return replaceBody(c, map[string]interface{}{"status": "confirmed", "confirmed_at": time.Now().UTC().Format(time.RFC3339Nano)})
	}
}

// requestLocale is the language of the message a request triggers: the body's
// "locale", else the "lang" query parameter, else the Accept-Language header
// (handler.CodeLocale).
func requestLocale(c *gin.Context, cfg *config.Config, input map[string]interface{}) string {
	return handler.CodeLocale(c, cfg, inputString(input, "locale"))
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func inputString(input map[string]interface{}, key string) string {
	value, ok := input[key]
	if !ok || value == nil {
		return ""
	}
	return strings.TrimSpace(fmt.Sprint(value))
}

func userID(c *gin.Context) (int64, bool) {
	v, ok := c.Get("user_id")
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case int64:
		return n, n > 0
	case int:
		return int64(n), n > 0
	}
	return 0, false
}

func body(c *gin.Context) (map[string]interface{}, error) {
	var input map[string]interface{}
	if err := json.NewDecoder(c.Request.Body).Decode(&input); err != nil {
		return nil, err
	}
	return input, nil
}

func replaceBody(c *gin.Context, input map[string]interface{}) error {
	raw, err := json.Marshal(input)
	if err != nil {
		return err
	}
	c.Request.Body = io.NopCloser(bytes.NewReader(raw))
	c.Request.ContentLength = int64(len(raw))
	return nil
}

// localizedVerificationError says in the reader's language why the code from
// the letter did not go through: the code screen showed the service's own
// words, «unauthorized: invalid verification code» (stand walk 05.12).
func localizedVerificationError(c *gin.Context, err error) error {
	message := strings.ToLower(err.Error())
	switch {
	case strings.Contains(message, "invalid verification code"):
		return fmt.Errorf("%s", module.Translate(c, "contact_verification.errors.invalid_code", "The code is incorrect. Check the letter and enter the code again."))
	case strings.Contains(message, "has expired"):
		return fmt.Errorf("%s", module.Translate(c, "contact_verification.errors.expired", "The code has expired. Request a new one."))
	case strings.Contains(message, "too many verification attempts"):
		return fmt.Errorf("%s", module.Translate(c, "contact_verification.errors.too_many", "Too many wrong codes. Request a new one."))
	case strings.Contains(message, "verification request not found"):
		return fmt.Errorf("%s", module.Translate(c, "contact_verification.errors.not_found", "This code is no longer valid. Request a new one."))
	}
	return err
}
