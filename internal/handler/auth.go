package handler

import (
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"database/sql"
	"github.com/darkrain/auth-service/internal/broker"
	"github.com/darkrain/auth-service/internal/cache"
	"github.com/darkrain/auth-service/internal/config"
	"github.com/darkrain/auth-service/internal/service"
	"github.com/gin-gonic/gin"
)

type loginRequest struct {
	Login     string `json:"login" example:"user@example.com"`
	Password  string `json:"password" example:"Secret123!"`
	DeviceUID string `json:"device_uid" example:"device-uuid-1234"`
}

type loginResponse struct {
	Token      string `json:"token" example:"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."`
	ExpireDate string `json:"expire_date" example:"2025-01-01T00:00:00Z"`
}

type login2FAResponse struct {
	Message        string `json:"message" example:"Enter the code from your authenticator app."`
	Requires2FA    bool   `json:"requires_2fa" example:"true"`
	ChallengeToken string `json:"challenge_token" example:"short-lived-login-challenge"`
}

type registerRequest struct {
	Login         string `json:"login" example:"user@example.com"`
	Password      string `json:"password" example:"Secret123!"`
	Role          string `json:"role" example:"model"`
	DeviceUID     string `json:"device_uid" example:"device-uuid-1234"`
	Provider      string `json:"provider,omitempty" example:"telegram"`
	AllowFallback bool   `json:"allow_fallback"`
	// Locale is the language of the verification code message; without it
	// the lang query parameter, then the Accept-Language header decides.
	Locale string `json:"locale,omitempty" example:"ru"`
	// AccessKey is the partner programme's registration key; required where
	// the instance has RequireAccessKey (theGHub1/docs#308).
	AccessKey string `json:"access_key,omitempty" example:"PARTNER-7K2M9QX4"`
}

type messageResponse struct {
	Message string `json:"message" example:"Operation successful"`
}

type registerResponse struct {
	Message           string `json:"message" example:"Registration successful. Please verify your email/phone."`
	RegistrationToken string `json:"registration_token" example:"a3f2c1...hex64"`
	ExpiresIn         int    `json:"expires_in" example:"1800"`
	VerificationID    int64  `json:"verification_id" example:"42"`
	ResendAfterSec    int    `json:"resend_after_sec" example:"60"`
}

type errorResponse struct {
	Error string `json:"error" example:"error description"`
	Code  string `json:"code" example:"ERR_INVALID_REQUEST"`
}

// Login handles POST /auth/login
//
//	@Summary		Login with email/phone and password
//	@Description	Authenticates a user by login (email or phone) and password. Returns an opaque session token on success, or 202 if TOTP verification is required.
//	@Tags			auth
//	@Accept			json
//	@Produce		json
//	@Param			request	body		loginRequest	true	"Login credentials"
//	@Success		200		{object}	loginResponse
//	@Success		202		{object}	login2FAResponse
//	@Failure		400		{object}	errorResponse
//	@Failure		401		{object}	errorResponse
//	@Failure		403		{object}	errorResponse
//	@Failure		404		{object}	errorResponse
//	@Failure		429		{object}	errorResponse
//	@Failure		500		{object}	errorResponse
//	@Router			/auth/login [post]
func Login(pool *sql.DB, _ broker.ChannelProvider, cfg *config.Config, cacheClient *cache.Client) gin.HandlerFunc {
	return func(c *gin.Context) {
		var req loginRequest
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, errResp(CodeInvalidRequest, "invalid request body"))
			return
		}

		// Determine client IP
		// The caller cannot be allowed to name its own address here: the value
		// keys lockout counters and lands in the security log. ClientIP trusts a
		// forwarded header only from a proxy SetTrustedProxies names.
		ip := c.ClientIP()
		if ip == "" {
			ip = c.Request.RemoteAddr
		}

		result, err := service.Login(c.Request.Context(), pool, cfg, cacheClient, req.Login, req.Password, req.DeviceUID, ip)
		if err != nil {
			switch {
			case errors.Is(err, service.ErrAccountLocked):
				c.JSON(http.StatusTooManyRequests, errResp(CodeAccountLocked, "Account temporarily locked due to too many failed attempts"))
			case errors.Is(err, service.ErrValidation):
				c.JSON(http.StatusBadRequest, errResp(CodeInvalidRequest, err.Error()))
			case errors.Is(err, service.ErrNotFound):
				c.JSON(http.StatusNotFound, errResp(CodeUserNotFound, "user not found"))
			case errors.Is(err, service.ErrForbidden):
				msg := strings.TrimPrefix(err.Error(), "forbidden: ")
				var errCode string
				switch {
				case strings.Contains(msg, "not verified"):
					errCode = CodeNotVerified
				case strings.Contains(msg, "banned"):
					errCode = CodeBanned
				case strings.Contains(msg, "deleted"):
					errCode = CodeDeleted
				default:
					errCode = CodeForbidden
				}
				response := errResp(errCode, msg)
				var ban *service.AccountBannedError
				if errors.As(err, &ban) && ban.Known {
					response["ban_permanent"] = !ban.Until.Valid
					if ban.Until.Valid {
						response["banned_until"] = ban.Until.Time.UTC().Format(time.RFC3339)
					}
				}
				c.JSON(http.StatusForbidden, response)
			case errors.Is(err, service.ErrUnauthorized):
				c.JSON(http.StatusUnauthorized, errResp(CodeInvalidCredentials, "invalid credentials"))
			default:
				// An error nobody expected here left no trace at all: sign-in
				// answered 500 and the log held only the status line.
				log.Printf("login failed unexpectedly: %v", err)
				c.JSON(http.StatusInternalServerError, errResp(CodeInternal, "internal server error"))
			}
			return
		}
		if result.Requires2FA {
			c.JSON(http.StatusAccepted, gin.H{
				"message":         "Enter the code from your authenticator app.",
				"requires_2fa":    true,
				"challenge_token": result.ChallengeToken,
				"code":            Code2FARequired,
			})
			return
		}

		c.JSON(http.StatusOK, gin.H{
			"token":       result.Token,
			"expire_date": result.ExpireDate,
		})
	}
}

// Logout handles POST /auth/logout
//
//	@Summary		Logout and invalidate token
//	@Description	Invalidates the current session token. Requires a Bearer token in the Authorization header.
//	@Tags			auth
//	@Accept			json
//	@Produce		json
//	@Security		BearerAuth
//	@Success		200	{object}	messageResponse
//	@Failure		401	{object}	errorResponse
//	@Failure		500	{object}	errorResponse
//	@Router			/auth/logout [post]
func Logout(pool *sql.DB, cacheClient *cache.Client) gin.HandlerFunc {
	return func(c *gin.Context) {
		authHeader := c.GetHeader("Authorization")
		if !strings.HasPrefix(authHeader, "Bearer ") {
			c.JSON(http.StatusUnauthorized, errResp(CodeUnauthorized, "authorization token required"))
			return
		}
		token := strings.TrimPrefix(authHeader, "Bearer ")
		token = strings.TrimSpace(token)
		if token == "" {
			c.JSON(http.StatusUnauthorized, errResp(CodeUnauthorized, "authorization token required"))
			return
		}

		if err := service.Logout(c.Request.Context(), pool, cacheClient, token); err != nil {
			c.JSON(http.StatusInternalServerError, errResp(CodeInternal, "internal server error"))
			return
		}

		c.JSON(http.StatusOK, gin.H{"message": "Logged out successfully"})
	}
}

type meResponse struct {
	ID           int    `json:"id" example:"1"`
	Email        string `json:"email" example:"user@example.com"`
	Phone        string `json:"phone" example:"+79001234567"`
	VerifyStatus string `json:"verify_status" example:"verified"`
}

// Me handles GET /auth/me — returns current user data from session context.
//
//	@Summary		Get current user info
//	@Description	Returns information about the currently authenticated user based on the session token.
//	@Tags			auth
//	@Produce		json
//	@Security		BearerAuth
//	@Success		200	{object}	meResponse
//	@Failure		401	{object}	errorResponse
//	@Router			/auth/me [get]
func Me() gin.HandlerFunc {
	return func(c *gin.Context) {
		userID, _ := c.Get("user_id")
		sessionID, _ := c.Get("session_id")
		email, _ := c.Get("email")
		phone, _ := c.Get("phone")
		role, _ := c.Get("role")
		verifyStatus, _ := c.Get("verify_status")

		c.JSON(http.StatusOK, gin.H{
			"id":            userID,
			"session_id":    sessionID,
			"email":         email,
			"phone":         phone,
			"role":          role,
			"verify_status": verifyStatus,
		})
	}
}

// Register handles POST /auth/register
//
//	@Summary		Register a new user
//	@Description	Creates a new user account. Login can be an email address or a phone number. Returns a short-lived registration_token to authenticate verification calls. The verification code message is written in the body's locale, else in the lang query parameter, else in the language of Accept-Language.
//	@Tags			auth
//	@Accept			json
//	@Produce		json
//	@Param			lang	query	string	false	"Language chosen in the client app, e.g. ru; used when the body has no locale, before Accept-Language"
//	@Param			Accept-Language	header	string	false	"Language of the code message when neither the body locale nor lang is given, e.g. ru"
//	@Param			request	body		registerRequest	true	"Registration data"
//	@Success		201		{object}	registerResponse
//	@Failure		400		{object}	errorResponse
//	@Failure		429		{object}	errorResponse
//	@Failure		500		{object}	errorResponse
//	@Router			/auth/register [post]
func Register(pool *sql.DB, conn broker.ChannelProvider, cfg *config.Config) gin.HandlerFunc {
	return func(c *gin.Context) {
		var req registerRequest
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, errResp(CodeInvalidRequest, "invalid request body"))
			return
		}

		req.Login = strings.TrimSpace(req.Login)
		req.Password = strings.TrimSpace(req.Password)

		isEmail := strings.Contains(req.Login, "@")
		loginType := "phone"
		if isEmail {
			loginType = "email"
		}

		result, err := service.Register(c.Request.Context(), pool, conn, cfg, service.RegisterRequest{
			Login: req.Login, Password: req.Password, Role: req.Role, DeviceUID: req.DeviceUID,
			Provider: req.Provider, AllowFallback: req.AllowFallback,
			Locale: CodeLocale(c, cfg, req.Locale), AccessKey: req.AccessKey,
		})
		if err != nil {
			// One answer for a key that is wrong, off, past its date or used
			// up: it does not tell whether such a key exists (docs#308).
			if errors.Is(err, service.ErrAccessKeyRequired) {
				c.JSON(http.StatusBadRequest, errResp(CodeAccessKeyRequired, "An access key is required to register"))
				return
			}
			if errors.Is(err, service.ErrAccessKeyInvalid) {
				c.JSON(http.StatusBadRequest, errResp(CodeAccessKeyInvalid, "The access key does not fit or no longer works"))
				return
			}
			if errors.Is(err, service.ErrInvalidEmail) {
				c.JSON(http.StatusBadRequest, errResp(CodeInvalidEmail, "Invalid email format"))
				return
			}
			if errors.Is(err, service.ErrInvalidPhone) {
				c.JSON(http.StatusBadRequest, errResp(CodeInvalidPhone, "Invalid phone format. Use international format: +79991234567"))
				return
			}
			// ErrForbidden check must come before ErrValidation since reserved role returns ErrForbidden
			if errors.Is(err, service.ErrForbidden) {
				msg := strings.TrimPrefix(err.Error(), "forbidden: ")
				c.JSON(http.StatusForbidden, errResp(CodeRoleReserved, msg))
				return
			}
			if response, ok := passwordPolicyError(err); ok {
				c.JSON(http.StatusBadRequest, response)
				return
			}
			if errors.Is(err, service.ErrValidation) {
				msg := err.Error()
				if strings.Contains(msg, "invalid role") {
					c.JSON(http.StatusBadRequest, errResp(CodeRoleInvalid, msg))
					return
				}
				c.JSON(http.StatusBadRequest, errResp(CodeInvalidRequest, msg))
				return
			}
			if errors.Is(err, service.ErrAlreadyExists) {
				c.JSON(http.StatusBadRequest, errResp(CodeLoginExists, "Login already registered"))
				return
			}
			// The contact has an unconfirmed registration whose code was
			// sent a moment ago; a new one may be started shortly (docs#279).
			if errors.Is(err, service.ErrTooManyRequests) {
				if retryAfter := service.ResendRetryAfter(err); retryAfter > 0 {
					c.Header("Retry-After", strconv.Itoa(retryAfter))
				}
				c.JSON(http.StatusTooManyRequests, errResp(CodeVerificationCooldown, "A verification code was sent recently"))
				return
			}
			c.JSON(http.StatusInternalServerError, errResp(CodeInternal, "internal server error"))
			return
		}

		c.JSON(http.StatusCreated, gin.H{
			"message":            "Registration successful. Please verify your " + loginType + ".",
			"registration_token": result.RegistrationToken,
			"expires_in":         result.ExpiresIn,
			"verification_id":    result.VerificationID,
			"resend_after_sec":   result.ResendAfterSec,
		})
	}
}
