package handler

import (
	"errors"
	"net/http"
	"strings"

	"database/sql"
	"github.com/darkrain/auth-service/internal/broker"
	"github.com/darkrain/auth-service/internal/cache"
	"github.com/darkrain/auth-service/internal/config"
	"github.com/darkrain/auth-service/internal/service"
	"github.com/gin-gonic/gin"
)

type resetRequestBody struct {
	Login     string `json:"login"      example:"user@example.com"`
	DeviceUID string `json:"device_uid" example:"device-uuid-1234"`
	Locale    string `json:"locale,omitempty" example:"ru"`
}

type resetConfirmBody struct {
	Login       string `json:"login"        example:"user@example.com"`
	Code        string `json:"code"         example:"123456"`
	DeviceUID   string `json:"device_uid"   example:"device-uuid-1234"`
	NewPassword string `json:"new_password" example:"NewSecret123!"`
}

// ResetRequest handles POST /auth/password/reset-request
//
//	@Summary		Request password reset code
//	@Description	Sends a one-time password reset code to the user's email or phone. Always returns 200 to avoid user enumeration.
//	@Tags			password-reset
//	@Accept			json
//	@Produce		json
//	@Param			lang	query	string	false	"Language chosen in the client app, e.g. ru; used when the body has no locale, before Accept-Language"
//	@Param			Accept-Language	header	string	false	"Language of the code message when neither the body locale nor lang is given, e.g. ru"
//	@Param			request	body		resetRequestBody	true	"Login and device UID"
//	@Success		200		{object}	messageResponse
//	@Failure		400		{object}	errorResponse
//	@Failure		500		{object}	errorResponse
//	@Router			/auth/password/reset-request [post]
func ResetRequest(pool *sql.DB, conn broker.ChannelProvider, cfg *config.Config, cacheClient *cache.Client) gin.HandlerFunc {
	return func(c *gin.Context) {
		var req resetRequestBody
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, errResp(CodeInvalidRequest, "invalid request body"))
			return
		}

		req.Login = strings.TrimSpace(req.Login)
		req.DeviceUID = strings.TrimSpace(req.DeviceUID)

		if req.Login == "" {
			c.JSON(http.StatusBadRequest, errResp(CodeInvalidRequest, "login is required"))
			return
		}

		// The caller cannot be allowed to name its own address here: the value
		// keys lockout counters and lands in the security log. ClientIP trusts a
		// forwarded header only from a proxy SetTrustedProxies names.
		ip := c.ClientIP()
		if ip == "" {
			ip = c.Request.RemoteAddr
		}

		// Always return 200 regardless of result (no user enumeration)
		_ = service.RequestPasswordReset(c.Request.Context(), pool, conn, cfg, cacheClient, req.Login, req.DeviceUID, ip,
			CodeLocale(c, cfg, req.Locale))

		c.JSON(http.StatusOK, gin.H{"message": "If an account with that login exists, a reset code has been sent."})
	}
}

// ResetConfirm handles POST /auth/password/reset-confirm
//
//	@Summary		Confirm password reset
//	@Description	Verifies the reset code and sets a new password. Invalidates all existing sessions.
//	@Tags			password-reset
//	@Accept			json
//	@Produce		json
//	@Param			request	body		resetConfirmBody	true	"Login, code, device UID and new password"
//	@Success		200		{object}	messageResponse
//	@Failure		400		{object}	errorResponse
//	@Failure		404		{object}	errorResponse
//	@Failure		500		{object}	errorResponse
//	@Router			/auth/password/reset-confirm [post]
func ResetConfirm(pool *sql.DB, cfg *config.Config, cacheClient *cache.Client) gin.HandlerFunc {
	return func(c *gin.Context) {
		var req resetConfirmBody
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, errResp(CodeInvalidRequest, "invalid request body"))
			return
		}

		req.Login = strings.TrimSpace(req.Login)
		req.Code = strings.TrimSpace(req.Code)
		req.DeviceUID = strings.TrimSpace(req.DeviceUID)

		if req.Login == "" || req.Code == "" || req.NewPassword == "" {
			c.JSON(http.StatusBadRequest, errResp(CodeInvalidRequest, "login, code and new_password are required"))
			return
		}

		err := service.ConfirmPasswordReset(c.Request.Context(), pool, cfg, cacheClient, req.Login, req.Code, req.DeviceUID, req.NewPassword)
		if err != nil {
			switch {
			case errors.Is(err, service.ErrNotFound), errors.Is(err, service.ErrForbidden):
				// An account of another brand's site is answered like an unknown
				// one: no code was sent here, and nothing is said about it (it
				// answered 500 before).
				c.JSON(http.StatusBadRequest, errResp(CodeInvalidCode, "invalid reset code"))
			case errors.Is(err, service.ErrCodeExpired):
				c.JSON(http.StatusBadRequest, errResp(CodeCodeExpired, "reset code has expired"))
			case errors.Is(err, service.ErrInvalidCode):
				c.JSON(http.StatusBadRequest, errResp(CodeInvalidCode, "invalid reset code"))
			case errors.Is(err, service.ErrTooManyCodeAttempts):
				c.JSON(http.StatusTooManyRequests, errResp(CodeTooManyRequests, "too many attempts, request a new reset code"))
			case service.PasswordPolicyRule(err) != "":
				response, _ := passwordPolicyError(err)
				c.JSON(http.StatusBadRequest, response)
			case errors.Is(err, service.ErrValidation):
				c.JSON(http.StatusBadRequest, errResp(CodeInvalidRequest, err.Error()))
			default:
				c.JSON(http.StatusInternalServerError, errResp(CodeInternal, "internal server error"))
			}
			return
		}

		c.JSON(http.StatusOK, gin.H{"message": "Password reset successfully. Please log in with your new password."})
	}
}
