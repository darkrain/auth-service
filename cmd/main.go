// Package main is the entry point for the Auth Service.
//
//	@title			Auth Service API
//	@version		1.0
//	@description	Authentication and authorization microservice with opaque sessions, 2FA, and API key management.
//	@termsOfService	http://swagger.io/terms/
//
//	@contact.name	darkrain
//	@contact.url	https://github.com/darkrain/auth-service
//
//	@license.name	MIT
//
//	@host		localhost:8080
//	@BasePath	/
//
//	@securityDefinitions.apikey	BearerAuth
//	@in							header
//	@name						Authorization
//	@description				Type "Bearer" followed by a space and the session token.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"os/signal"
	"syscall"
	"time"

	"database/sql"
	_ "github.com/darkrain/auth-service/docs"
	"github.com/darkrain/auth-service/internal/broker"
	"github.com/darkrain/auth-service/internal/cache"
	"github.com/darkrain/auth-service/internal/config"
	"github.com/darkrain/auth-service/internal/db"
	"github.com/darkrain/auth-service/internal/diagnostics"
	"github.com/darkrain/auth-service/internal/handler"
	"github.com/darkrain/auth-service/internal/middleware"
	authmodules "github.com/darkrain/auth-service/internal/modules"
	rg "github.com/darkrain/request-generator"
	"github.com/darkrain/request-generator/actions"
	rgdb "github.com/darkrain/request-generator/db"
	"github.com/darkrain/request-generator/locale"
	"github.com/gin-gonic/gin"
	swaggerFiles "github.com/swaggo/files"
	ginSwagger "github.com/swaggo/gin-swagger"
)

var (
	// Injected via ldflags
	Version     = "dev"
	Build       = "unknown"
	ProjectName = "auth-service"
)

func main() {
	configPath := flag.String("config", "config.json", "path to config JSON file")
	flag.Parse()

	log.Printf("%s version=%s build=%s", ProjectName, Version, Build)

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("failed to load config: %v", err)
	}

	// MEDIUM-NEW-1: validate critical config fields
	if err := cfg.Validate(); err != nil {
		log.Fatalf("invalid config: %v", err)
	}

	// Create a context that cancels on SIGTERM/SIGINT
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	// Redis is required for session caching and rate limiting. Check it before
	// database migrations or seed, and never report a broken cache as ready.
	cacheCtx, cancelCache := context.WithTimeout(ctx, 5*time.Second)
	cacheClient, err := cache.Connect(cacheCtx, cfg)
	cancelCache()
	if err != nil {
		log.Fatalf("Redis is required; check RedisDatabaseHost, RedisDatabasePort and RedisPassword: %v", err)
	}
	defer cacheClient.Close()
	log.Println("Redis connected")

	// PostgreSQL
	var pgPool *sql.DB
	// A database that is not there yet (a release's maintenance window) is
	// waited for; one that never comes ends the process, and the cluster
	// starts it again instead of keeping a pod that can never become ready.
	rawPool, err := db.ConnectWaiting(ctx, cfg, postgresStartupWait(), 3*time.Second, log.Printf)
	if err != nil && postgresStartupWait() > 0 {
		log.Fatalf("PostgreSQL not available: %v", err)
	}
	if err != nil {
		log.Printf("WARNING: PostgreSQL not available: %v", err)
	} else {
		pgPool = rawPool
		defer pgPool.Close()
		log.Println("PostgreSQL connected")

		// Migrations
		if err := db.Migrate(pgPool, "migrations"); err != nil {
			log.Printf("WARNING: migrations failed: %v", err)
		}

		// Seed
		if err := db.Seed(pgPool, cfg); err != nil {
			log.Printf("WARNING: seed failed: %v", err)
		}

		// Release abandoned registration contacts and remove expired sessions.
		db.StartSessionCleanup(ctx, pgPool, log.Default(), cfg.RegistrationTokenTTLMin)
	}

	// RabbitMQ is not needed in explicitly isolated test mode.
	var rmqConn broker.ChannelProvider
	if cfg.MessageBroker.PublishMode != "disabled" {
		managedBroker := broker.NewReconnecting(cfg)
		rmqConn = managedBroker
		defer managedBroker.Close()
		err = managedBroker.Connect()
		if err != nil {
			log.Printf("WARNING: RabbitMQ not available: %v", err)
		} else {
			log.Println("RabbitMQ connected")
		}
	}

	// HTTP server
	var r *gin.Engine
	filteredAccessLog := os.Getenv("IAMFREE_HTTP_ACCESS_LOG") == "filtered"
	if os.Getenv("IAMFREE_AUTH_DIAGNOSTICS") == "1" {
		observer, closeDiagnostics, err := diagnostics.Start()
		if err != nil {
			log.Fatalf("Auth diagnostics: %v", err)
		}
		defer closeDiagnostics()
		r = gin.New()
		r.Use(middleware.AccessLogger(observer.LogWriter(gin.DefaultWriter), filteredAccessLog), gin.Recovery(), observer.Handler())
	} else {
		r = gin.New()
		r.Use(middleware.AccessLogger(gin.DefaultWriter, filteredAccessLog), gin.Recovery())
	}

	// HIGH-4: configure trusted proxies from config
	if len(cfg.TrustedProxies) > 0 {
		if err := r.SetTrustedProxies(cfg.TrustedProxies); err != nil {
			log.Printf("WARNING: SetTrustedProxies: %v", err)
		}
	} else {
		if err := r.SetTrustedProxies([]string{"127.0.0.1"}); err != nil {
			log.Printf("WARNING: SetTrustedProxies: %v", err)
		}
	}

	// CORS middleware
	if len(cfg.AllowedOrigins) > 0 {
		r.Use(func(c *gin.Context) {
			origin := c.Request.Header.Get("Origin")
			allowed := false
			for _, o := range cfg.AllowedOrigins {
				if o == "*" || o == origin {
					allowed = true
					break
				}
			}
			if allowed {
				c.Header("Access-Control-Allow-Origin", origin)
				c.Header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
				c.Header("Access-Control-Allow-Headers", "Content-Type, Authorization")
				c.Header("Access-Control-Max-Age", "86400")
			}
			if c.Request.Method == http.MethodOptions {
				c.AbortWithStatus(http.StatusNoContent)
				return
			}
			c.Next()
		})
	}

	// Secret columns never leave the generated account routes.
	r.Use(authmodules.StripSecretFields())

	r.GET("/health", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok", "version": Version})
	})

	r.GET("/ready", handler.Readiness(func(ctx context.Context) error {
		if pgPool == nil {
			return fmt.Errorf("PostgreSQL is not connected")
		}
		return pgPool.PingContext(ctx)
	}, cacheClient.Ping))

	// LOW: Swagger UI gated by config flag (disabled by default in production)
	if cfg.SwaggerEnabled {
		r.GET("/swagger/*any", ginSwagger.WrapHandler(swaggerFiles.Handler))
	}

	r.POST("/auth/register",
		middleware.RateLimit(cacheClient, rmqConn, "/auth/register",
			cfg.RateLimit.IP.RegisterMaxAttempts, cfg.RateLimit.IP.RegisterWindowSec,
			cfg.RateLimit.Device.RegisterMaxAttempts, cfg.RateLimit.Device.RegisterWindowSec),
		handler.Register(pgPool, rmqConn, cfg))
	r.POST("/auth/login",
		middleware.RateLimit(cacheClient, rmqConn, "/auth/login",
			cfg.RateLimit.IP.LoginMaxAttempts, cfg.RateLimit.IP.LoginWindowSec,
			cfg.RateLimit.Device.LoginMaxAttempts, cfg.RateLimit.Device.LoginWindowSec),
		handler.Login(pgPool, rmqConn, cfg, cacheClient))
	r.POST("/auth/logout", handler.Logout(pgPool, cacheClient))
	r.POST("/auth/login/verify-2fa",
		middleware.RateLimit(cacheClient, rmqConn, "/auth/login/verify-2fa",
			cfg.RateLimit.IP.LoginMaxAttempts, cfg.RateLimit.IP.LoginWindowSec,
			cfg.RateLimit.Device.SendCodeMaxAttempts, cfg.RateLimit.Device.SendCodeWindowSec),
		handler.VerifyLogin2FA(pgPool, cfg, cacheClient))

	// Password reset (public — no auth required)
	r.POST("/auth/password/reset-request",
		middleware.RateLimit(cacheClient, rmqConn, "/auth/password/reset-request",
			cfg.RateLimit.IP.SendCodeMaxAttempts, cfg.RateLimit.IP.SendCodeWindowSec,
			cfg.RateLimit.Device.SendCodeMaxAttempts, cfg.RateLimit.Device.SendCodeWindowSec),
		handler.ResetRequest(pgPool, rmqConn, cfg, cacheClient))
	r.POST("/auth/password/reset-confirm",
		middleware.RateLimit(cacheClient, rmqConn, "/auth/password/reset-confirm",
			cfg.RateLimit.IP.SendCodeMaxAttempts, cfg.RateLimit.IP.SendCodeWindowSec,
			cfg.RateLimit.Device.SendCodeMaxAttempts, cfg.RateLimit.Device.SendCodeWindowSec),
		handler.ResetConfirm(pgPool, cfg, cacheClient))

	// Protected routes (require valid session token)
	authRequired := r.Group("/")
	authRequired.Use(middleware.Auth(pgPool, cacheClient, cfg.AllowedLoginRoles))
	authRequired.PUT("/auth/registration/contact",
		middleware.SendCodeRateLimit(cacheClient, rmqConn, "/auth/registration/contact", cfg),
		handler.ChangeRegistrationContact(pgPool, rmqConn, cfg, cacheClient))

	// API key management (admin and system only)
	apiKeys := authRequired.Group("/auth/api-keys")
	apiKeys.Use(middleware.RequireRole("admin", "system"))
	apiKeys.POST("", handler.CreateAPIKey(pgPool))
	apiKeys.GET("", handler.ListAPIKeys(pgPool))
	apiKeys.DELETE("/:id", handler.RevokeAPIKey(pgPool, cacheClient))

	// Blocking customer accounts (admin and sudo only). The API checks its own
	// permissions before it forwards here; this service checks the role again.
	adminUsers := authRequired.Group("/admin/users")
	adminUsers.Use(middleware.RequireRole("admin", "sudo"))
	adminUsers.POST("/:id/block", handler.BlockUser(pgPool, cacheClient))

	if pgPool != nil {
		moduleDB := rgdb.NewDB(pgPool)
		generator := rg.NewGenerator(
			func(*rg.BaseModule) rgdb.DBExecutor { return moduleDB },
			*r.Group("/"),
			[]*rg.BaseModule{
				authmodules.ContactVerificationsModule(pgPool, rmqConn, cacheClient, cfg),
				authmodules.AccountSecurityModule(pgPool, cfg),
				authmodules.AccountPasswordModule(pgPool, cacheClient, cfg),
				authmodules.AccountTwoFactorModule(pgPool, cacheClient, cfg),
				authmodules.AccountSessionsModule(pgPool, cacheClient, cfg),
				authmodules.AccountDeactivationModule(pgPool, cacheClient, cfg),
			},
			func(_ actions.ModuleAction, roles []actions.Role) gin.HandlerFunc {
				allowed := make([]string, 0, len(roles))
				for _, role := range roles {
					allowed = append(allowed, string(role))
				}
				return middleware.RequireRole(allowed...)
			},
			func(actions.ModuleAction) gin.HandlerFunc {
				return middleware.Auth(pgPool, cacheClient, cfg.AllowedLoginRoles)
			},
		)
		generator.Locales = []locale.Lang{locale.RU, locale.EN}
		generator.DefaultLocale = locale.EN
		if err := generator.LoadTranslationsFile(locale.RU, "locales/ru.json"); err != nil {
			log.Printf("WARNING: load ru generator translations: %v", err)
		}
		if err := generator.LoadTranslationsFile(locale.EN, "locales/en.json"); err != nil {
			log.Printf("WARNING: load en generator translations: %v", err)
		}
		generator.Run()
	}

	// Authenticated user info
	authRequired.GET("/auth/me", handler.Me())

	addr := fmt.Sprintf("%s:%s", cfg.Host, cfg.Port)
	log.Printf("starting server on %s", addr)

	srv := &http.Server{
		Addr:    addr,
		Handler: r,
	}

	// Start server in goroutine
	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server error: %v", err)
		}
	}()

	// Wait for shutdown signal
	<-ctx.Done()
	log.Println("shutting down server...")

	// Graceful shutdown with timeout
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()

	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("server shutdown error: %v", err)
	}
}

// postgresStartupWait is how long the service waits for PostgreSQL at start:
// IAMFREE_POSTGRES_STARTUP_WAIT (a Go duration, "0" to keep the old behaviour
// of starting without a database), 5 minutes by default.
func postgresStartupWait() time.Duration {
	raw := strings.TrimSpace(os.Getenv("IAMFREE_POSTGRES_STARTUP_WAIT"))
	if raw == "" {
		return 5 * time.Minute
	}
	wait, err := time.ParseDuration(raw)
	if err != nil || wait < 0 {
		return 5 * time.Minute
	}
	return wait
}
