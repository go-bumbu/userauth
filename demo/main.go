package main

import (
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/go-bumbu/userauth/demo/internal/mfa"
	"github.com/go-bumbu/userauth/demo/internal/passwords"
	"github.com/go-bumbu/userauth/demo/router"
	"github.com/go-bumbu/userauth/demo/setup"
	"github.com/go-bumbu/userauth/demo/web"
	"github.com/go-bumbu/userauth/service/session"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func main() {
	logger := newLogger()

	stores, err := newStores()
	if err != nil {
		panic(fmt.Errorf("init store: %w", err))
	}

	mfaSvc, err := mfa.New(logger, stores.TOTP, stores.Recovery)
	if err != nil {
		panic(fmt.Errorf("init second factors: %w", err))
	}

	handler := router.New(router.Cfg{
		Logger: logger,
		Stores: stores,
		MFA:    mfaSvc,
		Web:    web.New(),
	})

	port := os.Getenv("DEMO_PORT")
	if port == "" {
		port = "8085"
	}
	srv := &http.Server{Addr: ":" + port, Handler: handler} // #nosec G112 -- demo server
	go func() {
		logger.Info("Server is running on http://localhost:" + port)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			panic(err)
		}
	}()

	signalChan := make(chan os.Signal, 1)
	signal.Notify(signalChan, os.Interrupt, syscall.SIGTERM)
	<-signalChan
	logger.Info("Signal received, shutting down...")
	_ = srv.Close()
}

func newStores() (setup.Stores, error) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{TranslateError: true})
	if err != nil {
		return setup.Stores{}, fmt.Errorf("open in-memory sqlite: %w", err)
	}
	s, err := setup.New(db, setup.Opts{
		Cost:           passwords.Cost,
		DefaultEnabled: true,
		Session: session.Opts{
			AllowRenew: true,
		},
	})
	if err != nil {
		return setup.Stores{}, fmt.Errorf("create db stores: %w", err)
	}
	if err := setup.Seed(s); err != nil {
		return setup.Stores{}, err
	}
	return s, nil
}

func newLogger() *slog.Logger {
	opts := &slog.HandlerOptions{
		Level: slog.LevelDebug,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey {
				a.Value = slog.StringValue(a.Value.Time().Format("2006-01-02 15:04:05"))
			}
			return a
		},
	}
	return slog.New(slog.NewTextHandler(os.Stdout, opts))
}
