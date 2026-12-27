// Command canopy-signin is the login page that all Canopy products share. It
// is separate from the dashboard so that pupils' devices never need to reach
// the dashboard.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/Canopy-EdTech/Dashboard/internal/config"
	"github.com/Canopy-EdTech/Dashboard/internal/database"
	"github.com/Canopy-EdTech/Dashboard/internal/server"
	"github.com/Canopy-EdTech/Dashboard/internal/signin"
)

func main() {
	path := flag.String("config", "signin.json", "path to the JSON config file")
	flag.Parse()
	if err := run(*path); err != nil {
		fmt.Fprintln(os.Stderr, "canopy-signin:", err)
		os.Exit(1)
	}
}

func run(path string) error {
	cfg, err := signin.LoadConfig(path)
	if err != nil {
		return err
	}
	logger, err := config.NewLogger(cfg.LogLevel)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	db, err := database.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer db.Close()
	service, err := signin.New(ctx, cfg, db, logger)
	if err != nil {
		return err
	}
	logger.Info("Sign-in service listening", "addr", cfg.ListenAddr, "login_url", cfg.PublicURL+"/login")
	return server.Run(ctx, cfg.ListenAddr, cfg.TLSCertPath, cfg.TLSKeyPath, service.Handler())
}
