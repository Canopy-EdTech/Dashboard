// Command dashboard is the administration site for all Canopy products.
package main

import (
	"context"
	"database/sql"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	_ "time/tzdata" // so that timezone names work in minimal containers

	"github.com/Canopy-EdTech/Dashboard/internal/auth"
	"github.com/Canopy-EdTech/Dashboard/internal/config"
	"github.com/Canopy-EdTech/Dashboard/internal/dash"
	"github.com/Canopy-EdTech/Dashboard/internal/database"
	"github.com/Canopy-EdTech/Dashboard/internal/server"
	"github.com/Canopy-EdTech/Dashboard/modules/access"
	"github.com/Canopy-EdTech/Dashboard/modules/filter"
)

// products are the Canopy products that can be switched on in the config file.
// To add one, write a package under modules/ and list it here.
var products = map[string]func(*sql.DB) dash.Module{
	"filter": func(db *sql.DB) dash.Module { return filter.New(db) },
}

func main() {
	path := flag.String("config", "config.json", "path to the JSON config file")
	flag.Parse()
	if err := run(*path); err != nil {
		fmt.Fprintln(os.Stderr, "dashboard:", err)
		os.Exit(1)
	}
}

func run(path string) error {
	cfg, err := config.Load(path)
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

	var modules []dash.Module
	for _, name := range cfg.Modules {
		create, ok := products[name]
		if !ok {
			return fmt.Errorf("modules: there is no module %q", name)
		}
		m := create(db)
		if err := m.Check(ctx); err != nil {
			return fmt.Errorf("module %s: %w", name, err)
		}
		modules = append(modules, m)
	}
	modules = append(modules, access.New(db, cfg.Owners, modules...))

	authenticator, err := auth.New(ctx, cfg, db)
	if err != nil {
		return err
	}
	handler, err := dash.New(db, authenticator, cfg.Location, logger, modules...)
	if err != nil {
		return err
	}
	logger.Info("Dashboard listening", "addr", cfg.ListenAddr, "url", cfg.PublicURL, "modules", cfg.Modules)
	return server.Run(ctx, cfg.ListenAddr, cfg.TLSCertPath, cfg.TLSKeyPath, handler)
}
