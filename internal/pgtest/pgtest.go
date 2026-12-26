// Package pgtest gives tests their own database in a real Postgres server.
package pgtest

import (
	"context"
	"crypto/rand"
	"database/sql"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/Canopy-EdTech/Dashboard/internal/database"
)

// NewDB creates a database holding the dashboard's tables and those made by
// scripts, and drops it after the test. TEST_DATABASE_URL must allow creating
// databases; tests are skipped without it.
func NewDB(t testing.TB, scripts ...string) *sql.DB {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping Postgres tests")
	}
	server, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	name := "dashboard_test_" + strings.ToLower(rand.Text())
	if _, err := server.Exec("CREATE DATABASE " + name); err != nil {
		t.Fatalf("create test database: %v", err)
	}
	t.Cleanup(func() { server.Exec("DROP DATABASE " + name + " WITH (FORCE)") })
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	db, err := database.Open(context.Background(), u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	for _, script := range scripts {
		if _, err := db.Exec(script); err != nil {
			t.Fatalf("run test script: %v", err)
		}
	}
	return db
}
