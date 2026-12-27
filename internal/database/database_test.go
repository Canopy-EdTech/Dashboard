package database_test

import (
	"context"
	"sync"
	"testing"

	"github.com/Canopy-EdTech/Dashboard/internal/database"
	"github.com/Canopy-EdTech/Dashboard/internal/pgtest"
)

func TestMigrate(t *testing.T) {
	db := pgtest.NewDB(t) // has migrated once already
	if _, err := db.Exec(`DROP SCHEMA dashboard, signin CASCADE`); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 4 { // several dashboards starting at once
		wg.Go(func() {
			if err := database.Migrate(context.Background(), db); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if _, err := db.Exec(`INSERT INTO dashboard.schema_migrations VALUES (999)`); err != nil {
		t.Fatal(err)
	}
	if err := database.Migrate(context.Background(), db); err == nil {
		t.Error("an old program accepted a newer database")
	}
}
