//go:build integration

package postgres_test

import "testing"

func TestSnapshotRoleStoreConfiguration(t *testing.T) {
	const localDirectory = "/owned/snapshot/pgdata"
	const ciDirectory = "/var/lib/postgresql/18/docker"
	for _, test := range []struct {
		name      string
		dsn       string
		database  string
		directory string
		wantDB    string
	}{
		{"local default", "postgres://postgres@127.0.0.1:55488/identity_test?sslmode=disable", "", localDirectory, "identity_test"},
		{"CI explicit selection", "postgres://test@127.0.0.1:5432/test?sslmode=disable", "test", ciDirectory, "test"},
		{"CI without selection", "postgres://test@127.0.0.1:5432/test?sslmode=disable", "", ciDirectory, ""},
		{"wrong selected database", "postgres://test@127.0.0.1:5432/other?sslmode=disable", "test", ciDirectory, ""},
		{"remote host", "postgres://test@192.0.2.1:5432/test?sslmode=disable", "test", ciDirectory, ""},
		{"implicit host", "postgres://test@localhost:5432/test?sslmode=disable", "test", ciDirectory, ""},
		{"missing directory", "postgres://test@127.0.0.1:5432/test?sslmode=disable", "test", "", ""},
		{"relative directory", "postgres://test@127.0.0.1:5432/test?sslmode=disable", "test", "pgdata", ""},
		{"missing DSN", "", "test", ciDirectory, ""},
		{"malformed DSN", "://", "test", ciDirectory, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg, err := snapshotRoleStoreConfig(test.dsn, test.database, test.directory)
			if test.wantDB == "" {
				if err == nil || cfg != nil {
					t.Fatal("unselected store configuration accepted")
				}
				return
			}
			if err != nil || cfg == nil || cfg.Host != "127.0.0.1" || cfg.Database != test.wantDB {
				t.Fatal("explicit owned store configuration rejected", err)
			}
		})
	}
}
