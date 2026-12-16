package vayu

import (
	"database/sql"
	"fmt"
	"reflect"
	"strings"
)

// ---- ORM + migrations (database/sql, any driver via plugin) ----
type Migration struct {
	Version int
	Up      string
	Down    string
}

func RunMigrations(db *sql.DB, migrations []Migration) error {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS vayu_migrations (version INT PRIMARY KEY)`); err != nil {
		return err
	}
	for _, m := range migrations {
		var n int
		_ = db.QueryRow(`SELECT COUNT(*) FROM vayu_migrations WHERE version=?`, m.Version).Scan(&n)
		if n > 0 {
			continue
		}
		if _, err := db.Exec(m.Up); err != nil {
			return fmt.Errorf("migration %d: %w", m.Version, err)
		}
		if _, err := db.Exec(`INSERT INTO vayu_migrations (version) VALUES (?)`, m.Version); err != nil {
			return err
		}
	}
	return nil
}

// CreateTableSQL generates DDL from struct tags `db:"name,type"`.
func CreateTableSQL(table string, model any) string {
	t := reflect.TypeOf(model)
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	var cols []string
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		tag := f.Tag.Get("db")
		if tag == "" || tag == "-" {
			continue
		}
		parts := strings.Split(tag, ",")
		typ := "TEXT"
		if len(parts) > 1 {
			typ = parts[1]
		}
		cols = append(cols, parts[0]+" "+typ)
	}
	return fmt.Sprintf("CREATE TABLE IF NOT EXISTS %s (%s)", table, strings.Join(cols, ", "))
}
