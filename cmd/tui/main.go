// File: cmd/tui/main.go
// Description: Initializes Linc's database and starts the TUI.
// Author: Parth Naik
//
// Package main is the entrypoint to LINC's TUI.
package main

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"

	"linc/shared/identity"
	"linc/tui"
	_ "modernc.org/sqlite"
)

// main opens the database, initializes identity, and starts the TUI.
func main() {
	if err := os.MkdirAll("data", 0o700); err != nil {
		fmt.Fprintln(os.Stderr, "database:", err)
		os.Exit(1)
	}
	dbPath := filepath.Join("data", "linc.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "database:", err)
		os.Exit(1)
	}
	defer db.Close()
	if err := db.Ping(); err != nil {
		fmt.Fprintln(os.Stderr, "database:", err)
		os.Exit(1)
	}
	schema, err := os.ReadFile("shared/db/schema.sql")
	if err != nil {
		fmt.Fprintln(os.Stderr, "database schema:", err)
		os.Exit(1)
	}
	if _, err := db.Exec(string(schema)); err != nil {
		fmt.Fprintln(os.Stderr, "database schema:", err)
		os.Exit(1)
	}
	keyPath := "data/identity.key"
	if err := identity.CreateIdentity(db, "anonymous", keyPath); err != nil {
		fmt.Fprintln(os.Stderr, "database identity:", err)
		os.Exit(1)
	}
	if _, err := db.Exec(`
		INSERT INTO settings (id)
		SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM settings WHERE id = 1)
	`); err != nil {
		fmt.Fprintln(os.Stderr, "database settings:", err)
		os.Exit(1)
	}
	tui.SetDB(db)

	if err := tui.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "TUI:", err)
		os.Exit(1)
	}
}
