// Package db carries the embedded PostgreSQL schema and numbered migrations.
//
// The v1 tables live in the public schema so the existing scanner code keeps
// working unchanged. The v2 autonomous engine gets its own `engine` schema so
// the two data models can evolve independently during the strangler migration.
package db

import "embed"

// Migrations holds every numbered SQL migration, applied in lexical order.
//
//go:embed migrations/*.sql
var Migrations embed.FS
