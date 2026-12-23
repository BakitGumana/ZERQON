package notify

// PostgreSQL store over engine.notification_channels + notification_log.

import (
	"context"
	"database/sql"
	"encoding/json"
	"strconv"
	"strings"
)

// PostgresStore persists channels and deliveries.
type PostgresStore struct {
	db *sql.DB
}

// NewPostgresStore wires the store (engine schema applied).
func NewPostgresStore(db *sql.DB) *PostgresStore { return &PostgresStore{db: db} }

func (p *PostgresStore) EnabledChannels(ctx context.Context, kind ChannelKind) ([]Channel, error) {
	qry := `SELECT id, name, kind, config FROM engine.notification_channels WHERE enabled AND kind = $1`
	rows, err := p.db.QueryContext(ctx, qry, string(kind))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Channel
	for rows.Next() {
		var ch Channel
		var kindStr string
		var config []byte
		if err := rows.Scan(&ch.ID, &ch.Name, &kindStr, &config); err != nil {
			return nil, err
		}
		ch.Kind = ChannelKind(kindStr)
		_ = json.Unmarshal(config, &ch.Config)
		out = append(out, ch)
	}
	return out, rows.Err()
}

func (p *PostgresStore) LogDelivery(ctx context.Context, channelID *string, taskID string, subject, status, errMsg string) error {
	qry := `
INSERT INTO engine.notification_log (channel_id, task_id, subject, status, error)
VALUES ($1,$2,$3,$4,NULLIF($5,''))`
	_, err := p.db.ExecContext(ctx, qry, channelID, nilIfEmpty(taskID), subject, status, errMsg)
	return err
}

func (p *PostgresStore) ListLog(ctx context.Context, taskID string, limit int) ([]Delivery, error) {
	qry := `SELECT id, COALESCE(channel_id::text,''), COALESCE(task_id::text,''), COALESCE(subject,''), status, COALESCE(error,''), created_at
FROM engine.notification_log WHERE task_id = $1 ORDER BY id DESC`
	if limit > 0 {
		qry += " LIMIT " + itoa(limit)
	}
	rows, err := p.db.QueryContext(ctx, qry, taskID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Delivery
	for rows.Next() {
		var d Delivery
		if err := rows.Scan(&d.ID, &d.ChannelID, &d.TaskID, &d.Subject, &d.Status, &d.Error, &d.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func nilIfEmpty(s string) any {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return s
}

func itoa(n int) string { return strconv.Itoa(n) }
