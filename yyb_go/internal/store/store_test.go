package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOpenMigratesWMPFSessionsTableToSessions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "yyb.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("sql.Open() error = %v", err)
	}
	ctx := context.Background()
	if _, err = raw.ExecContext(ctx, `
CREATE TABLE wechat_accounts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    openid          TEXT    NOT NULL UNIQUE,
    uin             INTEGER,
    alias           TEXT,
    nickname        TEXT,
    avatar          TEXT,
    user_info       TEXT,
    login_buffer    TEXT    NOT NULL,
    credentials     TEXT,
    status          TEXT,
    last_checked_at INTEGER,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);
CREATE TABLE wmpf_sessions (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    wechat_account_id INTEGER NOT NULL REFERENCES wechat_accounts(id) ON DELETE CASCADE,
    uin               INTEGER,
    tcp_proxy         TEXT    NOT NULL DEFAULT '',
    session_blob      TEXT    NOT NULL,
    expires_at        INTEGER NOT NULL,
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL,
    UNIQUE(wechat_account_id, tcp_proxy)
);
CREATE INDEX idx_sess_expires ON wmpf_sessions(expires_at);
CREATE TABLE features (
    code        INTEGER PRIMARY KEY,
    name        TEXT    NOT NULL UNIQUE,
    description TEXT,
    enabled     INTEGER NOT NULL DEFAULT 1
);
INSERT INTO wechat_accounts(id, openid, login_buffer, created_at, updated_at)
VALUES(1, 'openid-1', 'login-buffer', 10, 10);
INSERT INTO wmpf_sessions(id, wechat_account_id, uin, tcp_proxy, session_blob, expires_at, created_at, updated_at)
VALUES(7, 1, 12345, '', '{"ready":true}', ?, 20, 20);
`, time.Now().Add(time.Hour).Unix()); err != nil {
		_ = raw.Close()
		t.Fatalf("seed old schema: %v", err)
	}
	if err = raw.Close(); err != nil {
		t.Fatalf("close seed db: %v", err)
	}

	db, err := Open(path)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	defer db.Close()

	oldExists, err := sqliteTableExists(ctx, db.sql, "wmpf_sessions")
	if err != nil {
		t.Fatalf("check old table: %v", err)
	}
	if oldExists {
		t.Fatalf("old wmpf_sessions table still exists")
	}
	newExists, err := sqliteTableExists(ctx, db.sql, "sessions")
	if err != nil {
		t.Fatalf("check new table: %v", err)
	}
	if !newExists {
		t.Fatalf("new sessions table does not exist")
	}
	featuresExists, err := sqliteTableExists(ctx, db.sql, "features")
	if err != nil {
		t.Fatalf("check features table: %v", err)
	}
	if featuresExists {
		t.Fatalf("unused features table should be dropped by Open")
	}

	session, err := db.GetSession(ctx, 1, "")
	if err != nil {
		t.Fatalf("GetSession() error = %v", err)
	}
	if session.ID != 7 {
		t.Fatalf("session id = %d, want 7", session.ID)
	}
	if ready, ok := session.SessionBlob["ready"].(bool); !ok || !ready {
		t.Fatalf("session blob = %#v", session.SessionBlob)
	}
}

func TestOpenConfiguresPragmasAndPrivatePermissions(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "db")
	path := filepath.Join(dir, "yyb.db")
	db, err := Open(path)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	defer db.Close()

	if info, err := os.Stat(path); err != nil {
		t.Fatalf("stat db: %v", err)
	} else if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("db file mode = %o, want 600", perm)
	}
	if info, err := os.Stat(dir); err != nil {
		t.Fatalf("stat db dir: %v", err)
	} else if perm := info.Mode().Perm(); perm != 0o700 {
		t.Fatalf("db dir mode = %o, want 700", perm)
	}

	var busyTimeout, foreignKeys, synchronous int
	if err := db.sql.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busyTimeout); err != nil || busyTimeout != 5000 {
		t.Fatalf("busy_timeout = %d (err %v), want 5000", busyTimeout, err)
	}
	if err := db.sql.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&foreignKeys); err != nil || foreignKeys != 1 {
		t.Fatalf("foreign_keys = %d (err %v), want 1", foreignKeys, err)
	}
	if err := db.sql.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&synchronous); err != nil || synchronous != 1 {
		t.Fatalf("synchronous = %d (err %v), want 1 (NORMAL)", synchronous, err)
	}
	var journalMode string
	if err := db.sql.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journalMode); err != nil || journalMode != "wal" {
		t.Fatalf("journal_mode = %q (err %v), want wal", journalMode, err)
	}

	// foreign_keys=ON must actually cascade account deletion to sessions.
	acc, err := db.UpsertAccount(ctx, "openid-fk", "buffer", nil, nil, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("UpsertAccount() error = %v", err)
	}
	if err := db.PutSession(ctx, acc.ID, nil, map[string]any{"ready": true}, time.Now().Add(time.Hour).Unix(), ""); err != nil {
		t.Fatalf("PutSession() error = %v", err)
	}
	if err := db.DeleteAccount(ctx, acc.ID); err != nil {
		t.Fatalf("DeleteAccount() error = %v", err)
	}
	if _, err := db.GetSession(ctx, acc.ID, ""); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("session not cascaded on account delete: err = %v", err)
	}
}

func TestOpenMemoryAppliesPragmas(t *testing.T) {
	db, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open(:memory:) error = %v", err)
	}
	defer db.Close()
	var foreignKeys int
	if err := db.sql.QueryRowContext(context.Background(), "PRAGMA foreign_keys").Scan(&foreignKeys); err != nil || foreignKeys != 1 {
		t.Fatalf("memory foreign_keys = %d (err %v), want 1", foreignKeys, err)
	}
}

func TestScanAccountLogsJSONDecodeErrors(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "yyb.db")
	db, err := Open(path)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	defer db.Close()
	acc, err := db.UpsertAccount(ctx, "openid-bad-json", "buffer", nil, nil, nil, nil, map[string]any{"a": 1}, nil)
	if err != nil {
		t.Fatalf("UpsertAccount() error = %v", err)
	}
	if _, err := db.sql.ExecContext(ctx,
		"UPDATE wechat_accounts SET user_info='{broken', credentials='{broken' WHERE id=?", acc.ID); err != nil {
		t.Fatalf("corrupt account json: %v", err)
	}

	var buf bytes.Buffer
	oldWriter, oldFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	defer func() {
		log.SetOutput(oldWriter)
		log.SetFlags(oldFlags)
	}()

	got, err := db.GetAccount(ctx, acc.ID)
	if err != nil {
		t.Fatalf("GetAccount() error = %v", err)
	}
	if got.UserInfo != nil || got.Credentials != nil {
		t.Fatalf("corrupt JSON must leave decoded maps nil")
	}
	logged := buf.String()
	for _, want := range []string{"decode user_info", "decode credentials"} {
		if !strings.Contains(logged, want) {
			t.Fatalf("log output missing %q: %q", want, logged)
		}
	}
}
