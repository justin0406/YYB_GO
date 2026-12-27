package protocol

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"yyb_go/internal/store"
)

func TestStateDiscardsUnusableCachedSessionAndRelogsIn(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open() error = %v", err)
	}
	defer db.Close()
	acc, err := db.UpsertAccount(ctx, "openid-heal", "buffer", nil, nil, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("UpsertAccount() error = %v", err)
	}
	// A blob that decodes as JSON but is missing the session/psk blocks.
	expires := time.Now().Add(time.Hour).Unix()
	if err := db.PutSession(ctx, acc.ID, nil, map[string]any{"session": "bad"}, expires, ""); err != nil {
		t.Fatalf("PutSession() error = %v", err)
	}
	p := NewPool(DefaultConfig(), db)
	// An empty login_buffer makes the re-login path fail locally before any
	// network call; the important part is that it *reaches* the login path and
	// the bad cache row is dropped instead of surfacing a decode error forever.
	_, err = p.state(ctx, "", acc.ID, "")
	if err == nil || !strings.Contains(err.Error(), "login_buffer is empty") {
		t.Fatalf("state() error = %v, want local login attempt (login_buffer is empty)", err)
	}
	if _, err := db.GetSession(ctx, acc.ID, ""); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("corrupt session row was not invalidated: GetSession() err = %v", err)
	}
}

func TestStateDiscardsCorruptSessionRowAndRelogsIn(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "yyb.db")
	db, err := store.Open(path)
	if err != nil {
		t.Fatalf("store.Open() error = %v", err)
	}
	defer db.Close()
	acc, err := db.UpsertAccount(ctx, "openid-corrupt", "buffer", nil, nil, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("UpsertAccount() error = %v", err)
	}
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("sql.Open() error = %v", err)
	}
	defer raw.Close()
	if _, err := raw.ExecContext(ctx,
		`INSERT INTO sessions(wechat_account_id, uin, tcp_proxy, session_blob, expires_at, created_at, updated_at)
		 VALUES(?, 1, '', '{"broken":', ?, 1, 1)`, acc.ID, time.Now().Add(time.Hour).Unix()); err != nil {
		t.Fatalf("seed corrupt session: %v", err)
	}
	p := NewPool(DefaultConfig(), db)
	_, err = p.state(ctx, "", acc.ID, "")
	if err == nil || !strings.Contains(err.Error(), "login_buffer is empty") {
		t.Fatalf("state() error = %v, want local login attempt after dropping corrupt row", err)
	}
	if _, err := db.GetSession(ctx, acc.ID, ""); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("corrupt session row was not invalidated: GetSession() err = %v", err)
	}
}

func TestStoreReportsCorruptSessionRow(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "yyb.db")
	db, err := store.Open(path)
	if err != nil {
		t.Fatalf("store.Open() error = %v", err)
	}
	defer db.Close()
	acc, err := db.UpsertAccount(ctx, "openid-badjson", "buffer", nil, nil, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("UpsertAccount() error = %v", err)
	}
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("sql.Open() error = %v", err)
	}
	defer raw.Close()
	if _, err := raw.ExecContext(ctx,
		`INSERT INTO sessions(wechat_account_id, uin, tcp_proxy, session_blob, expires_at, created_at, updated_at)
		 VALUES(?, 1, '', 'not-json', ?, 1, 1)`, acc.ID, time.Now().Add(time.Hour).Unix()); err != nil {
		t.Fatalf("seed corrupt session: %v", err)
	}
	if _, err := db.GetSession(ctx, acc.ID, ""); !errors.Is(err, store.ErrSessionCorrupt) {
		t.Fatalf("GetSession() error = %v, want store.ErrSessionCorrupt", err)
	}
}

func TestCompleteManualAuthClassification(t *testing.T) {
	// Explicit rejection by command stays ErrAuthRejected.
	_, err := completeManualAuth(shortlinkPacket{Cmd: 0x1234}, &manualAuthTemp{})
	if !errors.Is(err, ErrAuthRejected) {
		t.Fatalf("wrong cmd error = %v, want ErrAuthRejected", err)
	}
	if errors.Is(err, ErrProtocol) {
		t.Fatalf("wrong cmd error = %v, must not be ErrProtocol", err)
	}

	// Undecryptable / unparsable answer is ErrProtocol, never ErrAuthRejected.
	_, err = completeManualAuth(shortlinkPacket{Cmd: cmdManualAuth, Body: []byte("garbage")}, &manualAuthTemp{})
	if !errors.Is(err, ErrProtocol) {
		t.Fatalf("garbage body error = %v, want ErrProtocol", err)
	}
	if errors.Is(err, ErrAuthRejected) {
		t.Fatalf("garbage body error = %v, must not be ErrAuthRejected (would trigger refresh/expired)", err)
	}
}
