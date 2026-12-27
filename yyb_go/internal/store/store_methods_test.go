package store

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"
)

func strPtr(s string) *string { return &s }

func TestAccountLifecycleAndResolution(t *testing.T) {
	ctx := context.Background()
	db, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer db.Close()

	acc, err := db.UpsertAccount(ctx, "openid-1", "lb-1", strPtr("alias"), strPtr("nick"), strPtr("avatar"),
		map[string]any{"nick_name": "nick"}, map[string]any{"accesstoken": "at"}, strPtr("alive"))
	if err != nil {
		t.Fatalf("UpsertAccount: %v", err)
	}
	if acc.ID == 0 || acc.OpenID != "openid-1" || acc.LoginBuffer != "lb-1" ||
		acc.Nickname == nil || *acc.Nickname != "nick" || acc.Avatar == nil || *acc.Avatar != "avatar" ||
		acc.Status == nil || *acc.Status != "alive" || acc.UserInfo["nick_name"] != "nick" ||
		acc.Credentials["accesstoken"] != "at" || acc.CreatedAt == 0 || acc.UpdatedAt == 0 {
		t.Fatalf("UpsertAccount returned %+v", acc)
	}

	// Re-upserting the same openid updates in place.
	acc2, err := db.UpsertAccount(ctx, "openid-1", "lb-2", nil, nil, nil, nil, nil, nil)
	if err != nil || acc2.ID != acc.ID || acc2.LoginBuffer != "lb-2" || acc2.Nickname != nil || acc2.Status != nil {
		t.Fatalf("UpsertAccount(update) = (%+v, %v)", acc2, err)
	}

	// UIN lookup and resolve by UIN / ID / openid.
	if err := db.SetAccountUIN(ctx, acc.ID, 123456789012345); err != nil {
		t.Fatalf("SetAccountUIN: %v", err)
	}
	byUIN, err := db.GetAccountByUIN(ctx, 123456789012345)
	if err != nil || byUIN.ID != acc.ID || byUIN.UIN == nil || *byUIN.UIN != 123456789012345 {
		t.Fatalf("GetAccountByUIN = (%+v, %v)", byUIN, err)
	}
	if got, err := db.ResolveAccount(ctx, "123456789012345"); err != nil || got.ID != acc.ID {
		t.Fatalf("ResolveAccount(uin) = (%+v, %v)", got, err)
	}
	if got, err := db.ResolveAccount(ctx, "1"); err != nil || got.ID != acc.ID {
		t.Fatalf("ResolveAccount(id) = (%+v, %v)", got, err)
	}
	if got, err := db.ResolveAccount(ctx, "openid-1"); err != nil || got.ID != acc.ID {
		t.Fatalf("ResolveAccount(openid) = (%+v, %v)", got, err)
	}
	if _, err := db.ResolveAccount(ctx, ""); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("ResolveAccount(empty) err = %v, want ErrNoRows", err)
	}
	if _, err := db.ResolveAccount(ctx, "missing-openid"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("ResolveAccount(missing) err = %v, want ErrNoRows", err)
	}
	if _, err := db.GetAccount(ctx, 9999); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("GetAccount(missing) err = %v, want ErrNoRows", err)
	}

	// Account mutations.
	if err := db.SetAccountProfile(ctx, acc.ID, strPtr("new-nick"), strPtr("new-avatar"), map[string]any{"k": "v"}); err != nil {
		t.Fatalf("SetAccountProfile: %v", err)
	}
	if err := db.SetAccountCredential(ctx, acc.ID, "lb-new", map[string]any{"accesstoken": "at2"}); err != nil {
		t.Fatalf("SetAccountCredential: %v", err)
	}
	if err := db.SetAccountStatus(ctx, acc.ID, "expired"); err != nil {
		t.Fatalf("SetAccountStatus: %v", err)
	}
	got, err := db.GetAccount(ctx, acc.ID)
	if err != nil {
		t.Fatal(err)
	}
	if *got.Nickname != "new-nick" || *got.Avatar != "new-avatar" || got.UserInfo["k"] != "v" ||
		got.LoginBuffer != "lb-new" || got.Credentials["accesstoken"] != "at2" ||
		*got.Status != "expired" || got.LastCheckedAt == nil {
		t.Fatalf("account after mutations = %+v", got)
	}

	// Second account and listing order.
	second, err := db.UpsertAccount(ctx, "openid-2", "lb", nil, nil, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	list, err := db.ListAccounts(ctx)
	if err != nil || len(list) != 2 || list[0].ID != acc.ID || list[1].ID != second.ID {
		t.Fatalf("ListAccounts = (%d, %v)", len(list), err)
	}
	pub := list[0].Public()
	if pub.ID != acc.ID || pub.OpenID != "openid-1" || pub.UIN == nil || *pub.UIN != 123456789012345 {
		t.Fatalf("Public = %+v", pub)
	}

	// Delete.
	if err := db.DeleteAccount(ctx, second.ID); err != nil {
		t.Fatalf("DeleteAccount: %v", err)
	}
	if _, err := db.GetAccount(ctx, second.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("GetAccount(deleted) err = %v", err)
	}

	// JSON marshal failures surface as errors.
	bad := map[string]any{"bad": make(chan int)}
	if _, err := db.UpsertAccount(ctx, "x", "lb", nil, nil, nil, bad, nil, nil); err == nil {
		t.Fatal("UpsertAccount(bad userInfo) = nil error")
	}
	if _, err := db.UpsertAccount(ctx, "x", "lb", nil, nil, nil, nil, bad, nil); err == nil {
		t.Fatal("UpsertAccount(bad credentials) = nil error")
	}
	if err := db.SetAccountProfile(ctx, acc.ID, nil, nil, bad); err == nil {
		t.Fatal("SetAccountProfile(bad userInfo) = nil error")
	}
	if err := db.SetAccountCredential(ctx, acc.ID, "lb", bad); err == nil {
		t.Fatal("SetAccountCredential(bad credentials) = nil error")
	}
}

func TestSessionsAndSettings(t *testing.T) {
	ctx := context.Background()
	db, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	acc, err := db.UpsertAccount(ctx, "openid-1", "lb", nil, nil, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Settings.
	if _, err := db.GetSetting(ctx, "missing"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("GetSetting(missing) err = %v", err)
	}
	if err := db.SetSetting(ctx, "k", "v1"); err != nil {
		t.Fatalf("SetSetting: %v", err)
	}
	if v, err := db.GetSetting(ctx, "k"); err != nil || v != "v1" {
		t.Fatalf("GetSetting = (%q, %v)", v, err)
	}
	if err := db.SetSetting(ctx, "k", "v2"); err != nil {
		t.Fatalf("SetSetting(update): %v", err)
	}
	if v, err := db.EnsureSetting(ctx, "k", "ignored"); err != nil || v != "v2" {
		t.Fatalf("EnsureSetting(existing) = (%q, %v)", v, err)
	}
	if v, err := db.EnsureSetting(ctx, "new-key", "seed"); err != nil || v != "seed" {
		t.Fatalf("EnsureSetting(new) = (%q, %v)", v, err)
	}

	// Sessions: insert, update, expiry and purge.
	expires := time.Now().Add(time.Hour).Unix()
	if err := db.PutSession(ctx, acc.ID, nil, map[string]any{"n": "1"}, expires, ""); err != nil {
		t.Fatalf("PutSession: %v", err)
	}
	uin := int64(123456789012345)
	if err := db.PutSession(ctx, acc.ID, &uin, map[string]any{"n": "2"}, expires, ""); err != nil {
		t.Fatalf("PutSession(upsert): %v", err)
	}
	row, err := db.GetSession(ctx, acc.ID, "")
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	if row.UIN == nil || *row.UIN != uin || row.SessionBlob["n"] != "2" || row.ExpiresAt != expires {
		t.Fatalf("GetSession = %+v", row)
	}
	// Proxy-scoped key.
	if err := db.PutSession(ctx, acc.ID, nil, map[string]any{"n": "proxy"}, expires, "socks5://p:1"); err != nil {
		t.Fatal(err)
	}
	if row, err := db.GetSession(ctx, acc.ID, "socks5://p:1"); err != nil || row.SessionBlob["n"] != "proxy" {
		t.Fatalf("GetSession(proxy) = (%+v, %v)", row, err)
	}
	if err := db.InvalidateSession(ctx, acc.ID, ""); err != nil {
		t.Fatalf("InvalidateSession: %v", err)
	}
	if _, err := db.GetSession(ctx, acc.ID, ""); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("GetSession(invalidated) err = %v", err)
	}
	// Expired row is invisible and purged.
	if err := db.PutSession(ctx, acc.ID, nil, map[string]any{"n": "old"}, time.Now().Add(-time.Minute).Unix(), "old"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetSession(ctx, acc.ID, "old"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("GetSession(expired) err = %v", err)
	}
	n, err := db.PurgeExpiredSessions(ctx)
	if err != nil || n != 1 {
		t.Fatalf("PurgeExpiredSessions = (%d, %v), want 1", n, err)
	}
	// Unsupported values fail marshal.
	if err := db.PutSession(ctx, acc.ID, nil, map[string]any{"bad": make(chan int)}, expires, ""); err == nil {
		t.Fatal("PutSession(bad blob) = nil error")
	}
}

func TestIsDigits(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{"", false}, {"0", true}, {"123456", true}, {"12a", false}, {"-1", false}, {" 1", false},
	} {
		if got := isDigits(tc.in); got != tc.want {
			t.Fatalf("isDigits(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}
