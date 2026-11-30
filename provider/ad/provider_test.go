// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License;
// you may not use this file except in compliance with the Elastic License.

package ad_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jimlambrt/gldap"

	"github.com/elastic/entcollect"
	"github.com/elastic/entcollect/idset"
	"github.com/elastic/entcollect/provider/ad"
)

func TestFullSync_UsersAndDevices(t *testing.T) {
	fix := &ldapFixture{
		users: []ldapEntry{
			{
				dn: "cn=alice,dc=example,dc=com",
				attrs: map[string][]string{
					"cn":                {"alice"},
					"distinguishedName": {"cn=alice,dc=example,dc=com"},
					"whenChanged":       {"20260101120000.0Z"},
				},
			},
			{
				dn: "cn=bob,dc=example,dc=com",
				attrs: map[string][]string{
					"cn":                {"bob"},
					"distinguishedName": {"cn=bob,dc=example,dc=com"},
					"whenChanged":       {"20260101130000.0Z"},
				},
			},
		},
		devices: []ldapEntry{
			{
				dn: "cn=host1,dc=example,dc=com",
				attrs: map[string][]string{
					"cn":                {"host1"},
					"distinguishedName": {"cn=host1,dc=example,dc=com"},
					"whenChanged":       {"20260101140000.0Z"},
				},
			},
		},
	}

	url := startTestLDAPServer(t, fix)
	p := newTestProvider(t, url)
	store := newMemStore()

	docs := collectDocs(t.Context(), t, p, store, true)

	userDocs := filterByKind(docs, entcollect.KindUser)
	deviceDocs := filterByKind(docs, entcollect.KindDevice)

	if len(userDocs) != 2 {
		t.Fatalf("got %d user docs; want 2", len(userDocs))
	}
	if len(deviceDocs) != 1 {
		t.Fatalf("got %d device docs; want 1", len(deviceDocs))
	}

	for _, doc := range userDocs {
		if doc.Action != entcollect.ActionDiscovered {
			t.Errorf("user %s Action = %v; want ActionDiscovered", doc.ID, doc.Action)
		}
		if doc.Fields["user.id"] != doc.ID {
			t.Errorf("user %s user.id = %v; want %s", doc.ID, doc.Fields["user.id"], doc.ID)
		}
	}

	for _, doc := range deviceDocs {
		if doc.Action != entcollect.ActionDiscovered {
			t.Errorf("device %s Action = %v; want ActionDiscovered", doc.ID, doc.Action)
		}
		if doc.Fields["device.id"] != doc.ID {
			t.Errorf("device %s device.id = %v; want %s", doc.ID, doc.Fields["device.id"], doc.ID)
		}
	}

	// The user cursor should be written.
	var cursor time.Time
	if err := store.Get("ad.cursor.user.when_changed", &cursor); err != nil {
		t.Errorf("get cursor: %v", err)
	}
	if cursor.IsZero() {
		t.Error("cursor is zero")
	}
}

func TestFullSync_SubsequentRun(t *testing.T) {
	fix := &ldapFixture{
		users: []ldapEntry{
			{
				dn: "cn=alice,dc=example,dc=com",
				attrs: map[string][]string{
					"cn":                {"alice"},
					"distinguishedName": {"cn=alice,dc=example,dc=com"},
					"whenChanged":       {"20260101120000.0Z"},
				},
			},
		},
	}

	url := startTestLDAPServer(t, fix)
	p := newTestProvider(t, url)
	store := newMemStore()

	// First run: discovered.
	collectDocs(t.Context(), t, p, store, true)

	// Second run: same entity — modified.
	docs := collectDocs(t.Context(), t, p, store, true)
	userDocs := filterByKind(docs, entcollect.KindUser)
	if len(userDocs) != 1 {
		t.Fatalf("got %d user docs; want 1", len(userDocs))
	}
	if userDocs[0].Action != entcollect.ActionModified {
		t.Errorf("Action = %v; want ActionModified", userDocs[0].Action)
	}
}

func TestFullSync_DeletionDetection(t *testing.T) {
	fix := &ldapFixture{
		users: []ldapEntry{
			{
				dn: "cn=alice,dc=example,dc=com",
				attrs: map[string][]string{
					"cn":                {"alice"},
					"distinguishedName": {"cn=alice,dc=example,dc=com"},
					"whenChanged":       {"20260101120000.0Z"},
				},
			},
			{
				dn: "cn=bob,dc=example,dc=com",
				attrs: map[string][]string{
					"cn":                {"bob"},
					"distinguishedName": {"cn=bob,dc=example,dc=com"},
					"whenChanged":       {"20260101130000.0Z"},
				},
			},
		},
	}

	url := startTestLDAPServer(t, fix)
	p := newTestProvider(t, url)
	store := newMemStore()

	// Run 1: both users present.
	collectDocs(t.Context(), t, p, store, true)

	// Run 2: bob disappears.
	fix.users = fix.users[:1]
	docs := collectDocs(t.Context(), t, p, store, true)

	actions := make(map[string]entcollect.Action)
	for _, d := range docs {
		if d.Kind == entcollect.KindUser {
			actions[d.ID] = d.Action
		}
	}

	if actions["cn=alice,dc=example,dc=com"] != entcollect.ActionModified {
		t.Errorf("alice Action = %v; want ActionModified", actions["cn=alice,dc=example,dc=com"])
	}
	if actions["cn=bob,dc=example,dc=com"] != entcollect.ActionDeleted {
		t.Errorf("bob Action = %v; want ActionDeleted", actions["cn=bob,dc=example,dc=com"])
	}
}

func TestFullSync_DatasetUsers(t *testing.T) {
	fix := &ldapFixture{
		users: []ldapEntry{
			{
				dn: "cn=alice,dc=example,dc=com",
				attrs: map[string][]string{
					"cn":                {"alice"},
					"distinguishedName": {"cn=alice,dc=example,dc=com"},
					"whenChanged":       {"20260101120000.0Z"},
				},
			},
		},
		devices: []ldapEntry{
			{
				dn: "cn=host1,dc=example,dc=com",
				attrs: map[string][]string{
					"cn":                {"host1"},
					"distinguishedName": {"cn=host1,dc=example,dc=com"},
					"whenChanged":       {"20260101140000.0Z"},
				},
			},
		},
	}

	url := startTestLDAPServer(t, fix)

	cfg := ad.DefaultConfig()
	cfg.URL = url
	cfg.BaseDN = "DC=example,DC=com"
	cfg.User = "cn=admin,dc=example,dc=com"
	cfg.Password = "pass"
	cfg.Dataset = "users"
	p, err := ad.New(cfg)
	if err != nil {
		t.Fatalf("ad.New: %v", err)
	}

	store := newMemStore()
	docs := collectDocs(t.Context(), t, p, store, true)

	if deviceDocs := filterByKind(docs, entcollect.KindDevice); len(deviceDocs) != 0 {
		t.Errorf("got %d device docs with dataset=users; want 0", len(deviceDocs))
	}
	if userDocs := filterByKind(docs, entcollect.KindUser); len(userDocs) != 1 {
		t.Errorf("got %d user docs with dataset=users; want 1", len(userDocs))
	}
}

func TestFullSync_DatasetDevices(t *testing.T) {
	fix := &ldapFixture{
		users: []ldapEntry{
			{
				dn: "cn=alice,dc=example,dc=com",
				attrs: map[string][]string{
					"cn":                {"alice"},
					"distinguishedName": {"cn=alice,dc=example,dc=com"},
					"whenChanged":       {"20260101120000.0Z"},
				},
			},
		},
		devices: []ldapEntry{
			{
				dn: "cn=host1,dc=example,dc=com",
				attrs: map[string][]string{
					"cn":                {"host1"},
					"distinguishedName": {"cn=host1,dc=example,dc=com"},
					"whenChanged":       {"20260101140000.0Z"},
				},
			},
		},
	}

	url := startTestLDAPServer(t, fix)

	cfg := ad.DefaultConfig()
	cfg.URL = url
	cfg.BaseDN = "DC=example,DC=com"
	cfg.User = "cn=admin,dc=example,dc=com"
	cfg.Password = "pass"
	cfg.Dataset = "devices"
	p, err := ad.New(cfg)
	if err != nil {
		t.Fatalf("ad.New: %v", err)
	}

	store := newMemStore()
	docs := collectDocs(t.Context(), t, p, store, true)

	if userDocs := filterByKind(docs, entcollect.KindUser); len(userDocs) != 0 {
		t.Errorf("got %d user docs with dataset=devices; want 0", len(userDocs))
	}
	if deviceDocs := filterByKind(docs, entcollect.KindDevice); len(deviceDocs) != 1 {
		t.Errorf("got %d device docs with dataset=devices; want 1", len(deviceDocs))
	}
}

func TestFullSync_EmptyGroups(t *testing.T) {
	fix := &ldapFixture{
		users: []ldapEntry{
			{
				dn: "cn=alice,dc=example,dc=com",
				attrs: map[string][]string{
					"cn":                {"alice"},
					"distinguishedName": {"cn=alice,dc=example,dc=com"},
					"whenChanged":       {"20260101120000.0Z"},
				},
			},
		},
		groups: []ldapEntry{
			{
				dn: "cn=Empty Group,dc=example,dc=com",
				attrs: map[string][]string{
					"cn":                {"Empty Group"},
					"distinguishedName": {"cn=Empty Group,dc=example,dc=com"},
					"whenChanged":       {"20260101100000.0Z"},
				},
			},
		},
	}

	url := startTestLDAPServer(t, fix)

	cfg := ad.DefaultConfig()
	cfg.URL = url
	cfg.BaseDN = "DC=example,DC=com"
	cfg.User = "cn=admin,dc=example,dc=com"
	cfg.Password = "pass"
	cfg.IncludeEmptyGroups = true
	p, err := ad.New(cfg)
	if err != nil {
		t.Fatalf("ad.New: %v", err)
	}

	store := newMemStore()
	docs := collectDocs(t.Context(), t, p, store, true)

	groupDocs := filterByKind(docs, entcollect.KindGroup)
	if len(groupDocs) != 1 {
		t.Fatalf("got %d group docs; want 1", len(groupDocs))
	}
	if groupDocs[0].Fields["group.id"] != "cn=Empty Group,dc=example,dc=com" {
		t.Errorf("group.id = %v; want cn=Empty Group,dc=example,dc=com", groupDocs[0].Fields["group.id"])
	}
}

func TestFullSync_DatasetChangeNoSpuriousDeletions(t *testing.T) {
	fix := &ldapFixture{
		users: []ldapEntry{
			{
				dn: "cn=alice,dc=example,dc=com",
				attrs: map[string][]string{
					"cn":                {"alice"},
					"distinguishedName": {"cn=alice,dc=example,dc=com"},
					"whenChanged":       {"20260101120000.0Z"},
				},
			},
		},
		devices: []ldapEntry{
			{
				dn: "cn=host1,dc=example,dc=com",
				attrs: map[string][]string{
					"cn":                {"host1"},
					"distinguishedName": {"cn=host1,dc=example,dc=com"},
					"whenChanged":       {"20260101140000.0Z"},
				},
			},
		},
	}

	url := startTestLDAPServer(t, fix)
	store := newMemStore()

	// Run 1: sync both users and devices (dataset=all).
	p := newTestProvider(t, url)
	collectDocs(t.Context(), t, p, store, true)

	// Run 2: narrow to dataset=users only. Devices should not be
	// emitted as deleted since the provider is no longer tracking them.
	cfg := ad.DefaultConfig()
	cfg.URL = url
	cfg.BaseDN = "DC=example,DC=com"
	cfg.User = "cn=admin,dc=example,dc=com"
	cfg.Password = "pass"
	cfg.Dataset = "users"
	pUsers, err := ad.New(cfg)
	if err != nil {
		t.Fatalf("ad.New: %v", err)
	}

	docs := collectDocs(t.Context(), t, pUsers, store, true)

	for _, doc := range docs {
		if doc.Kind == entcollect.KindDevice {
			t.Errorf("unexpected device doc %s with action %v; dataset=users should not touch devices", doc.ID, doc.Action)
		}
	}
}

func TestIncrementalSync_NoCursorUsesZero(t *testing.T) {
	fix := &ldapFixture{
		users: []ldapEntry{
			{
				dn: "cn=alice,dc=example,dc=com",
				attrs: map[string][]string{
					"cn":                {"alice"},
					"distinguishedName": {"cn=alice,dc=example,dc=com"},
					"whenChanged":       {"20260101120000.0Z"},
				},
			},
		},
	}

	url := startTestLDAPServer(t, fix)
	p := newTestProvider(t, url)
	store := newMemStore()

	// Incremental with no prior cursor should still fetch.
	docs := collectDocs(t.Context(), t, p, store, false)
	if len(docs) != 1 {
		t.Fatalf("got %d docs; want 1", len(docs))
	}

	// The user cursor should be written.
	var cursor time.Time
	if err := store.Get("ad.cursor.user.when_changed", &cursor); err != nil {
		t.Errorf("get cursor: %v", err)
	}
}

func TestIncrementalSync_NoIdsetSideEffects(t *testing.T) {
	fix := &ldapFixture{
		users: []ldapEntry{
			{
				dn: "cn=alice,dc=example,dc=com",
				attrs: map[string][]string{
					"cn":                {"alice"},
					"distinguishedName": {"cn=alice,dc=example,dc=com"},
					"whenChanged":       {"20260101120000.0Z"},
				},
			},
			{
				dn: "cn=bob,dc=example,dc=com",
				attrs: map[string][]string{
					"cn":                {"bob"},
					"distinguishedName": {"cn=bob,dc=example,dc=com"},
					"whenChanged":       {"20260101130000.0Z"},
				},
			},
		},
	}

	url := startTestLDAPServer(t, fix)
	p := newTestProvider(t, url)
	store := newMemStore()

	// Full sync: establish idsets with both users.
	collectDocs(t.Context(), t, p, store, true)

	// Incremental sync: only alice returned (simulating bob unchanged).
	fix.users = fix.users[:1]
	collectDocs(t.Context(), t, p, store, false)

	// Next full sync: bob disappears for real.
	// If incremental sync had corrupted the idset, bob would not be
	// detected as missing. Restore fixture for full sync to see both
	// initially, then remove bob.
	fix.users = []ldapEntry{
		{
			dn: "cn=alice,dc=example,dc=com",
			attrs: map[string][]string{
				"cn":                {"alice"},
				"distinguishedName": {"cn=alice,dc=example,dc=com"},
				"whenChanged":       {"20260101120000.0Z"},
			},
		},
	}
	docs := collectDocs(t.Context(), t, p, store, true)

	actions := make(map[string]entcollect.Action)
	for _, d := range docs {
		if d.Kind == entcollect.KindUser {
			actions[d.ID] = d.Action
		}
	}

	if actions["cn=bob,dc=example,dc=com"] != entcollect.ActionDeleted {
		t.Errorf("bob Action = %v after full sync; want ActionDeleted (incremental must not corrupt idset)", actions["cn=bob,dc=example,dc=com"])
	}
}

func TestConfigValidation(t *testing.T) {
	tests := []struct {
		name    string
		modify  func(*ad.Config)
		wantErr string
	}{
		{"missing URL", func(c *ad.Config) { c.URL = "" }, "ad_url is required"},
		{"missing BaseDN", func(c *ad.Config) { c.BaseDN = "" }, "ad_base_dn is required"},
		{"missing User", func(c *ad.Config) { c.User = "" }, "ad_user is required"},
		{"missing Password", func(c *ad.Config) { c.Password = "" }, "ad_password is required"},
		{"one_shard", func(c *ad.Config) { c.IDSetShards = 1 }, ""},
		{"zero_shards", func(c *ad.Config) { c.IDSetShards = 0 }, "idset_shards must be at least 1"},
		{"negative_shards", func(c *ad.Config) { c.IDSetShards = -1 }, "idset_shards must be at least 1"},
		{"bad dataset", func(c *ad.Config) { c.Dataset = "invalid" }, "dataset must be"},
		{"bad sync interval", func(c *ad.Config) { c.SyncInterval = 0 }, "sync_interval must be positive"},
		{"bad update interval", func(c *ad.Config) { c.UpdateInterval = 0 }, "update_interval must be positive"},
		{"sync <= update", func(c *ad.Config) { c.SyncInterval = time.Minute; c.UpdateInterval = time.Minute }, "sync_interval must be greater"},
		{"tls_with_ldap", func(c *ad.Config) { c.TLS = &tls.Config{} }, "ad_url does not use ldaps://"},
		{"tls_with_ldaps", func(c *ad.Config) { c.URL = "ldaps://localhost"; c.TLS = &tls.Config{} }, ""},
		{"ldaps_without_tls", func(c *ad.Config) { c.URL = "ldaps://localhost" }, ""},
		{"tls_with_upper_case_ldaps", func(c *ad.Config) { c.URL = "LDAPS://localhost"; c.TLS = &tls.Config{} }, ""},
		{"tls_with_bad_url", func(c *ad.Config) { c.URL = "ldaps://[::1"; c.TLS = &tls.Config{} }, "invalid ad_url"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := ad.DefaultConfig()
			cfg.URL = "ldap://localhost"
			cfg.BaseDN = "DC=example,DC=com"
			cfg.User = "admin"
			cfg.Password = "pass"
			test.modify(&cfg)

			err := cfg.Validate()
			if test.wantErr == "" {
				if err != nil {
					t.Errorf("unexpected validation error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("expected validation error")
			}
			if !strings.Contains(err.Error(), test.wantErr) {
				t.Errorf("error = %q; want containing %q", err.Error(), test.wantErr)
			}
		})
	}
}

func TestFullSync_ConfiguredAttrsHaveIDsAndCursor(t *testing.T) {
	fix := &ldapFixture{
		users: []ldapEntry{
			{
				dn: "cn=alice,dc=example,dc=com",
				attrs: map[string][]string{
					"cn":                {"alice"},
					"distinguishedName": {"cn=alice,dc=example,dc=com"},
					"mail":              {"alice@example.com"},
					"whenChanged":       {"20260101120000.0Z"},
				},
			},
		},
	}

	url := startTestLDAPServer(t, fix)

	cfg := ad.DefaultConfig()
	cfg.URL = url
	cfg.BaseDN = "DC=example,DC=com"
	cfg.User = "cn=admin,dc=example,dc=com"
	cfg.Password = "pass"
	cfg.Dataset = "users"
	cfg.UserAttrs = []string{"cn", "mail"}

	p, err := ad.New(cfg)
	if err != nil {
		t.Fatalf("ad.New: %v", err)
	}

	store := newMemStore()
	docs := collectDocs(t.Context(), t, p, store, true)
	if len(docs) == 0 {
		t.Fatal("expected at least one document")
	}
	for _, doc := range docs {
		if doc.ID == "" {
			t.Error("document has empty ID; distinguishedName should be mandatory")
		}
	}

	var cursor time.Time
	if err := store.Get("ad.cursor.user.when_changed", &cursor); err != nil {
		t.Fatalf("cursor not written: %v", err)
	}
	if cursor.IsZero() {
		t.Error("cursor is zero; whenChanged should be mandatory")
	}
}

// TestFullSync_Cancelled checks that cancelling a sync stops it while it
// waits on a server that never answers.
func TestFullSync_Cancelled(t *testing.T) {
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	read := make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 512)
		if _, err := conn.Read(buf); err != nil {
			return
		}
		close(read)
		_, _ = io.Copy(io.Discard, conn)
	}()

	p := newTestProvider(t, "ldap://"+ln.Addr().String())
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		pub := func(context.Context, entcollect.Document) error { return nil }
		log := slog.New(slog.NewTextHandler(&testLogWriter{t}, nil))
		done <- p.FullSync(ctx, newMemStore(), pub, log)
	}()
	select {
	case <-read:
	case <-time.After(5 * time.Second):
		t.Fatal("server received no request")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("FullSync error = %v; want it to wrap context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("FullSync did not return after cancellation")
	}
}

// TestIncrementalSync_CursorPerKind checks that a user changed before the
// latest device change is still fetched by an incremental sync.
func TestIncrementalSync_CursorPerKind(t *testing.T) {
	fix := &ldapFixture{
		users:   []ldapEntry{testEntry("alice", "20260101120000.0Z")},
		devices: []ldapEntry{testEntry("host1", "20260601120000.0Z")},
	}
	url := startTestLDAPServer(t, fix)
	p := newTestProvider(t, url)
	store := newMemStore()
	collectDocs(t.Context(), t, p, store, true)

	// Bob changes after the last user change, but before the last
	// device change.
	fix.users = append(fix.users, testEntry("bob", "20260301120000.0Z"))
	docs := filterByKind(collectDocs(t.Context(), t, p, store, false), entcollect.KindUser)
	if !slices.ContainsFunc(docs, func(d entcollect.Document) bool { return d.ID == "cn=bob,dc=example,dc=com" }) {
		t.Errorf("incremental sync user docs = %v; want bob", docIDs(docs))
	}
}

// TestIncrementalSync_EmptyGroupCursor checks that an empty group changed
// before the latest device change is still fetched by an incremental sync.
func TestIncrementalSync_EmptyGroupCursor(t *testing.T) {
	fix := &ldapFixture{
		devices: []ldapEntry{testEntry("host1", "20260601120000.0Z")},
		groups:  []ldapEntry{testEntry("one", "20260101120000.0Z")},
	}
	url := startTestLDAPServer(t, fix)
	p := newConfiguredProvider(t, url, func(cfg *ad.Config) { cfg.IncludeEmptyGroups = true })
	store := newMemStore()
	collectDocs(t.Context(), t, p, store, true)
	var cursor time.Time
	if err := store.Get("ad.cursor.group.when_changed", &cursor); err != nil {
		t.Fatalf("group cursor not written: %v", err)
	}
	if want := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC); !cursor.Equal(want) {
		t.Errorf("group cursor = %v; want %v", cursor, want)
	}

	// Group two is created after the last empty group change, but before
	// the last device change.
	fix.groups = append(fix.groups, testEntry("two", "20260301120000.0Z"))
	docs := filterByKind(collectDocs(t.Context(), t, p, store, false), entcollect.KindGroup)
	if !slices.ContainsFunc(docs, func(d entcollect.Document) bool { return d.ID == "cn=two,dc=example,dc=com" }) {
		t.Errorf("incremental sync group docs = %v; want two", docIDs(docs))
	}
}

// TestIncrementalSync_SharedCursorFallback checks that a kind with no
// cursor of its own uses the shared cursor from earlier versions, and that
// a full sync removes the shared cursor.
func TestIncrementalSync_SharedCursorFallback(t *testing.T) {
	fix := &ldapFixture{users: []ldapEntry{testEntry("alice", "20260101120000.0Z")}}
	ts, url := startLDAPServer(t, fix)
	p := newTestProvider(t, url)
	store := newMemStore()
	shared := time.Date(2025, 12, 1, 0, 0, 0, 0, time.UTC)
	if err := store.Set("ad.cursor.when_changed", shared); err != nil {
		t.Fatalf("set shared cursor: %v", err)
	}

	collectDocs(t.Context(), t, p, store, false)
	const want = "(whenChanged>=20251201000000.0Z)"
	if !slices.ContainsFunc(ts.searchLog(), func(r searchRecord) bool {
		return strings.Contains(r.filter, "objectCategory=person") && strings.Contains(r.filter, want)
	}) {
		t.Errorf("no user search with %s; searches: %v", want, ts.searchLog())
	}

	collectDocs(t.Context(), t, p, store, true)
	var got time.Time
	if err := store.Get("ad.cursor.when_changed", &got); !errors.Is(err, entcollect.ErrKeyNotFound) {
		t.Errorf("shared cursor after full sync: got %v, err %v; want not found", got, err)
	}
}

// TestIncrementalSync_ChangedGroupMembersHaveAllGroups checks that a user
// sent again because one of its groups changed lists all its groups.
func TestIncrementalSync_ChangedGroupMembersHaveAllGroups(t *testing.T) {
	// The user cursor is the latest change to alice or her groups, so
	// only the search for members of changed groups finds her, and only
	// group two counts as changed.
	alice := testEntry("alice", "20260101100000.0Z")
	alice.attrs["memberOf"] = []string{"cn=one,dc=example,dc=com", "cn=two,dc=example,dc=com"}
	fix := &ldapFixture{
		users:  []ldapEntry{alice},
		groups: []ldapEntry{testEntry("one", "20260101110000.0Z"), testEntry("two", "20260101120000.0Z")},
	}
	url := startTestLDAPServer(t, fix)
	p := newTestProvider(t, url)
	store := newMemStore()
	collectDocs(t.Context(), t, p, store, true)

	fix.groups[1].attrs["whenChanged"] = []string{"20260601120000.0Z"}
	docs := filterByKind(collectDocs(t.Context(), t, p, store, false), entcollect.KindUser)
	if len(docs) != 1 {
		t.Fatalf("got %d user docs; want alice only: %v", len(docs), docIDs(docs))
	}
	e := docs[0].Fields["activedirectory"].(ad.Entry)
	if len(e.Groups) != 2 {
		t.Errorf("alice has %d groups after a group change; want 2: %v", len(e.Groups), e.Groups)
	}
}

// TestFullSync_GroupMember checks that the member attribute is left out of
// embedded groups unless group_attributes asks for it or
// preserve_group_member_list is set.
func TestFullSync_GroupMember(t *testing.T) {
	for _, test := range []struct {
		name       string
		attr       string // The name the server gives the member attribute.
		attrs      []string
		preserve   bool
		wantMember bool
	}{
		{name: "default", attr: "member", wantMember: false},
		{name: "ranged", attr: "member;range=0-1499", wantMember: false},
		{name: "requested", attr: "member", attrs: []string{"cn", "member"}, wantMember: true},
		{name: "preserved", attr: "member", preserve: true, wantMember: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			alice := testEntry("alice", "20260101120000.0Z")
			alice.attrs["memberOf"] = []string{"cn=one,dc=example,dc=com"}
			grp := testEntry("one", "20260101120000.0Z")
			grp.attrs[test.attr] = []string{alice.dn, "cn=bob,dc=example,dc=com"}
			url := startTestLDAPServer(t, &ldapFixture{users: []ldapEntry{alice}, groups: []ldapEntry{grp}})
			p := newConfiguredProvider(t, url, func(cfg *ad.Config) {
				cfg.GrpAttrs = test.attrs
				cfg.PreserveGroupMemberList = test.preserve
			})

			docs := filterByKind(collectDocs(t.Context(), t, p, newMemStore(), true), entcollect.KindUser)
			if len(docs) != 1 {
				t.Fatalf("got %d user docs; want 1", len(docs))
			}
			groups := docs[0].Fields["activedirectory"].(ad.Entry).Groups
			if len(groups) != 1 {
				t.Fatalf("got %d groups; want 1", len(groups))
			}
			_, gotMember := groups[0].(map[string]any)[test.attr]
			if gotMember != test.wantMember {
				t.Errorf("embedded group has member = %t; want %t", gotMember, test.wantMember)
			}
		})
	}
}

// TestFullSync_EmptyGroupsScope checks that the empty group search stays
// within a base DN that names a container, and is limited to members of a
// base DN that names a group.
func TestFullSync_EmptyGroupsScope(t *testing.T) {
	admins := testEntry("Admins", "20260101120000.0Z")
	admins.dn = "CN=Admins,CN=Users,DC=example,DC=com"
	for _, test := range []struct {
		name       string
		baseDN     string
		wantBase   string
		wantFilter string
	}{
		{
			name:     "container",
			baseDN:   "CN=Users,DC=example,DC=com",
			wantBase: "cn=Users,dc=example,dc=com",
		},
		{
			name:       "group",
			baseDN:     "CN=Admins,CN=Users,DC=example,DC=com",
			wantBase:   "dc=example,dc=com",
			wantFilter: "(memberOf:1.2.840.113556.1.4.1941:=cn=Admins,cn=Users,dc=example,dc=com)",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			ts, url := startLDAPServer(t, &ldapFixture{groups: []ldapEntry{admins}})
			p := newConfiguredProvider(t, url, func(cfg *ad.Config) {
				cfg.BaseDN = test.baseDN
				cfg.IncludeEmptyGroups = true
			})
			collectDocs(t.Context(), t, p, newMemStore(), true)

			searches := ts.searchLog()
			i := slices.IndexFunc(searches, func(r searchRecord) bool { return strings.Contains(r.filter, "!(member=*)") })
			if i < 0 {
				t.Fatalf("no empty group search; searches: %v", searches)
			}
			got := searches[i]
			if got.base != test.wantBase {
				t.Errorf("empty group search base = %q; want %q", got.base, test.wantBase)
			}
			switch {
			case test.wantFilter == "" && strings.Contains(got.filter, "memberOf"):
				t.Errorf("empty group search filter = %q; want no memberOf term", got.filter)
			case test.wantFilter != "" && !strings.Contains(got.filter, test.wantFilter):
				t.Errorf("empty group search filter = %q; want memberOf term %q", got.filter, test.wantFilter)
			}
		})
	}
}

// TestFullSync_GroupCheckError checks that an error checking whether the
// base DN names a group fails the sync, unless the DN does not exist.
func TestFullSync_GroupCheckError(t *testing.T) {
	const base = "CN=Admins,DC=example,DC=com"
	for _, test := range []struct {
		name    string
		code    int
		wantErr bool
	}{
		{name: "busy", code: gldap.ResultBusy, wantErr: true},
		{name: "no_such_object", code: gldap.ResultNoSuchObject, wantErr: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			fix := &ldapFixture{
				users:           []ldapEntry{testEntry("alice", "20260101120000.0Z")},
				baseObjectCodes: map[string]int{base: test.code},
			}
			ts, url := startLDAPServer(t, fix)
			p := newConfiguredProvider(t, url, func(cfg *ad.Config) { cfg.BaseDN = base })

			pub := func(context.Context, entcollect.Document) error { return nil }
			log := slog.New(slog.NewTextHandler(&testLogWriter{t}, nil))
			err := p.FullSync(t.Context(), newMemStore(), pub, log)
			if (err != nil) != test.wantErr {
				t.Fatalf("FullSync error = %v; want error %t", err, test.wantErr)
			}
			if test.wantErr {
				return
			}
			// A DN that does not exist is not a group, so the base DN is
			// searched as it is.
			if !slices.ContainsFunc(ts.searchLog(), func(r searchRecord) bool {
				return strings.Contains(r.filter, "objectCategory=person") && strings.EqualFold(r.base, base)
			}) {
				t.Errorf("no user search of %q; searches: %v", base, ts.searchLog())
			}
		})
	}
}

// TestFullSync_EmptiedFails checks that a full sync that finds no users or
// no devices, after a sync that found some, fails without reporting any
// deletion, including that of an entity of the other kind.
func TestFullSync_EmptiedFails(t *testing.T) {
	for _, kind := range []string{"users", "devices"} {
		t.Run(kind, func(t *testing.T) {
			entry := func(cn string) ldapEntry {
				dn := "cn=" + cn + ",dc=example,dc=com"
				return ldapEntry{dn: dn, attrs: map[string][]string{
					"distinguishedName": {dn},
					"whenChanged":       {"20260101120000.0Z"},
				}}
			}
			fix := &ldapFixture{
				users:   []ldapEntry{entry("alice"), entry("bob")},
				devices: []ldapEntry{entry("host1"), entry("host2")},
			}
			url := startTestLDAPServer(t, fix)
			p := newTestProvider(t, url)
			store := newMemStore()
			collectDocs(t.Context(), t, p, store, true)

			cursors := make(map[string]json.RawMessage)
			for _, k := range []string{"user", "device"} {
				key := "ad.cursor." + k + ".when_changed"
				cursors[key] = store.data[key]
			}

			// Empty one kind, and remove one entity of the other and
			// change the one left, so that its cursor would move.
			if kind == "users" {
				fix.users = nil
				fix.devices = fix.devices[:1]
				fix.devices[0].attrs["whenChanged"] = []string{"20260201120000.0Z"}
			} else {
				fix.devices = nil
				fix.users = fix.users[:1]
				fix.users[0].attrs["whenChanged"] = []string{"20260201120000.0Z"}
			}
			var deleted []string
			pub := func(_ context.Context, doc entcollect.Document) error {
				if doc.Action == entcollect.ActionDeleted {
					deleted = append(deleted, doc.ID)
				}
				return nil
			}
			err := p.FullSync(t.Context(), store, pub, slog.New(slog.NewTextHandler(&testLogWriter{t}, nil)))
			if !errors.Is(err, idset.ErrEmptied) {
				t.Errorf("FullSync error = %v; want %v", err, idset.ErrEmptied)
			}
			if len(deleted) != 0 {
				t.Errorf("deleted %v; want none", deleted)
			}
			for key, want := range cursors {
				if got := store.data[key]; !bytes.Equal(got, want) {
					t.Errorf("%s = %s after failed sync; want %s", key, got, want)
				}
			}
		})
	}
}

// testEntry returns an entry for cn under dc=example,dc=com.
func testEntry(cn, whenChanged string) ldapEntry {
	dn := "cn=" + cn + ",dc=example,dc=com"
	return ldapEntry{dn: dn, attrs: map[string][]string{
		"cn":                {cn},
		"distinguishedName": {dn},
		"whenChanged":       {whenChanged},
	}}
}

func docIDs(docs []entcollect.Document) []string {
	ids := make([]string, len(docs))
	for i, d := range docs {
		ids[i] = d.ID
	}
	return ids
}

// newConfiguredProvider returns a provider like newTestProvider, with its
// configuration changed by set.
func newConfiguredProvider(t *testing.T, url string, set func(*ad.Config)) *ad.Provider {
	t.Helper()
	cfg := ad.DefaultConfig()
	cfg.URL = url
	cfg.BaseDN = "DC=example,DC=com"
	cfg.User = "cn=admin,dc=example,dc=com"
	cfg.Password = "pass"
	set(&cfg)
	p, err := ad.New(cfg)
	if err != nil {
		t.Fatalf("ad.New: %v", err)
	}
	return p
}

func collectDocs(ctx context.Context, t *testing.T, p *ad.Provider, store entcollect.Store, full bool) []entcollect.Document {
	t.Helper()
	var docs []entcollect.Document
	pub := func(_ context.Context, doc entcollect.Document) error {
		docs = append(docs, doc)
		return nil
	}
	log := slog.New(slog.NewTextHandler(&testLogWriter{t}, nil))

	var err error
	if full {
		err = p.FullSync(ctx, store, pub, log)
	} else {
		err = p.IncrementalSync(ctx, store, pub, log)
	}
	if err != nil {
		t.Fatalf("sync: %v", err)
	}
	return docs
}

func newTestProvider(t *testing.T, url string) *ad.Provider {
	t.Helper()
	cfg := ad.DefaultConfig()
	cfg.URL = url
	cfg.BaseDN = "DC=example,DC=com"
	cfg.User = "cn=admin,dc=example,dc=com"
	cfg.Password = "pass"
	p, err := ad.New(cfg)
	if err != nil {
		t.Fatalf("ad.New: %v", err)
	}
	return p
}

func filterByKind(docs []entcollect.Document, kind entcollect.EntityKind) []entcollect.Document {
	var out []entcollect.Document
	for _, d := range docs {
		if d.Kind == kind {
			out = append(out, d)
		}
	}
	return out
}

// startTestLDAPServer is the common-case wrapper for startLDAPServer that
// discards the testLDAPServer handle. Benchmarks that need to count LDAP
// searches use startLDAPServer directly.
func startTestLDAPServer(t *testing.T, fix *ldapFixture) string {
	_, url := startLDAPServer(t, fix)
	return url
}

// startLDAPServer starts a gldap server on a free port using the provided
// fixture data. It returns the server handle (for search counting) and the
// ldap:// URL to connect to.
func startLDAPServer(tb testing.TB, fix *ldapFixture) (*testLDAPServer, string) {
	tb.Helper()

	ts := &testLDAPServer{fix: fix}

	s, err := gldap.NewServer()
	if err != nil {
		tb.Fatalf("gldap new server: %v", err)
	}
	tb.Cleanup(func() { _ = s.Stop() })

	mux, err := gldap.NewMux()
	if err != nil {
		tb.Fatalf("gldap new mux: %v", err)
	}

	err = mux.Bind(func(w *gldap.ResponseWriter, r *gldap.Request) {
		resp := r.NewBindResponse()
		resp.SetResultCode(gldap.ResultSuccess)
		_ = w.Write(resp)
	})
	if err != nil {
		tb.Fatalf("mux bind: %v", err)
	}

	err = mux.Search(ts.searchHandler(tb))
	if err != nil {
		tb.Fatalf("mux search: %v", err)
	}

	err = mux.Unbind(func(w *gldap.ResponseWriter, r *gldap.Request) {})
	if err != nil {
		tb.Fatalf("mux unbind: %v", err)
	}

	err = s.Router(mux)
	if err != nil {
		tb.Fatalf("gldap router: %v", err)
	}

	// Find a free port.
	var lc net.ListenConfig
	ln, err := lc.Listen(tb.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	go func() {
		_ = s.Run(addr)
	}()
	// Wait for server to be ready.
	for i := 0; i < 100; i++ {
		if s.Ready() {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !s.Ready() {
		tb.Fatal("gldap server not ready")
	}

	return ts, "ldap://" + addr
}

func appendUnique(entries []ldapEntry, e ldapEntry) []ldapEntry {
	for _, existing := range entries {
		if existing.dn == e.dn {
			return entries
		}
	}
	return append(entries, e)
}

// testLDAPServer holds a running gldap server and its fixture data. The
// fixture is a pointer so tests can mutate it between sync calls.
type testLDAPServer struct {
	fix      *ldapFixture
	searches atomic.Int64

	mu  sync.Mutex
	log []searchRecord
}

// searchRecord is a search the test LDAP server received.
type searchRecord struct {
	base   string
	scope  gldap.Scope
	filter string
}

// searchLog returns the searches the server has received.
func (s *testLDAPServer) searchLog() []searchRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.log)
}

func (s *testLDAPServer) resetSearches()     { s.searches.Store(0) }
func (s *testLDAPServer) searchCount() int64 { return s.searches.Load() }

// ldapFixture describes the entries the test LDAP server should return.
type ldapFixture struct {
	users   []ldapEntry
	devices []ldapEntry
	groups  []ldapEntry

	// baseObjectCodes holds the result code for a base-object search of
	// a DN. Other base-object searches succeed.
	baseObjectCodes map[string]int
}

type ldapEntry struct {
	dn    string
	attrs map[string][]string
}

func (s *testLDAPServer) searchHandler(t testing.TB) gldap.HandlerFunc {
	t.Helper()
	return func(w *gldap.ResponseWriter, r *gldap.Request) {
		s.searches.Add(1)

		msg, err := r.GetSearchMessage()
		if err != nil {
			t.Errorf("get search message: %v", err)
			return
		}

		filter := msg.Filter
		fix := s.fix
		s.mu.Lock()
		s.log = append(s.log, searchRecord{base: msg.BaseDN, scope: msg.Scope, filter: filter})
		s.mu.Unlock()

		if msg.Scope == gldap.BaseObject {
			// A search of one entry, for example to check whether a DN
			// is a group. DNs compare without regard to case, as in
			// Active Directory.
			code := gldap.ResultSuccess
			for dn, c := range fix.baseObjectCodes {
				if strings.EqualFold(dn, msg.BaseDN) {
					code = c
				}
			}
			if code == gldap.ResultSuccess && strings.Contains(filter, "objectClass=group") {
				for _, g := range fix.groups {
					if strings.EqualFold(g.dn, msg.BaseDN) {
						_ = w.Write(r.NewSearchResponseEntry(g.dn))
					}
				}
			}
			done := r.NewSearchDoneResponse()
			done.SetResultCode(code)
			_ = w.Write(done)
			return
		}

		var results []ldapEntry

		switch {
		case strings.Contains(filter, "objectClass=group") && strings.Contains(filter, "!(member="):
			results = fix.groups
		case strings.Contains(filter, "objectClass=group"):
			for _, g := range fix.groups {
				results = appendUnique(results, g)
			}
		case strings.Contains(filter, "objectClass=computer"):
			results = fix.devices
		case strings.Contains(filter, "objectCategory=person"):
			results = fix.users
		default:
			t.Logf("unhandled filter: %s", filter)
		}
		results = changedSince(results, filter)

		for _, entry := range results {
			e := r.NewSearchResponseEntry(entry.dn)
			for name, vals := range entry.attrs {
				e.AddAttribute(name, vals)
			}
			_ = w.Write(e)
		}

		done := r.NewSearchDoneResponse()
		done.SetResultCode(gldap.ResultSuccess)
		_ = w.Write(done)
	}
}

// changedSince returns the entries that match the whenChanged>= term of
// filter, or all of them if filter has none. Entries without whenChanged
// always match.
func changedSince(entries []ldapEntry, filter string) []ldapEntry {
	m := whenChangedTerm.FindStringSubmatch(filter)
	if m == nil {
		return entries
	}
	var matched []ldapEntry
	for _, e := range entries {
		wc := e.attrs["whenChanged"]
		// The timestamps have the same fixed layout, so they
		// compare as strings.
		if len(wc) == 0 || wc[0] >= m[1] {
			matched = append(matched, e)
		}
	}
	return matched
}

var whenChangedTerm = regexp.MustCompile(`\(whenChanged>=([0-9]{14}\.0Z)\)`)

// memStore is a minimal in-memory entcollect.Store.
type memStore struct {
	data map[string]json.RawMessage
}

func newMemStore() *memStore {
	return &memStore{data: make(map[string]json.RawMessage)}
}

func (m *memStore) Get(key string, dst any) error {
	raw, ok := m.data[key]
	if !ok {
		return fmt.Errorf("memstore get %q: %w", key, entcollect.ErrKeyNotFound)
	}
	return json.Unmarshal(raw, dst)
}

func (m *memStore) Set(key string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	m.data[key] = raw
	return nil
}

func (m *memStore) Delete(key string) error {
	delete(m.data, key)
	return nil
}

func (m *memStore) Each(fn func(string, func(any) error) (bool, error)) error {
	for k, v := range m.data {
		v := v
		cont, err := fn(k, func(dst any) error { return json.Unmarshal(v, dst) })
		if err != nil {
			return err
		}
		if !cont {
			return nil
		}
	}
	return nil
}

type testLogWriter struct{ t *testing.T }

func (w testLogWriter) Write(p []byte) (int, error) {
	w.t.Log(string(p))
	return len(p), nil
}

func BenchmarkADFullSync(b *testing.B) {
	for _, n := range []int{10, 100, 1000} {
		b.Run(fmt.Sprintf("entities=%d", n), func(b *testing.B) {
			fix := &ldapFixture{
				users:   generateLDAPEntries(n, "user"),
				devices: generateLDAPEntries(n/2, "host"),
			}
			ts, url := startLDAPServer(b, fix)
			p := newBenchProvider(b, url)

			log := slog.New(slog.NewTextHandler(&noopWriter{}, nil))
			ctx := context.Background()

			b.ReportAllocs()
			ts.resetSearches()
			b.ResetTimer()
			var lastDocs []entcollect.Document
			for range b.N {
				store := newMemStore()
				lastDocs = lastDocs[:0]
				pub := func(_ context.Context, doc entcollect.Document) error {
					lastDocs = append(lastDocs, doc)
					return nil
				}
				err := p.FullSync(ctx, store, pub, log)
				if err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(ts.searchCount())/float64(b.N), "ldap-searches/op")
			if len(lastDocs) > 0 {
				total := docFieldsBytes(lastDocs)
				b.ReportMetric(float64(total)/float64(len(lastDocs)), "bytes/doc")
			}
		})
	}
}

func BenchmarkADIncrementalSync(b *testing.B) {
	for _, n := range []int{10, 100, 1000} {
		b.Run(fmt.Sprintf("entities=%d", n), func(b *testing.B) {
			fix := &ldapFixture{
				users:   generateLDAPEntries(n, "user"),
				devices: generateLDAPEntries(n/2, "host"),
			}
			ts, url := startLDAPServer(b, fix)
			p := newBenchProvider(b, url)

			log := slog.New(slog.NewTextHandler(&noopWriter{}, nil))
			ctx := context.Background()

			b.ReportAllocs()
			ts.resetSearches()
			b.ResetTimer()
			var lastDocs []entcollect.Document
			for range b.N {
				store := newMemStore()
				lastDocs = lastDocs[:0]
				pub := func(_ context.Context, doc entcollect.Document) error {
					lastDocs = append(lastDocs, doc)
					return nil
				}
				err := p.IncrementalSync(ctx, store, pub, log)
				if err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(ts.searchCount())/float64(b.N), "ldap-searches/op")
			if len(lastDocs) > 0 {
				total := docFieldsBytes(lastDocs)
				b.ReportMetric(float64(total)/float64(len(lastDocs)), "bytes/doc")
			}
		})
	}
}

func generateLDAPEntries(n int, kind string) []ldapEntry {
	entries := make([]ldapEntry, n)
	for i := range n {
		cn := fmt.Sprintf("%s-%06d", kind, i)
		dn := fmt.Sprintf("cn=%s,dc=example,dc=com", cn)
		entries[i] = ldapEntry{
			dn: dn,
			attrs: map[string][]string{
				"cn":                {cn},
				"distinguishedName": {dn},
				"whenChanged":       {"20260101120000.0Z"},
			},
		}
	}
	return entries
}

func newBenchProvider(b *testing.B, url string) *ad.Provider {
	b.Helper()
	cfg := ad.DefaultConfig()
	cfg.URL = url
	cfg.BaseDN = "DC=example,DC=com"
	cfg.User = "cn=admin,dc=example,dc=com"
	cfg.Password = "pass"
	p, err := ad.New(cfg)
	if err != nil {
		b.Fatalf("ad.New: %v", err)
	}
	return p
}

type noopWriter struct{}

func (noopWriter) Write(p []byte) (int, error) { return len(p), nil }

func docFieldsBytes(docs []entcollect.Document) int {
	total := 0
	for _, d := range docs {
		b, _ := json.Marshal(d.Fields)
		total += len(b)
	}
	return total
}
