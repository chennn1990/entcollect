// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License;
// you may not use this file except in compliance with the Elastic License.

package okta_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/elastic/entcollect"
	"github.com/elastic/entcollect/idset"
	"github.com/elastic/entcollect/provider/okta"
)

func TestFullSync_UsersWithBulkFetchGroups(t *testing.T) {
	now := time.Now()
	fs := &fakeOktaServer{
		users: []okta.User{
			{ID: "u1", Status: "ACTIVE", LastUpdated: now, Profile: map[string]any{"login": "alice@example.com"}},
			{ID: "u2", Status: "ACTIVE", LastUpdated: now, Profile: map[string]any{"login": "bob@example.com"}},
		},
		groups: []okta.Group{
			{ID: "g1", Profile: map[string]any{"name": "Engineering"}},
			{ID: "g2", Profile: map[string]any{"name": "Admin"}},
		},
		members: map[string][]string{
			"g1": {"u1", "u2"},
			"g2": {"u1"},
		},
	}

	p, _ := newTestProvider(t, fs)
	store := newMemStore()

	docs := collectDocs(t.Context(), t, p, store, true)

	userDocs := filterByKind(docs, entcollect.KindUser)
	if len(userDocs) != 2 {
		t.Fatalf("got %d user docs; want 2", len(userDocs))
	}

	for _, doc := range userDocs {
		if doc.Action != entcollect.ActionDiscovered {
			t.Errorf("user %s Action = %v; want ActionDiscovered", doc.ID, doc.Action)
		}
		if doc.Fields["user.id"] != doc.ID {
			t.Errorf("user %s user.id = %v; want %s", doc.ID, doc.Fields["user.id"], doc.ID)
		}
		groups, ok := doc.Fields["groups"].([]okta.Group)
		if !ok {
			t.Fatalf("user %s groups field is %T, want []okta.Group", doc.ID, doc.Fields["groups"])
		}
		switch doc.ID {
		case "u1":
			if len(groups) != 2 {
				t.Errorf("u1 has %d groups; want 2", len(groups))
			}
		case "u2":
			if len(groups) != 1 {
				t.Errorf("u2 has %d groups; want 1", len(groups))
			}
		}
	}

	var cursor time.Time
	if err := store.Get("okta.cursor.user.last_sync", &cursor); err != nil {
		t.Errorf("get cursor: %v", err)
	}
	if cursor.IsZero() {
		t.Error("cursor is zero")
	}
}

func TestFullSync_SubsequentRun(t *testing.T) {
	now := time.Now()
	fs := &fakeOktaServer{
		users: []okta.User{
			{ID: "u1", Status: "ACTIVE", LastUpdated: now},
		},
	}

	p, _ := newTestProvider(t, fs)
	store := newMemStore()

	collectDocs(t.Context(), t, p, store, true)

	docs := collectDocs(t.Context(), t, p, store, true)
	userDocs := filterByKind(docs, entcollect.KindUser)
	if len(userDocs) != 1 {
		t.Fatalf("got %d user docs; want 1", len(userDocs))
	}
	if userDocs[0].Action != entcollect.ActionModified {
		t.Errorf("Action = %v; want ActionModified", userDocs[0].Action)
	}
}

func TestFullSync_Deletion(t *testing.T) {
	now := time.Now()
	fs := &fakeOktaServer{
		users: []okta.User{
			{ID: "u1", Status: "ACTIVE", LastUpdated: now},
			{ID: "u2", Status: "ACTIVE", LastUpdated: now},
		},
	}

	p, _ := newTestProvider(t, fs)
	store := newMemStore()

	collectDocs(t.Context(), t, p, store, true)

	// Remove u2 from the API.
	fs.users = []okta.User{
		{ID: "u1", Status: "ACTIVE", LastUpdated: now},
	}

	docs := collectDocs(t.Context(), t, p, store, true)

	ids := make(map[string]entcollect.Action, len(docs))
	for _, d := range docs {
		ids[d.ID] = d.Action
	}

	if ids["u1"] != entcollect.ActionModified {
		t.Errorf("u1 Action = %v; want ActionModified", ids["u1"])
	}
	if ids["u2"] != entcollect.ActionDeleted {
		t.Errorf("u2 Action = %v; want ActionDeleted", ids["u2"])
	}
}

func TestFullSync_DeprovisionedUser(t *testing.T) {
	now := time.Now()
	fs := &fakeOktaServer{
		users: []okta.User{
			{ID: "u1", Status: "ACTIVE", LastUpdated: now},
			{ID: "u2", Status: "DEPROVISIONED", LastUpdated: now},
		},
	}

	p, _ := newTestProvider(t, fs)
	store := newMemStore()

	docs := collectDocs(t.Context(), t, p, store, true)

	userDocs := filterByKind(docs, entcollect.KindUser)
	if len(userDocs) != 2 {
		t.Fatalf("got %d user docs; want 2 (DEPROVISIONED users are normal entities)", len(userDocs))
	}

	for _, doc := range userDocs {
		if doc.Action != entcollect.ActionDiscovered {
			t.Errorf("user %s Action = %v; want ActionDiscovered (DEPROVISIONED is not a deletion)", doc.ID, doc.Action)
		}
		u, ok := doc.Fields["okta"].(okta.User)
		if !ok {
			continue
		}
		if doc.ID == "u2" && u.Status != "DEPROVISIONED" {
			t.Errorf("u2 status = %q; want DEPROVISIONED", u.Status)
		}
	}
}

func TestFullSync_Supervises(t *testing.T) {
	now := time.Now()
	fs := &fakeOktaServer{
		users: []okta.User{
			{ID: "mgr1", Status: "ACTIVE", LastUpdated: now, Profile: map[string]any{"login": "manager@example.com", "email": "manager@example.com"}},
			{ID: "rep1", Status: "ACTIVE", LastUpdated: now, Profile: map[string]any{"login": "report1@example.com", "email": "report1@example.com", "managerId": "mgr1"}},
			{ID: "rep2", Status: "ACTIVE", LastUpdated: now, Profile: map[string]any{"login": "report2@example.com", "email": "report2@example.com", "managerId": "mgr1"}},
		},
	}

	srv := httptest.NewTLSServer(fs.handler(t))
	t.Cleanup(srv.Close)

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}

	cfg := okta.DefaultConfig()
	cfg.Domain = u.Host
	cfg.Token = "test-token"
	cfg.LimitFixed = intPtr(1000)
	cfg.EnrichWith = []string{"groups", "supervises"}

	p := okta.NewWithClient(cfg, srv.Client())
	store := newMemStore()

	docs := collectDocs(t.Context(), t, p, store, true)

	for _, doc := range filterByKind(docs, entcollect.KindUser) {
		if doc.ID == "mgr1" {
			subs, ok := doc.Fields["supervises"].([]okta.SupervisedUser)
			if !ok {
				t.Fatalf("mgr1 supervises field is %T; want []okta.SupervisedUser", doc.Fields["supervises"])
			}
			if len(subs) != 2 {
				t.Errorf("mgr1 has %d supervised users; want 2", len(subs))
			}
		}
		if doc.ID == "rep1" || doc.ID == "rep2" {
			if doc.Fields["supervises"] != nil {
				t.Errorf("report %s should not have supervises field", doc.ID)
			}
		}
	}
}

func TestFullSync_DatasetUsers(t *testing.T) {
	now := time.Now()
	fs := &fakeOktaServer{
		users:   []okta.User{{ID: "u1", Status: "ACTIVE", LastUpdated: now}},
		devices: []okta.Device{{ID: "d1", Status: "ACTIVE"}},
	}

	srv := httptest.NewTLSServer(fs.handler(t))
	t.Cleanup(srv.Close)

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}

	cfg := okta.DefaultConfig()
	cfg.Domain = u.Host
	cfg.Token = "test-token"
	cfg.LimitFixed = intPtr(1000)
	cfg.Dataset = "users"

	p := okta.NewWithClient(cfg, srv.Client())
	store := newMemStore()

	docs := collectDocs(t.Context(), t, p, store, true)

	if devDocs := filterByKind(docs, entcollect.KindDevice); len(devDocs) != 0 {
		t.Errorf("got %d device docs; want 0 (dataset=users should skip devices)", len(devDocs))
	}
	if userDocs := filterByKind(docs, entcollect.KindUser); len(userDocs) != 1 {
		t.Errorf("got %d user docs; want 1", len(userDocs))
	}
}

func TestFullSync_DomainWithScheme(t *testing.T) {
	now := time.Now()
	fs := &fakeOktaServer{
		users: []okta.User{{ID: "u1", Status: "ACTIVE", LastUpdated: now}},
	}

	srv := httptest.NewTLSServer(fs.handler(t))
	t.Cleanup(srv.Close)

	cfg := okta.DefaultConfig()
	cfg.Domain = strings.Replace(srv.URL, "https://", "HTTPS://", 1)
	cfg.Token = "test-token"
	cfg.LimitFixed = intPtr(1000)
	cfg.Dataset = "users"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() with domain %q: %v", cfg.Domain, err)
	}

	p := okta.NewWithClient(cfg, srv.Client())
	docs := collectDocs(t.Context(), t, p, newMemStore(), true)

	if userDocs := filterByKind(docs, entcollect.KindUser); len(userDocs) != 1 {
		t.Errorf("got %d user docs; want 1", len(userDocs))
	}
}

func TestFullSync_DatasetDevices(t *testing.T) {
	now := time.Now()
	fs := &fakeOktaServer{
		users:    []okta.User{{ID: "u1", Status: "ACTIVE", LastUpdated: now}},
		devices:  []okta.Device{{ID: "d1", Status: "ACTIVE"}},
		devUsers: map[string][]okta.User{"d1": {{ID: "u1"}}},
	}

	srv := httptest.NewTLSServer(fs.handler(t))
	t.Cleanup(srv.Close)

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}

	cfg := okta.DefaultConfig()
	cfg.Domain = u.Host
	cfg.Token = "test-token"
	cfg.LimitFixed = intPtr(1000)
	cfg.Dataset = "devices"

	p := okta.NewWithClient(cfg, srv.Client())
	store := newMemStore()

	docs := collectDocs(t.Context(), t, p, store, true)

	if userDocs := filterByKind(docs, entcollect.KindUser); len(userDocs) != 0 {
		t.Errorf("got %d user docs; want 0 (dataset=devices should skip users)", len(userDocs))
	}
	devDocs := filterByKind(docs, entcollect.KindDevice)
	if len(devDocs) != 1 {
		t.Fatalf("got %d device docs; want 1", len(devDocs))
	}
	if devDocs[0].Fields["device.id"] != "d1" {
		t.Errorf("device.id = %v; want d1", devDocs[0].Fields["device.id"])
	}
}

func TestFullSync_DeviceDeletion(t *testing.T) {
	fs := &fakeOktaServer{
		devices: []okta.Device{
			{ID: "d1", Status: "ACTIVE"},
			{ID: "d2", Status: "ACTIVE"},
		},
		devUsers: map[string][]okta.User{},
	}

	srv := httptest.NewTLSServer(fs.handler(t))
	t.Cleanup(srv.Close)

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}

	cfg := okta.DefaultConfig()
	cfg.Domain = u.Host
	cfg.Token = "test-token"
	cfg.LimitFixed = intPtr(1000)
	cfg.Dataset = "devices"

	p := okta.NewWithClient(cfg, srv.Client())
	store := newMemStore()

	collectDocs(t.Context(), t, p, store, true)

	// Remove d2
	fs.devices = []okta.Device{{ID: "d1", Status: "ACTIVE"}}

	docs := collectDocs(t.Context(), t, p, store, true)
	ids := make(map[string]entcollect.Action, len(docs))
	for _, d := range docs {
		ids[d.ID] = d.Action
	}
	if ids["d1"] != entcollect.ActionModified {
		t.Errorf("d1 Action = %v; want ActionModified", ids["d1"])
	}
	if ids["d2"] != entcollect.ActionDeleted {
		t.Errorf("d2 Action = %v; want ActionDeleted", ids["d2"])
	}
}

// TestFullSync_OAuth2TokenRetry checks that a failed request for the OAuth2
// token, including the first one, is retried when the failure may be
// transient, and fails the sync at once when the token endpoint rejects
// the credentials.
func TestFullSync_OAuth2TokenRetry(t *testing.T) {
	okta.SetFastRetry(t)
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	jwk, err := jose.JSONWebKey{Key: priv, KeyID: "test", Algorithm: "RS256", Use: "sig"}.MarshalJSON()
	if err != nil {
		t.Fatalf("marshal JWK: %v", err)
	}
	publicJWK, err := jose.JSONWebKey{Key: &priv.PublicKey, KeyID: "test", Algorithm: "RS256", Use: "sig"}.MarshalJSON()
	if err != nil {
		t.Fatalf("marshal public JWK: %v", err)
	}

	for _, test := range []struct {
		name         string
		jwk          json.RawMessage // nil for a client secret
		tokenStatus  []int
		tokenReset   bool
		wantErr      string
		wantRequests int64
	}{
		{name: "jwk_transient", jwk: jwk, tokenStatus: []int{http.StatusServiceUnavailable, http.StatusServiceUnavailable}, wantRequests: 3},
		// The first 429 gives a rate limit reset, so the retry after it
		// waits and is not counted as an attempt. Without that, the five
		// 429s would use up all five attempts.
		{name: "jwk_too_many_requests", jwk: jwk, tokenStatus: slices.Repeat([]int{http.StatusTooManyRequests}, 5), tokenReset: true, wantRequests: 6},
		// The second 401 would make a wrong retry fail too, so only the
		// request count shows it.
		{name: "jwk_rejected", jwk: jwk, tokenStatus: []int{http.StatusUnauthorized, http.StatusUnauthorized}, wantErr: "exchange JWT for bearer token", wantRequests: 1},
		{name: "jwk_unusable", jwk: publicJWK, wantErr: "auth: generate JWT", wantRequests: 0},
		{name: "secret_transient", tokenStatus: []int{http.StatusServiceUnavailable}, wantRequests: 2},
		{name: "secret_too_many_requests", tokenStatus: []int{http.StatusTooManyRequests}, wantRequests: 2},
		{name: "secret_rejected", tokenStatus: []int{http.StatusUnauthorized, http.StatusUnauthorized}, wantErr: "token exchange failed: HTTP 401", wantRequests: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			fs := &fakeOktaServer{
				users:       []okta.User{{ID: "u1", Status: "ACTIVE"}},
				devUsers:    map[string][]okta.User{},
				tokenStatus: test.tokenStatus,
				tokenReset:  test.tokenReset,
				onRequest: func(r *http.Request) {
					if r.URL.Path == "/oauth2/v1/token" {
						return
					}
					const want = "Bearer test-access-token"
					if got := r.Header.Get("Authorization"); got != want {
						t.Errorf("%s request Authorization = %q; want %q", r.URL.Path, got, want)
					}
				},
			}
			srv := httptest.NewTLSServer(fs.handler(t))
			t.Cleanup(srv.Close)
			u, err := url.Parse(srv.URL)
			if err != nil {
				t.Fatalf("parse server URL: %v", err)
			}
			cfg := okta.DefaultConfig()
			cfg.Domain = u.Host
			cfg.LimitFixed = intPtr(1000)
			cfg.Dataset = "users"
			cfg.OAuth2 = &okta.OAuth2Config{
				ClientID: "client",
				TokenURL: srv.URL + "/oauth2/v1/token",
				Scopes:   []string{"okta.users.read"},
			}
			if test.jwk != nil {
				cfg.OAuth2.JWK = test.jwk
			} else {
				cfg.OAuth2.ClientSecret = "secret"
			}
			p := okta.NewWithClient(cfg, srv.Client())

			pub := func(context.Context, entcollect.Document) error { return nil }
			err = p.FullSync(t.Context(), newMemStore(), pub, slog.New(slog.DiscardHandler))
			switch {
			case test.wantErr == "" && err != nil:
				t.Errorf("FullSync error = %v; want none", err)
			case test.wantErr != "" && (err == nil || !strings.Contains(err.Error(), test.wantErr)):
				t.Errorf("FullSync error = %v; want one containing %q", err, test.wantErr)
			}
			if got := fs.tokenRequests.Load(); got != test.wantRequests {
				t.Errorf("got %d token requests; want %d", got, test.wantRequests)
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
			fs := &fakeOktaServer{
				users:    []okta.User{{ID: "u1", Status: "ACTIVE"}, {ID: "u2", Status: "ACTIVE"}},
				devices:  []okta.Device{{ID: "d1", Status: "ACTIVE"}, {ID: "d2", Status: "ACTIVE"}},
				devUsers: map[string][]okta.User{},
			}
			srv := httptest.NewTLSServer(fs.handler(t))
			t.Cleanup(srv.Close)
			u, err := url.Parse(srv.URL)
			if err != nil {
				t.Fatalf("parse server URL: %v", err)
			}
			cfg := okta.DefaultConfig()
			cfg.Domain = u.Host
			cfg.Token = "test-token"
			cfg.LimitFixed = intPtr(1000)
			cfg.Dataset = "all"
			p := okta.NewWithClient(cfg, srv.Client())
			store := newMemStore()
			collectDocs(t.Context(), t, p, store, true)

			// Empty one kind, and remove one entity of the other.
			if kind == "users" {
				fs.users = nil
				fs.devices = fs.devices[:1]
			} else {
				fs.devices = nil
				fs.users = fs.users[:1]
			}
			var deleted []string
			pub := func(_ context.Context, doc entcollect.Document) error {
				if doc.Action == entcollect.ActionDeleted {
					deleted = append(deleted, doc.ID)
				}
				return nil
			}
			err = p.FullSync(t.Context(), store, pub, slog.New(slog.DiscardHandler))
			if !errors.Is(err, idset.ErrEmptied) {
				t.Errorf("FullSync error = %v; want %v", err, idset.ErrEmptied)
			}
			if len(deleted) != 0 {
				t.Errorf("deleted %v; want none", deleted)
			}
		})
	}
}

// TestDeviceDeletedDuringSync checks that a device deleted between the
// device listing and its users request, which then returns 404, is
// skipped and does not end the sync.
func TestDeviceDeletedDuringSync(t *testing.T) {
	fs := &fakeOktaServer{
		devices: []okta.Device{
			{ID: "d1", Status: "ACTIVE"},
			{ID: "d2", Status: "ACTIVE"},
		},
		devUsers: map[string][]okta.User{},
	}
	p, _ := newTestProvider(t, fs)
	store := newMemStore()

	collectDocs(t.Context(), t, p, store, true)

	fs.fail = map[string]int{"/api/v1/devices/d2/users": http.StatusNotFound}
	for _, full := range []bool{false, true} {
		// collectDocs fails the test if the sync returns an error.
		docs := collectDocs(t.Context(), t, p, store, full)
		got := make(map[string]entcollect.Action, len(docs))
		for _, d := range filterByKind(docs, entcollect.KindDevice) {
			got[d.ID] = d.Action
		}
		want := map[string]entcollect.Action{"d1": entcollect.ActionModified}
		if full {
			// The full sync reports the deletion of a device an earlier
			// sync saw.
			want["d2"] = entcollect.ActionDeleted
		}
		if !maps.Equal(got, want) {
			t.Errorf("full=%t: device actions = %v; want %v", full, got, want)
		}
	}
}

func TestIncrementalSync_PerUserGroups(t *testing.T) {
	now := time.Now()
	fs := &fakeOktaServer{
		users: []okta.User{
			{ID: "u1", Status: "ACTIVE", LastUpdated: now, Profile: map[string]any{"login": "alice@example.com"}},
		},
		groups: []okta.Group{
			{ID: "g1", Profile: map[string]any{"name": "Engineering"}},
		},
		members: map[string][]string{"g1": {"u1"}},
	}

	p, _ := newTestProvider(t, fs)
	store := newMemStore()

	// Run full sync first to establish cursor.
	collectDocs(t.Context(), t, p, store, true)

	// Add a new user that will appear in incremental.
	fs.users = append(fs.users, okta.User{
		ID: "u3", Status: "ACTIVE", LastUpdated: now.Add(time.Hour),
		Profile: map[string]any{"login": "charlie@example.com"},
	})
	fs.members["g1"] = append(fs.members["g1"], "u3")

	docs := collectDocs(t.Context(), t, p, store, false)

	userDocs := filterByKind(docs, entcollect.KindUser)
	// Incremental returns all users matching the search filter.
	// The exact count depends on the mock's filtering, but all
	// should have Action=ActionModified (incremental always uses Modified).
	for _, doc := range userDocs {
		if doc.Action != entcollect.ActionModified {
			t.Errorf("user %s Action = %v; want ActionModified (incremental)", doc.ID, doc.Action)
		}
		if _, ok := doc.Fields["groups"]; !ok {
			t.Errorf("user %s missing groups field (per-user group resolution)", doc.ID)
		}
	}

	var cursor time.Time
	if err := store.Get("okta.cursor.user.last_update", &cursor); err != nil {
		t.Errorf("get last_update cursor: %v", err)
	}
	if cursor.IsZero() {
		t.Errorf("last_update cursor is zero")
	}
}

// TestFullSync_EnrichmentFailureIncomplete checks that an enrichment
// request that keeps failing makes the sync report an IncompleteError,
// while still publishing every user and saving the sync state.
func TestFullSync_EnrichmentFailureIncomplete(t *testing.T) {
	okta.SetFastRetry(t)
	// A 403 is a lasting failure, such as a token without the scope; it is
	// reported as incomplete too.
	for _, status := range []int{http.StatusServiceUnavailable, http.StatusForbidden} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			testFullSyncEnrichmentFailureIncomplete(t, status)
		})
	}
}

func testFullSyncEnrichmentFailureIncomplete(t *testing.T, status int) {
	now := time.Now()
	fs := &fakeOktaServer{
		users: []okta.User{
			{ID: "u1", Status: "ACTIVE", LastUpdated: now},
			{ID: "u2", Status: "ACTIVE", LastUpdated: now},
		},
		fail: map[string]int{
			"/api/v1/users/u1/factors": status,
		},
	}

	srv := httptest.NewTLSServer(fs.handler(t))
	t.Cleanup(srv.Close)

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}

	cfg := okta.DefaultConfig()
	cfg.Domain = u.Host
	cfg.Token = "test-token"
	cfg.LimitFixed = intPtr(1000)
	cfg.Dataset = "users"
	cfg.EnrichWith = []string{"factors"}

	p := okta.NewWithClient(cfg, srv.Client())
	store := newMemStore()
	var docs []entcollect.Document
	pub := func(_ context.Context, doc entcollect.Document) error {
		docs = append(docs, doc)
		return nil
	}
	log := slog.New(slog.NewTextHandler(newTestLogWriter(t), nil))

	err = p.FullSync(t.Context(), store, pub, log)
	var incomplete *entcollect.IncompleteError
	if !errors.As(err, &incomplete) {
		t.Fatalf("FullSync error = %v; want *entcollect.IncompleteError", err)
	}
	if !strings.Contains(err.Error(), "factors for user u1") {
		t.Errorf("FullSync error = %q; want it to name the failed request", err)
	}
	if got := len(filterByKind(docs, entcollect.KindUser)); got != 2 {
		t.Errorf("published %d users; want 2", got)
	}
	var cursor time.Time
	if err := store.Get("okta.cursor.user.last_sync", &cursor); err != nil {
		t.Errorf("user cursor not saved: %v", err)
	}
}

func TestFullSync_EnrichmentSkipsDeletedEntities(t *testing.T) {
	now := time.Now()
	fs := &fakeOktaServer{
		users: []okta.User{
			{ID: "u1", Status: "ACTIVE", LastUpdated: now},
			{ID: "u2", Status: "ACTIVE", LastUpdated: now},
		},
		roles: map[string][]okta.Role{
			"u1": {{ID: "ra1", RoleID: "cr-deleted", Type: "CUSTOM", Label: "Deleted role"}},
			"u2": {{ID: "ra2", RoleID: "cr-live", Type: "CUSTOM", Label: "Live role"}},
		},
		perms: map[string][]okta.Permission{
			"cr-live": {{Label: "okta.users.read"}},
		},
		// u1 was deleted between the bulk user fetch and its factors
		// enrichment call, and u1's custom role definition was deleted:
		// both enrichment calls return 404.
		fail: map[string]int{
			"/api/v1/users/u1/factors":                 http.StatusNotFound,
			"/api/v1/iam/roles/cr-deleted/permissions": http.StatusNotFound,
		},
	}

	srv := httptest.NewTLSServer(fs.handler(t))
	t.Cleanup(srv.Close)

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}

	cfg := okta.DefaultConfig()
	cfg.Domain = u.Host
	cfg.Token = "test-token"
	cfg.LimitFixed = intPtr(1000)
	cfg.Dataset = "users"
	cfg.EnrichWith = []string{"factors", "roles", "permissions"}

	p := okta.NewWithClient(cfg, srv.Client())
	store := newMemStore()

	// collectDocs fails the test on any error, so this also checks that a
	// 404 does not make the sync incomplete.
	docs := collectDocs(t.Context(), t, p, store, true)

	userDocs := filterByKind(docs, entcollect.KindUser)
	if len(userDocs) != 2 {
		t.Fatalf("got %d user docs; want 2 (enrichment failures must not abort the sync)", len(userDocs))
	}
	for _, doc := range userDocs {
		roles, ok := doc.Fields["roles"].([]okta.Role)
		if !ok || len(roles) != 1 {
			t.Errorf("user %s roles = %v; want 1 role", doc.ID, doc.Fields["roles"])
			continue
		}
		switch doc.ID {
		case "u1":
			if _, ok := doc.Fields["factors"]; ok {
				t.Errorf("user u1 has factors field; want enrichment skipped")
			}
			if len(roles[0].Permissions) != 0 {
				t.Errorf("user u1 role permissions = %v; want none (enrichment skipped)", roles[0].Permissions)
			}
		case "u2":
			if _, ok := doc.Fields["factors"]; !ok {
				t.Errorf("user u2 missing factors field")
			}
			if len(roles[0].Permissions) != 1 {
				t.Errorf("user u2 role permissions = %v; want 1", roles[0].Permissions)
			}
		}
	}
}

func TestIncrementalSync_EnrichmentFailureIncomplete(t *testing.T) {
	okta.SetFastRetry(t)
	now := time.Now()
	fs := &fakeOktaServer{
		users: []okta.User{
			{ID: "u1", Status: "ACTIVE", LastUpdated: now},
			{ID: "u2", Status: "ACTIVE", LastUpdated: now},
		},
		groups:  []okta.Group{{ID: "g1", Profile: map[string]any{"name": "Engineering"}}},
		members: map[string][]string{"g1": {"u1", "u2"}},
		fail:    map[string]int{"/api/v1/users/u1/groups": http.StatusServiceUnavailable},
	}

	p, _ := newTestProvider(t, fs)
	store := newMemStore()
	var docs []entcollect.Document
	pub := func(_ context.Context, doc entcollect.Document) error {
		docs = append(docs, doc)
		return nil
	}
	log := slog.New(slog.NewTextHandler(newTestLogWriter(t), nil))

	err := p.IncrementalSync(t.Context(), store, pub, log)
	var incomplete *entcollect.IncompleteError
	if !errors.As(err, &incomplete) {
		t.Fatalf("IncrementalSync error = %v; want *entcollect.IncompleteError", err)
	}
	if !strings.Contains(err.Error(), "groups for user u1") {
		t.Errorf("IncrementalSync error = %q; want it to name the failed request", err)
	}
	if got := len(filterByKind(docs, entcollect.KindUser)); got != 2 {
		t.Errorf("published %d users; want 2", got)
	}
	var cursor time.Time
	if err := store.Get("okta.cursor.user.last_update", &cursor); err != nil {
		t.Errorf("user cursor not saved: %v", err)
	}
}

// TestIncrementalSync_GroupsRetryBudget checks that per-user groups
// requests in an incremental sync share the enrichment retry budget.
func TestIncrementalSync_GroupsRetryBudget(t *testing.T) {
	okta.SetFastRetry(t)
	now := time.Now()
	const users = 30
	fs := &fakeOktaServer{fail: map[string]int{}}
	for i := range users {
		id := fmt.Sprintf("u%d", i)
		fs.users = append(fs.users, okta.User{ID: id, Status: "ACTIVE", LastUpdated: now})
		fs.fail["/api/v1/users/"+id+"/groups"] = http.StatusServiceUnavailable
	}
	var groupRequests atomic.Int32
	fs.onRequest = func(r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/groups") && strings.HasPrefix(r.URL.Path, "/api/v1/users/") {
			groupRequests.Add(1)
		}
	}

	p, _ := newTestProvider(t, fs)
	pub := func(context.Context, entcollect.Document) error { return nil }
	log := slog.New(slog.NewTextHandler(newTestLogWriter(t), nil))
	err := p.IncrementalSync(t.Context(), newMemStore(), pub, log)
	if !errors.As(err, new(*entcollect.IncompleteError)) {
		t.Errorf("IncrementalSync error = %v; want *entcollect.IncompleteError", err)
	}
	if got, want := groupRequests.Load(), int32(users+20); got != want {
		t.Errorf("got %d groups requests for %d users; want %d (one each plus the retry budget of 20)", got, users, want)
	}
}

func TestIncrementalSync_GroupsEnrichmentSkipsDeletedUser(t *testing.T) {
	now := time.Now()
	fs := &fakeOktaServer{
		users: []okta.User{
			{ID: "u1", Status: "ACTIVE", LastUpdated: now},
			{ID: "u2", Status: "ACTIVE", LastUpdated: now},
		},
		groups:  []okta.Group{{ID: "g1", Profile: map[string]any{"name": "Engineering"}}},
		members: map[string][]string{"g1": {"u1", "u2"}},
		// u1 was deleted between the bulk user fetch and its per-user
		// groups enrichment call.
		fail: map[string]int{"/api/v1/users/u1/groups": http.StatusNotFound},
	}

	p, _ := newTestProvider(t, fs)
	store := newMemStore()

	// collectDocs fails the test on any error, so this also checks that a
	// 404 does not make the sync incomplete.
	docs := collectDocs(t.Context(), t, p, store, false)

	userDocs := filterByKind(docs, entcollect.KindUser)
	if len(userDocs) != 2 {
		t.Fatalf("got %d user docs; want 2 (groups enrichment failure must not abort the sync)", len(userDocs))
	}
	for _, doc := range userDocs {
		_, hasGroups := doc.Fields["groups"]
		switch doc.ID {
		case "u1":
			if hasGroups {
				t.Errorf("user u1 has groups field; want enrichment skipped")
			}
		case "u2":
			if !hasGroups {
				t.Errorf("user u2 missing groups field")
			}
		}
	}
}

func TestFullSync_EnrichmentContextCanceledAborts(t *testing.T) {
	now := time.Now()
	fs := &fakeOktaServer{
		users: []okta.User{
			{ID: "u1", Status: "ACTIVE", LastUpdated: now},
			{ID: "u2", Status: "ACTIVE", LastUpdated: now},
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Cancel the sync context during u1's factors enrichment call. The
	// sync must abort promptly rather than warn-and-continue through
	// the remaining users.
	fs.onRequest = func(r *http.Request) {
		if r.URL.Path == "/api/v1/users/u1/factors" {
			cancel()
		}
	}

	srv := httptest.NewTLSServer(fs.handler(t))
	t.Cleanup(srv.Close)

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}

	cfg := okta.DefaultConfig()
	cfg.Domain = u.Host
	cfg.Token = "test-token"
	cfg.LimitFixed = intPtr(1000)
	cfg.Dataset = "users"
	cfg.EnrichWith = []string{"factors"}

	p := okta.NewWithClient(cfg, srv.Client())
	store := newMemStore()

	log := slog.New(slog.NewTextHandler(newTestLogWriter(t), nil))
	pub := func(context.Context, entcollect.Document) error { return nil }
	err = p.FullSync(ctx, store, pub, log)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("FullSync error = %v; want context.Canceled", err)
	}
}

func TestIncrementalSync_NoIdsetOperations(t *testing.T) {
	now := time.Now()
	fs := &fakeOktaServer{
		users: []okta.User{
			{ID: "u1", Status: "ACTIVE", LastUpdated: now},
			{ID: "u2", Status: "ACTIVE", LastUpdated: now},
		},
	}

	p, _ := newTestProvider(t, fs)
	store := newMemStore()

	// Full sync establishes idset with u1 and u2.
	collectDocs(t.Context(), t, p, store, true)

	// Incremental only sees u1 (u2 unchanged).
	fs.users = []okta.User{
		{ID: "u1", Status: "ACTIVE", LastUpdated: now.Add(time.Hour)},
	}

	docs := collectDocs(t.Context(), t, p, store, false)

	// No deletions should appear — incremental doesn't touch idsets.
	deleted := filterByAction(docs, entcollect.ActionDeleted)
	if len(deleted) != 0 {
		t.Errorf("got %d deleted docs; want 0 (incremental must not emit deletions)", len(deleted))
	}

	// Full sync again — u2 should now be deleted since it's gone from the API.
	docs = collectDocs(t.Context(), t, p, store, true)
	deleted = filterByAction(docs, entcollect.ActionDeleted)
	if len(deleted) != 1 {
		t.Fatalf("got %d deleted docs; want 1", len(deleted))
	}
	if deleted[0].ID != "u2" {
		t.Errorf("deleted ID = %q; want u2", deleted[0].ID)
	}
}

func TestConfig_Validate(t *testing.T) {
	const (
		errDomain   = "okta_domain must be a host name"
		errTokenURL = "oauth2: token_url must be an absolute https URL"
	)
	oauth2 := func(tokenURL string) func(*okta.Config) {
		return func(c *okta.Config) {
			c.Token = ""
			c.OAuth2 = &okta.OAuth2Config{
				ClientID:     "client-id",
				ClientSecret: "client-secret",
				TokenURL:     tokenURL,
				Scopes:       []string{"okta.users.read"},
			}
		}
	}
	tests := []struct {
		name    string
		modify  func(*okta.Config)
		wantErr string
	}{
		{
			name:   "valid with token",
			modify: func(c *okta.Config) {},
		},
		{
			name:    "missing domain",
			modify:  func(c *okta.Config) { c.Domain = "" },
			wantErr: "okta_domain is required",
		},
		{
			name:   "domain_https",
			modify: func(c *okta.Config) { c.Domain = "https://example.okta.com" },
		},
		{
			name:   "domain_https_upper_case",
			modify: func(c *okta.Config) { c.Domain = "HTTPS://example.okta.com" },
		},
		{
			name:   "domain_port",
			modify: func(c *okta.Config) { c.Domain = "example.okta.com:8443" },
		},
		{
			name:   "domain_max_port",
			modify: func(c *okta.Config) { c.Domain = "example.okta.com:65535" },
		},
		{
			name:   "domain_ipv6",
			modify: func(c *okta.Config) { c.Domain = "[::1]" },
		},
		{
			name:   "domain_ipv6_with_port",
			modify: func(c *okta.Config) { c.Domain = "[::1]:8443" },
		},
		{
			name:    "domain_http",
			modify:  func(c *okta.Config) { c.Domain = "http://example.okta.com" },
			wantErr: errDomain,
		},
		{
			name:    "domain_https_only",
			modify:  func(c *okta.Config) { c.Domain = "https://" },
			wantErr: errDomain,
		},
		{
			name:    "domain_port_only",
			modify:  func(c *okta.Config) { c.Domain = ":8443" },
			wantErr: errDomain,
		},
		{
			name:    "domain_empty_port",
			modify:  func(c *okta.Config) { c.Domain = "example.okta.com:" },
			wantErr: errDomain,
		},
		{
			name:    "domain_zero_port",
			modify:  func(c *okta.Config) { c.Domain = "example.okta.com:0" },
			wantErr: errDomain,
		},
		{
			name:    "domain_port_out_of_range",
			modify:  func(c *okta.Config) { c.Domain = "example.okta.com:65536" },
			wantErr: errDomain,
		},
		{
			name:    "domain_ipv6_unbracketed",
			modify:  func(c *okta.Config) { c.Domain = "2001:db8::1" },
			wantErr: errDomain,
		},
		{
			name:    "domain_space",
			modify:  func(c *okta.Config) { c.Domain = "example okta.com" },
			wantErr: errDomain,
		},
		{
			name:    "domain_trailing_slash",
			modify:  func(c *okta.Config) { c.Domain = "https://example.okta.com/" },
			wantErr: errDomain,
		},
		{
			name:    "domain_path",
			modify:  func(c *okta.Config) { c.Domain = "example.okta.com/api" },
			wantErr: errDomain,
		},
		{
			name:    "domain_user_info",
			modify:  func(c *okta.Config) { c.Domain = "user@example.okta.com" },
			wantErr: errDomain,
		},
		{
			name:    "domain_query",
			modify:  func(c *okta.Config) { c.Domain = "example.okta.com?x=1" },
			wantErr: errDomain,
		},
		{
			name:    "domain_double_scheme",
			modify:  func(c *okta.Config) { c.Domain = "https://https://example.okta.com" },
			wantErr: errDomain,
		},
		{
			name:    "no auth",
			modify:  func(c *okta.Config) { c.Token = "" },
			wantErr: "exactly one of okta_token or oauth2 is required",
		},
		{
			name:   "zero_batch_size",
			modify: func(c *okta.Config) { c.BatchSize = 0 },
		},
		{
			name:    "negative_batch_size",
			modify:  func(c *okta.Config) { c.BatchSize = -1 },
			wantErr: "batch_size must not be negative",
		},
		{
			name:   "one_shard",
			modify: func(c *okta.Config) { c.IDSetShards = 1 },
		},
		{
			name:    "zero_shards",
			modify:  func(c *okta.Config) { c.IDSetShards = 0 },
			wantErr: "idset_shards must be at least 1",
		},
		{
			name:    "negative_shards",
			modify:  func(c *okta.Config) { c.IDSetShards = -1 },
			wantErr: "idset_shards must be at least 1",
		},
		{
			name:    "zero_limit_window",
			modify:  func(c *okta.Config) { c.LimitWindow = 0 },
			wantErr: "limit_window must be positive",
		},
		{
			name:    "negative_limit_window",
			modify:  func(c *okta.Config) { c.LimitWindow = -time.Minute },
			wantErr: "limit_window must be positive",
		},
		{
			name:   "one_limit_fixed",
			modify: func(c *okta.Config) { c.LimitFixed = intPtr(1) },
		},
		{
			name:    "zero_limit_fixed",
			modify:  func(c *okta.Config) { c.LimitFixed = intPtr(0) },
			wantErr: "limit_fixed must be positive if set",
		},
		{
			name:    "negative_limit_fixed",
			modify:  func(c *okta.Config) { c.LimitFixed = intPtr(-1) },
			wantErr: "limit_fixed must be positive if set",
		},
		{
			name:    "both auth",
			modify:  func(c *okta.Config) { c.OAuth2 = &okta.OAuth2Config{} },
			wantErr: "cannot specify both okta_token and oauth2",
		},
		{
			name:    "invalid dataset",
			modify:  func(c *okta.Config) { c.Dataset = "invalid" },
			wantErr: "dataset must be",
		},
		{
			name:    "invalid enrichment",
			modify:  func(c *okta.Config) { c.EnrichWith = []string{"bogus"} },
			wantErr: "unknown enrich_with value",
		},
		{
			name:    "sync <= update",
			modify:  func(c *okta.Config) { c.SyncInterval = c.UpdateInterval },
			wantErr: "sync_interval must be greater than update_interval",
		},
		{
			name:   "valid oauth2 with secret",
			modify: oauth2("https://example.okta.com/oauth2/v1/token"),
		},
		{
			name: "valid oauth2 with jwk",
			modify: func(c *okta.Config) {
				c.Token = ""
				c.OAuth2 = &okta.OAuth2Config{
					ClientID: "client-id",
					TokenURL: "https://example.okta.com/oauth2/v1/token",
					Scopes:   []string{"okta.users.read"},
					JWK:      []byte(`{"kty":"RSA"}`),
				}
			},
		},
		{
			name:   "oauth2_token_url_upper_case_scheme",
			modify: oauth2("HTTPS://example.okta.com/oauth2/v1/token"),
		},
		{
			name:    "oauth2_token_url_no_scheme",
			modify:  oauth2("example.okta.com/oauth2/v1/token"),
			wantErr: errTokenURL,
		},
		{
			name:    "oauth2_token_url_http",
			modify:  oauth2("http://example.okta.com/oauth2/v1/token"),
			wantErr: errTokenURL,
		},
		{
			name:    "oauth2_token_url_no_host",
			modify:  oauth2("https:///oauth2/v1/token"),
			wantErr: errTokenURL,
		},
		{
			name:    "oauth2_token_url_unparsable",
			modify:  oauth2("https://example.okta.com:port/oauth2/v1/token"),
			wantErr: errTokenURL,
		},
		{
			name: "oauth2 missing client_id",
			modify: func(c *okta.Config) {
				c.Token = ""
				c.OAuth2 = &okta.OAuth2Config{
					ClientSecret: "secret",
					TokenURL:     "https://example.okta.com/oauth2/v1/token",
					Scopes:       []string{"okta.users.read"},
				}
			},
			wantErr: "oauth2: client_id is required",
		},
		{
			name:    "oauth2 missing token_url",
			modify:  oauth2(""),
			wantErr: "oauth2: token_url is required",
		},
		{
			name: "oauth2 missing scopes",
			modify: func(c *okta.Config) {
				c.Token = ""
				c.OAuth2 = &okta.OAuth2Config{
					ClientID:     "client-id",
					ClientSecret: "secret",
					TokenURL:     "https://example.okta.com/oauth2/v1/token",
				}
			},
			wantErr: "oauth2: scopes is required",
		},
		{
			name: "oauth2 no credentials",
			modify: func(c *okta.Config) {
				c.Token = ""
				c.OAuth2 = &okta.OAuth2Config{
					ClientID: "client-id",
					TokenURL: "https://example.okta.com/oauth2/v1/token",
					Scopes:   []string{"okta.users.read"},
				}
			},
			wantErr: "oauth2: exactly one of client_secret or jwk is required",
		},
		{
			name: "oauth2 both credentials",
			modify: func(c *okta.Config) {
				c.Token = ""
				c.OAuth2 = &okta.OAuth2Config{
					ClientID:     "client-id",
					ClientSecret: "secret",
					TokenURL:     "https://example.okta.com/oauth2/v1/token",
					Scopes:       []string{"okta.users.read"},
					JWK:          []byte(`{"kty":"RSA"}`),
				}
			},
			wantErr: "oauth2: cannot specify both client_secret and jwk",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := okta.DefaultConfig()
			cfg.Domain = "example.okta.com"
			cfg.Token = "test-token"
			tt.modify(&cfg)
			err := cfg.Validate()
			switch {
			case tt.wantErr == "" && err != nil:
				t.Errorf("Validate() = %v; want nil", err)
			case tt.wantErr != "" && err == nil:
				t.Errorf("Validate() = nil; want error containing %q", tt.wantErr)
			case tt.wantErr != "" && !strings.Contains(err.Error(), tt.wantErr):
				t.Errorf("Validate() = %v; want error containing %q", err, tt.wantErr)
			}
		})
	}
}

// Test helpers below.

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

// fakeOktaServer provides configurable mock Okta API responses.
type fakeOktaServer struct {
	users     []okta.User
	groups    []okta.Group
	members   map[string][]string // group ID → user IDs
	devices   []okta.Device
	devUsers  map[string][]okta.User       // device ID → users
	roles     map[string][]okta.Role       // user ID → role assignments
	perms     map[string][]okta.Permission // role ID → permissions
	fail      map[string]int               // URL path → HTTP status to return
	onRequest func(r *http.Request)        // optional hook, called before dispatch
	requests  atomic.Int64

	// tokenStatus holds the status codes of the first token requests to
	// the OAuth2 token endpoint. Later token requests succeed. If
	// tokenReset is set and the first is a 429, it gives a rate limit
	// reset one second ahead.
	tokenStatus   []int
	tokenReset    bool
	tokenRequests atomic.Int64
}

func (fs *fakeOktaServer) resetRequests()      { fs.requests.Store(0) }
func (fs *fakeOktaServer) requestCount() int64 { return fs.requests.Load() }

func (fs *fakeOktaServer) handler(tb testing.TB) http.Handler {
	tb.Helper()
	mux := http.NewServeMux()

	mux.HandleFunc("POST /oauth2/v1/token", func(w http.ResponseWriter, r *http.Request) {
		n := int(fs.tokenRequests.Add(1))
		if n <= len(fs.tokenStatus) {
			code := fs.tokenStatus[n-1]
			if fs.tokenReset && n == 1 && code == http.StatusTooManyRequests {
				now := time.Now()
				w.Header().Set("Date", now.UTC().Format(http.TimeFormat))
				w.Header().Set("X-Rate-Limit-Reset", strconv.FormatInt(now.Unix()+1, 10))
			}
			http.Error(w, http.StatusText(code), code)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"test-access-token","token_type":"Bearer","expires_in":3600}`)
	})

	mux.HandleFunc("GET /api/v1/users", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		err := json.NewEncoder(w).Encode(fs.users)
		if err != nil {
			tb.Errorf("encode users: %v", err)
		}
	})

	mux.HandleFunc("GET /api/v1/groups", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		err := json.NewEncoder(w).Encode(fs.groups)
		if err != nil {
			tb.Errorf("encode groups: %v", err)
		}
	})

	mux.HandleFunc("GET /api/v1/groups/{groupId}/users", func(w http.ResponseWriter, r *http.Request) {
		gid := r.PathValue("groupId")
		memberIDs := fs.members[gid]
		var result []okta.User
		for _, uid := range memberIDs {
			for _, u := range fs.users {
				if u.ID == uid {
					result = append(result, u)
					break
				}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		err := json.NewEncoder(w).Encode(result)
		if err != nil {
			tb.Errorf("encode group members: %v", err)
		}
	})

	mux.HandleFunc("GET /api/v1/users/{userId}/groups", func(w http.ResponseWriter, r *http.Request) {
		uid := r.PathValue("userId")
		var result []okta.Group
		for _, g := range fs.groups {
			for _, mid := range fs.members[g.ID] {
				if mid == uid {
					result = append(result, g)
					break
				}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		err := json.NewEncoder(w).Encode(result)
		if err != nil {
			tb.Errorf("encode user groups: %v", err)
		}
	})

	mux.HandleFunc("GET /api/v1/devices", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		err := json.NewEncoder(w).Encode(fs.devices)
		if err != nil {
			tb.Errorf("encode devices: %v", err)
		}
	})

	mux.HandleFunc("GET /api/v1/devices/{deviceId}/users", func(w http.ResponseWriter, r *http.Request) {
		did := r.PathValue("deviceId")
		users := fs.devUsers[did]
		type wrapped struct {
			User okta.User `json:"user"`
		}
		var result []wrapped
		for _, u := range users {
			result = append(result, wrapped{User: u})
		}
		w.Header().Set("Content-Type", "application/json")
		err := json.NewEncoder(w).Encode(result)
		if err != nil {
			tb.Errorf("encode device users: %v", err)
		}
	})

	mux.HandleFunc("GET /api/v1/users/{userId}/factors", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		err := json.NewEncoder(w).Encode([]okta.Factor{})
		if err != nil {
			tb.Errorf("encode factors: %v", err)
		}
	})

	mux.HandleFunc("GET /api/v1/users/{userId}/roles", func(w http.ResponseWriter, r *http.Request) {
		roles := fs.roles[r.PathValue("userId")]
		if roles == nil {
			roles = []okta.Role{}
		}
		w.Header().Set("Content-Type", "application/json")
		err := json.NewEncoder(w).Encode(roles)
		if err != nil {
			tb.Errorf("encode roles: %v", err)
		}
	})

	mux.HandleFunc("GET /api/v1/iam/roles/{roleId}/permissions", func(w http.ResponseWriter, r *http.Request) {
		perms := fs.perms[r.PathValue("roleId")]
		if perms == nil {
			perms = []okta.Permission{}
		}
		w.Header().Set("Content-Type", "application/json")
		err := json.NewEncoder(w).Encode(map[string][]okta.Permission{"permissions": perms})
		if err != nil {
			tb.Errorf("encode permissions: %v", err)
		}
	})

	mux.HandleFunc("GET /api/v1/users/{userId}/devices", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		err := json.NewEncoder(w).Encode([]okta.Device{})
		if err != nil {
			tb.Errorf("encode user devices: %v", err)
		}
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fs.requests.Add(1)
		if fs.onRequest != nil {
			fs.onRequest(r)
		}
		if status, ok := fs.fail[r.URL.Path]; ok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			fmt.Fprintf(w, `{"errorCode":"E0000007","errorSummary":"Not found: %s"}`, r.URL.Path)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func newTestProvider(t *testing.T, fs *fakeOktaServer) (*okta.Provider, *httptest.Server) {
	t.Helper()
	srv := httptest.NewTLSServer(fs.handler(t))
	t.Cleanup(srv.Close)

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}

	cfg := okta.DefaultConfig()
	cfg.Domain = u.Host
	cfg.Token = "test-token"
	cfg.LimitFixed = intPtr(1000)

	return okta.NewWithClient(cfg, srv.Client()), srv
}

func collectDocs(ctx context.Context, t *testing.T, p *okta.Provider, store entcollect.Store, full bool) []entcollect.Document {
	t.Helper()
	var docs []entcollect.Document
	pub := func(_ context.Context, doc entcollect.Document) error {
		docs = append(docs, doc)
		return nil
	}
	log := slog.New(slog.NewTextHandler(newTestLogWriter(t), nil))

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

type testLogWriter struct{ t *testing.T }

func newTestLogWriter(t *testing.T) *testLogWriter { return &testLogWriter{t: t} }

func (w testLogWriter) Write(p []byte) (int, error) {
	w.t.Log(string(p))
	return len(p), nil
}

func intPtr(i int) *int { return &i }

func filterByKind(docs []entcollect.Document, kind entcollect.EntityKind) []entcollect.Document {
	var result []entcollect.Document
	for _, d := range docs {
		if d.Kind == kind {
			result = append(result, d)
		}
	}
	return result
}

func filterByAction(docs []entcollect.Document, action entcollect.Action) []entcollect.Document {
	var result []entcollect.Document
	for _, d := range docs {
		if d.Action == action {
			result = append(result, d)
		}
	}
	return result
}

func BenchmarkOktaFullSync(b *testing.B) {
	for _, tc := range []struct {
		users  int
		groups int
	}{
		{10, 1},
		{100, 10},
		{1000, 10},
		{1000, 50},
	} {
		name := fmt.Sprintf("users=%d/groups=%d", tc.users, tc.groups)
		b.Run(name, func(b *testing.B) {
			groups, members := generateOktaGroups(tc.groups, tc.users)
			fs := &fakeOktaServer{
				users:   generateOktaUsers(tc.users),
				groups:  groups,
				members: members,
			}
			p := newBenchOktaProvider(b, fs)

			log := slog.New(slog.NewTextHandler(&noopWriter{}, nil))
			ctx := context.Background()

			b.ReportAllocs()
			fs.resetRequests()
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
			b.ReportMetric(float64(fs.requestCount())/float64(b.N), "api-calls/op")
			if len(lastDocs) > 0 {
				total := docFieldsBytes(lastDocs)
				b.ReportMetric(float64(total)/float64(len(lastDocs)), "bytes/doc")
			}
		})
	}
}

func BenchmarkOktaIncrementalSync(b *testing.B) {
	for _, tc := range []struct {
		users  int
		groups int
	}{
		{10, 1},
		{100, 10},
		{1000, 10},
		{1000, 50},
	} {
		name := fmt.Sprintf("users=%d/groups=%d", tc.users, tc.groups)
		b.Run(name, func(b *testing.B) {
			groups, members := generateOktaGroups(tc.groups, tc.users)
			fs := &fakeOktaServer{
				users:   generateOktaUsers(tc.users),
				groups:  groups,
				members: members,
			}
			p := newBenchOktaProvider(b, fs)

			log := slog.New(slog.NewTextHandler(&noopWriter{}, nil))
			ctx := context.Background()

			// Establish initial state.
			store := newMemStore()
			var docs []entcollect.Document
			pub := func(_ context.Context, doc entcollect.Document) error {
				docs = append(docs, doc)
				return nil
			}
			err := p.FullSync(ctx, store, pub, log)
			if err != nil {
				b.Fatal(err)
			}

			b.ReportAllocs()
			fs.resetRequests()
			b.ResetTimer()
			for range b.N {
				docs = docs[:0]
				err = p.IncrementalSync(ctx, store, pub, log)
				if err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(fs.requestCount())/float64(b.N), "api-calls/op")
		})
	}
}

func generateOktaUsers(n int) []okta.User {
	now := time.Now()
	users := make([]okta.User, n)
	for i := range n {
		users[i] = okta.User{
			ID:          fmt.Sprintf("u%d", i),
			Status:      "ACTIVE",
			LastUpdated: now,
			Profile:     map[string]any{"login": fmt.Sprintf("user%d@example.com", i)},
		}
	}
	return users
}

// generateOktaGroups creates nGroups groups and distributes nUsers user IDs
// across them round-robin so each group gets roughly nUsers/nGroups members.
func generateOktaGroups(nGroups, nUsers int) ([]okta.Group, map[string][]string) {
	groups := make([]okta.Group, nGroups)
	members := make(map[string][]string, nGroups)
	for i := range nGroups {
		gid := fmt.Sprintf("g%d", i)
		groups[i] = okta.Group{ID: gid, Profile: map[string]any{"name": fmt.Sprintf("Group %d", i)}}
		ms := make([]string, 0, nUsers/nGroups+1)
		for j := range nUsers {
			if j%nGroups == i {
				ms = append(ms, fmt.Sprintf("u%d", j))
			}
		}
		members[gid] = ms
	}
	return groups, members
}

func newBenchOktaProvider(b *testing.B, fs *fakeOktaServer) *okta.Provider {
	b.Helper()
	srv := httptest.NewTLSServer(fs.handler(b))
	b.Cleanup(srv.Close)

	u, err := url.Parse(srv.URL)
	if err != nil {
		b.Fatalf("parse server URL: %v", err)
	}

	cfg := okta.DefaultConfig()
	cfg.Domain = u.Host
	cfg.Token = "test-token"
	cfg.LimitFixed = intPtr(100000)
	return okta.NewWithClient(cfg, srv.Client())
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
