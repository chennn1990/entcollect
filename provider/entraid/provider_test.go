// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License;
// you may not use this file except in compliance with the Elastic License.

package entraid

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/elastic/entcollect"
)

func TestFullSync_InitialFetch(t *testing.T) {
	srv, cfg := startTestGraph(t, testGraphOpts{
		fullUsers: []json.RawMessage{
			rawUser("u1", map[string]any{"displayName": "Alice"}),
			rawUser("u2", map[string]any{"displayName": "Bob"}),
		},
		fullDevices: []json.RawMessage{
			rawDevice("d1", map[string]any{"displayName": "Laptop"}),
		},
		groups: []Group{
			{ID: "g1", DisplayName: "Engineering"},
		},
		groupMembers: map[string][]Member{
			"g1": {
				{ID: "u1", Type: odataTypeUser},
				{ID: "d1", Type: odataTypeDevice},
			},
		},
		deviceOwners: map[string][]map[string]any{
			"d1": {{"id": "u1", "displayName": "Alice"}},
		},
		deviceUsers: map[string][]map[string]any{},
	})
	defer srv.Close()

	p := NewWithClient(cfg, srv.Client())
	store := newTestStore()
	docs := collectDocs(t.Context(), t, p, store, true)

	if len(docs) != 3 {
		t.Fatalf("got %d docs; want 3 (2 users + 1 device)", len(docs))
	}

	sort.Slice(docs, func(i, j int) bool { return docs[i].ID < docs[j].ID })

	// d1
	if docs[0].ID != "d1" || docs[0].Kind != entcollect.KindDevice {
		t.Errorf("docs[0] = %s/%v; want d1/device", docs[0].ID, docs[0].Kind)
	}
	if docs[0].Action != entcollect.ActionDiscovered {
		t.Errorf("d1 action = %v; want discovered", docs[0].Action)
	}
	dg, ok := docs[0].Fields["device.group"].([]GroupECS)
	if !ok || len(dg) != 1 || dg[0].ID != "g1" {
		t.Errorf("d1 device.group = %v; want [{g1 Engineering}]", docs[0].Fields["device.group"])
	}
	if docs[0].Fields["device.registered_owners"] == nil {
		t.Error("d1 should have registered_owners")
	}

	// u1
	if docs[1].ID != "u1" || docs[1].Action != entcollect.ActionDiscovered {
		t.Errorf("docs[1] = %s/%v; want u1/discovered", docs[1].ID, docs[1].Action)
	}
	ug, ok := docs[1].Fields["user.group"].([]GroupECS)
	if !ok || len(ug) != 1 || ug[0].ID != "g1" {
		t.Errorf("u1 user.group = %v; want [{g1 Engineering}]", docs[1].Fields["user.group"])
	}

	// u2
	if docs[2].ID != "u2" || docs[2].Action != entcollect.ActionDiscovered {
		t.Errorf("docs[2] = %s/%v; want u2/discovered", docs[2].ID, docs[2].Action)
	}
	if docs[2].Fields["user.group"] != nil {
		t.Errorf("u2 should have no group membership, got %v", docs[2].Fields["user.group"])
	}

	// Delta link stored.
	var dl string
	if err := store.Get(keyCursorUsersDelta, &dl); err != nil {
		t.Errorf("load user delta link: %v", err)
	}
	if dl == "" {
		t.Error("user delta link should be stored")
	}
}

func TestIncrementalSync_WithChanges(t *testing.T) {
	srv, cfg := startTestGraph(t, testGraphOpts{
		fullUsers: []json.RawMessage{
			rawUser("u1", map[string]any{"displayName": "Alice"}),
			rawUser("u2", map[string]any{"displayName": "Bob"}),
		},
		deltaUsers: []json.RawMessage{
			rawUser("u1", map[string]any{"displayName": "Alice Updated"}),
			rawRemovedUser("u2"),
		},
		fullDevices: []json.RawMessage{},
		groups: []Group{
			{ID: "g1", DisplayName: "Engineering"},
		},
		groupMembers: map[string][]Member{
			"g1": {{ID: "u1", Type: odataTypeUser}},
		},
		deviceOwners: map[string][]map[string]any{},
		deviceUsers:  map[string][]map[string]any{},
	})
	defer srv.Close()

	p := NewWithClient(cfg, srv.Client())
	store := newTestStore()

	// Full sync first to populate delta links.
	_ = collectDocs(t.Context(), t, p, store, true)

	// Incremental — should get delta results.
	docs := collectDocs(t.Context(), t, p, store, false)

	sort.Slice(docs, func(i, j int) bool { return docs[i].ID < docs[j].ID })
	if len(docs) != 2 {
		t.Fatalf("got %d docs; want 2 changed users", len(docs))
	}

	if docs[0].ID != "u1" || docs[0].Action != entcollect.ActionModified {
		t.Errorf("docs[0] = %s/%v; want u1/modified", docs[0].ID, docs[0].Action)
	}
	if docs[1].ID != "u2" || docs[1].Action != entcollect.ActionDeleted {
		t.Errorf("docs[1] = %s/%v; want u2/deleted", docs[1].ID, docs[1].Action)
	}
}

func TestIncrementalSync_NoChanges(t *testing.T) {
	srv, cfg := startTestGraph(t, testGraphOpts{
		fullUsers:    []json.RawMessage{rawUser("u1", nil)},
		deltaUsers:   []json.RawMessage{},
		fullDevices:  []json.RawMessage{},
		deltaDevices: []json.RawMessage{},
		groups:       []Group{{ID: "g1", DisplayName: "G1"}},
		groupMembers: map[string][]Member{
			"g1": {{ID: "u1", Type: odataTypeUser}},
		},
		deviceOwners: map[string][]map[string]any{},
		deviceUsers:  map[string][]map[string]any{},
	})
	defer srv.Close()

	p := NewWithClient(cfg, srv.Client())
	store := newTestStore()

	_ = collectDocs(t.Context(), t, p, store, true)
	docs := collectDocs(t.Context(), t, p, store, false)

	if len(docs) != 0 {
		t.Errorf("got %d docs; want 0 (no changes)", len(docs))
	}
}

func TestFullSync_TransitiveGroupMembership(t *testing.T) {
	srv, cfg := startTestGraph(t, testGraphOpts{
		fullUsers:   []json.RawMessage{rawUser("u1", nil)},
		fullDevices: []json.RawMessage{},
		groups: []Group{
			{ID: "a", DisplayName: "A"},
			{ID: "b", DisplayName: "B"},
			{ID: "c", DisplayName: "C"},
		},
		groupMembers: map[string][]Member{
			"a": {{ID: "u1", Type: odataTypeUser}},
			"b": {{ID: "a", Type: odataTypeGroup}},
			"c": {{ID: "b", Type: odataTypeGroup}},
		},
		deviceOwners: map[string][]map[string]any{},
		deviceUsers:  map[string][]map[string]any{},
	})
	defer srv.Close()

	p := NewWithClient(cfg, srv.Client())
	store := newTestStore()
	docs := collectDocs(t.Context(), t, p, store, true)

	if len(docs) != 1 {
		t.Fatalf("got %d docs; want 1", len(docs))
	}

	gs, ok := docs[0].Fields["user.group"].([]GroupECS)
	if !ok {
		t.Fatalf("user.group is %T; want []GroupECS", docs[0].Fields["user.group"])
	}
	sortGroups(gs)
	ids := groupIDs(gs)
	want := []string{"a", "b", "c"}
	if len(ids) != 3 {
		t.Fatalf("transitive groups = %v; want %v", ids, want)
	}
	for i := range ids {
		if ids[i] != want[i] {
			t.Errorf("groups[%d] = %s; want %s", i, ids[i], want[i])
		}
	}
}

func TestFullSync_EmptyGroupIDSkipped(t *testing.T) {
	srv, cfg := startTestGraph(t, testGraphOpts{
		fullUsers: []json.RawMessage{
			rawUser("u1", map[string]any{"displayName": "Alice"}),
		},
		fullDevices: []json.RawMessage{},
		groups: []Group{
			{ID: "", DisplayName: "Ghost"},
			{ID: "g1", DisplayName: "Engineering"},
		},
		groupMembers: map[string][]Member{
			"g1": {{ID: "u1", Type: odataTypeUser}},
		},
		deviceOwners: map[string][]map[string]any{},
		deviceUsers:  map[string][]map[string]any{},
	})
	defer srv.Close()

	p := NewWithClient(cfg, srv.Client())
	store := newTestStore()
	docs := collectDocs(t.Context(), t, p, store, true)

	if len(docs) != 1 {
		t.Fatalf("got %d docs; want 1", len(docs))
	}
	if docs[0].ID != "u1" {
		t.Errorf("doc ID = %s; want u1", docs[0].ID)
	}
	ug, ok := docs[0].Fields["user.group"].([]GroupECS)
	if !ok || len(ug) != 1 || ug[0].ID != "g1" {
		t.Errorf("u1 user.group = %v; want [{g1 Engineering}]", docs[0].Fields["user.group"])
	}
}

// TestSync_DeletedGroupSkipped checks that a group whose members can't be
// fetched because it was deleted after it was listed is left out of the
// memberships, and that the sync continues.
func TestSync_DeletedGroupSkipped(t *testing.T) {
	srv, cfg := startTestGraph(t, testGraphOpts{
		fullUsers: []json.RawMessage{
			rawUser("u1", map[string]any{"displayName": "Alice"}),
		},
		fullDevices: []json.RawMessage{},
		groups: []Group{
			{ID: "g1", DisplayName: "Engineering"},
			{ID: "g2", DisplayName: "Deleted"},
		},
		groupMembers: map[string][]Member{
			"g1": {{ID: "u1", Type: odataTypeUser}},
		},
		groupStatus:  map[string]int{"g2": http.StatusNotFound},
		deviceOwners: map[string][]map[string]any{},
		deviceUsers:  map[string][]map[string]any{},
	})
	defer srv.Close()

	p := NewWithClient(cfg, srv.Client())
	store := newTestStore()
	docs := collectDocs(t.Context(), t, p, store, true)
	if len(docs) != 1 {
		t.Fatalf("got %d docs; want 1", len(docs))
	}
	ug, ok := docs[0].Fields["user.group"].([]GroupECS)
	if !ok || len(ug) != 1 || ug[0].ID != "g1" {
		t.Errorf("u1 user.group = %v; want [{g1 Engineering}]", docs[0].Fields["user.group"])
	}

	// The incremental sync builds the group graph too. collectDocs fails
	// the test if it returns an error.
	collectDocs(t.Context(), t, p, store, false)
}

// TestSync_SkippedGroupLogLevel checks that a group skipped because its
// members return 404 is logged as a deletion at info level, unless it may
// be a new group that has not replicated or its members were only partly
// fetched, which are logged as warnings. A skipped group that is known to
// be new, or whose members were partly fetched, makes the sync incomplete.
func TestSync_SkippedGroupLogLevel(t *testing.T) {
	old := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name           string
		created        time.Time
		laterPage      bool
		want           string
		wantIncomplete bool
	}{
		{name: "deleted", created: old, want: `level=INFO msg="group deleted during sync, skipping"`},
		{name: "recent", created: time.Now().Add(-5 * time.Minute), want: `level=WARN msg="group not found, it may be new and not yet replicated, skipping group"`, wantIncomplete: true},
		{name: "created_unknown", want: `level=WARN msg="group not found, it may be new and not yet replicated, skipping group"`},
		{name: "later_page", created: old, laterPage: true, want: `level=WARN msg="group members incomplete, skipping group"`, wantIncomplete: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			opts := testGraphOpts{
				fullUsers: []json.RawMessage{
					rawUser("u1", map[string]any{"displayName": "Alice"}),
				},
				// A changed user makes the incremental sync build the
				// membership graph.
				deltaUsers: []json.RawMessage{
					rawUser("u1", map[string]any{"displayName": "Alice"}),
				},
				fullDevices: []json.RawMessage{},
				groups: []Group{
					{ID: "g1", DisplayName: "Engineering"},
					{ID: "g2", DisplayName: "Gone", CreatedDateTime: test.created},
				},
				groupMembers: map[string][]Member{
					"g1": {{ID: "u1", Type: odataTypeUser}},
					"g2": {{ID: "u1", Type: odataTypeUser}},
				},
				deviceOwners: map[string][]map[string]any{},
				deviceUsers:  map[string][]map[string]any{},
			}
			if test.laterPage {
				opts.groupLaterPageStatus = map[string]int{"g2": http.StatusNotFound}
			} else {
				opts.groupStatus = map[string]int{"g2": http.StatusNotFound}
			}
			srv, cfg := startTestGraph(t, opts)
			defer srv.Close()

			var logs strings.Builder
			var docs []entcollect.Document
			pub := func(_ context.Context, doc entcollect.Document) error {
				docs = append(docs, doc)
				return nil
			}
			p := NewWithClient(cfg, srv.Client())
			store := newTestStore()
			log := slog.New(slog.NewTextHandler(&logs, nil))
			err := p.FullSync(t.Context(), store, pub, log)
			checkIncomplete(t, "FullSync", err, test.wantIncomplete)
			if strings.Contains(logs.String(), "created=0001-01-01") {
				t.Errorf("log reports an unknown creation time as a date:\n%s", logs.String())
			}
			if !strings.Contains(logs.String(), test.want) {
				t.Errorf("log does not contain %s:\n%s", test.want, logs.String())
			}
			if len(docs) != 1 {
				t.Fatalf("got %d docs; want 1", len(docs))
			}
			ug, ok := docs[0].Fields["user.group"].([]GroupECS)
			if !ok || len(ug) != 1 || ug[0].ID != "g1" {
				t.Errorf("u1 user.group = %v; want [{g1 Engineering}]", docs[0].Fields["user.group"])
			}

			err = p.IncrementalSync(t.Context(), store, pub, log)
			checkIncomplete(t, "IncrementalSync", err, test.wantIncomplete)
		})
	}
}

// checkIncomplete fails the test unless err is nil, or is an
// *entcollect.IncompleteError when want is true.
func checkIncomplete(t *testing.T, name string, err error, want bool) {
	t.Helper()
	var incomplete *entcollect.IncompleteError
	got := errors.As(err, &incomplete)
	if got != want || (err != nil && !got) {
		t.Fatalf("%s error = %v; want incomplete %t", name, err, want)
	}
}

// TestSync_GroupMembersError checks that an error other than 404 fetching
// a group's members still fails the sync.
func TestSync_GroupMembersError(t *testing.T) {
	srv, cfg := startTestGraph(t, testGraphOpts{
		fullUsers: []json.RawMessage{
			rawUser("u1", map[string]any{"displayName": "Alice"}),
		},
		fullDevices:  []json.RawMessage{},
		groups:       []Group{{ID: "g1", DisplayName: "Engineering"}},
		groupStatus:  map[string]int{"g1": http.StatusForbidden},
		deviceOwners: map[string][]map[string]any{},
		deviceUsers:  map[string][]map[string]any{},
	})
	defer srv.Close()

	p := NewWithClient(cfg, srv.Client())
	pub := func(context.Context, entcollect.Document) error { return nil }
	err := p.FullSync(t.Context(), newTestStore(), pub, slog.New(slog.DiscardHandler))
	if err == nil || !strings.Contains(err.Error(), "members for group g1") {
		t.Errorf("FullSync error = %v; want the error fetching the members of g1", err)
	}
}

func TestIncrementalSync_ExpiredDeltaLink(t *testing.T) {
	var userCalls atomic.Int32
	var srvURL string

	mux := http.NewServeMux()
	mux.HandleFunc("POST /tenant-1/oauth2/v2.0/token", func(w http.ResponseWriter, r *http.Request) {
		err := json.NewEncoder(w).Encode(authTokenResponse{
			AccessToken: "test-token",
			TokenType:   "Bearer",
			ExpiresIn:   3600,
		})
		if err != nil {
			t.Errorf("encode token: %v", err)
		}
	})
	mux.HandleFunc("GET /v1.0/users/delta", func(w http.ResponseWriter, r *http.Request) {
		n := userCalls.Add(1)
		switch n {
		case 1:
			// Full sync: return users with delta link.
			err := json.NewEncoder(w).Encode(deltaResponse[json.RawMessage]{
				Value:     []json.RawMessage{rawUser("u1", nil)},
				DeltaLink: srvURL + "/v1.0/users/delta?$deltatoken=will-expire",
			})
			if err != nil {
				t.Errorf("encode users delta: %v", err)
			}
		case 2:
			// Incremental with "expired" delta link: return 410.
			w.WriteHeader(http.StatusGone)
		case 3:
			// Retry without delta link: return new data.
			err := json.NewEncoder(w).Encode(deltaResponse[json.RawMessage]{
				Value:     []json.RawMessage{rawUser("u1", nil)},
				DeltaLink: srvURL + "/v1.0/users/delta?$deltatoken=fresh",
			})
			if err != nil {
				t.Errorf("encode users delta: %v", err)
			}
		}
	})
	mux.HandleFunc("GET /v1.0/devices/delta", func(w http.ResponseWriter, r *http.Request) {
		err := json.NewEncoder(w).Encode(deltaResponse[json.RawMessage]{
			DeltaLink: srvURL + "/v1.0/devices/delta?$deltatoken=latest",
		})
		if err != nil {
			t.Errorf("encode devices delta: %v", err)
		}
	})
	mux.HandleFunc("GET /v1.0/groups", func(w http.ResponseWriter, r *http.Request) {
		err := json.NewEncoder(w).Encode(deltaResponse[Group]{})
		if err != nil {
			t.Errorf("encode groups: %v", err)
		}
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()
	srvURL = srv.URL

	cfg := DefaultConfig()
	cfg.TenantID = "tenant-1"
	cfg.ClientID = "client-1"
	cfg.ClientSecret = "secret-1"
	cfg.LoginEndpoint = srv.URL
	cfg.APIEndpoint = srv.URL + "/v1.0"

	p := NewWithClient(cfg, srv.Client())
	store := newTestStore()

	_ = collectDocs(t.Context(), t, p, store, true)
	docs := collectDocs(t.Context(), t, p, store, false)

	if len(docs) != 1 {
		t.Fatalf("got %d docs; want 1 (recovered from expired delta link)", len(docs))
	}
}

func TestFullSync_DatasetUsers(t *testing.T) {
	srv, cfg := startTestGraph(t, testGraphOpts{
		fullUsers:    []json.RawMessage{rawUser("u1", nil)},
		fullDevices:  []json.RawMessage{rawDevice("d1", nil)},
		groups:       []Group{},
		groupMembers: map[string][]Member{},
		deviceOwners: map[string][]map[string]any{},
		deviceUsers:  map[string][]map[string]any{},
	})
	defer srv.Close()

	cfg.Dataset = "users"
	p := NewWithClient(cfg, srv.Client())
	store := newTestStore()
	docs := collectDocs(t.Context(), t, p, store, true)

	for _, doc := range docs {
		if doc.Kind != entcollect.KindUser {
			t.Errorf("dataset=users emitted %v; want only users", doc.Kind)
		}
	}
}

func TestFullSync_DatasetDevices(t *testing.T) {
	srv, cfg := startTestGraph(t, testGraphOpts{
		fullUsers:    []json.RawMessage{rawUser("u1", nil)},
		fullDevices:  []json.RawMessage{rawDevice("d1", nil)},
		groups:       []Group{},
		groupMembers: map[string][]Member{},
		deviceOwners: map[string][]map[string]any{},
		deviceUsers:  map[string][]map[string]any{},
	})
	defer srv.Close()

	cfg.Dataset = "devices"
	p := NewWithClient(cfg, srv.Client())
	store := newTestStore()
	docs := collectDocs(t.Context(), t, p, store, true)

	for _, doc := range docs {
		if doc.Kind != entcollect.KindDevice {
			t.Errorf("dataset=devices emitted %v; want only devices", doc.Kind)
		}
	}
}

func TestFullSync_MFAEnrichment(t *testing.T) {
	type mfaEntry struct {
		ID string `json:"id"`
		MFADetails
	}
	srv, cfg := startTestGraph(t, testGraphOpts{
		fullUsers: []json.RawMessage{
			rawUser("u1", map[string]any{"displayName": "Alice"}),
			rawUser("u2", map[string]any{"displayName": "Bob"}),
		},
		fullDevices:  []json.RawMessage{},
		groups:       []Group{},
		groupMembers: map[string][]Member{},
		deviceOwners: map[string][]map[string]any{},
		deviceUsers:  map[string][]map[string]any{},
		mfaResponse: deltaResponse[mfaEntry]{
			Value: []mfaEntry{
				{
					ID: "u1",
					MFADetails: MFADetails{
						IsMFACapable:    true,
						IsMFARegistered: true,
					},
				},
			},
		},
	})
	defer srv.Close()

	cfg.EnrichWith = []string{"mfa"}
	p := NewWithClient(cfg, srv.Client())
	store := newTestStore()
	docs := collectDocs(t.Context(), t, p, store, true)

	if len(docs) != 2 {
		t.Fatalf("got %d docs; want 2", len(docs))
	}

	sort.Slice(docs, func(i, j int) bool { return docs[i].ID < docs[j].ID })

	mfaData, ok := azureAD(t, docs[0])["mfa"].(*MFADetails)
	if !ok {
		t.Fatalf("u1 azure_ad.mfa is %T; want *MFADetails", azureAD(t, docs[0])["mfa"])
	}
	if !mfaData.IsMFACapable {
		t.Error("u1 should be MFA capable")
	}
	if !mfaData.IsMFARegistered {
		t.Error("u1 should be MFA registered")
	}

	if _, ok := azureAD(t, docs[1])["mfa"]; ok {
		t.Error("u2 should have no MFA data")
	}
}

func TestFullSync_SignInActivityEnrichment(t *testing.T) {
	type signInEntry struct {
		ID             string                 `json:"id"`
		SignInActivity *SignInActivityDetails `json:"signInActivity"`
	}
	srv, cfg := startTestGraph(t, testGraphOpts{
		fullUsers: []json.RawMessage{
			rawUser("u1", map[string]any{"displayName": "Alice"}),
			rawUser("u2", map[string]any{"displayName": "Bob"}),
		},
		fullDevices:  []json.RawMessage{},
		groups:       []Group{},
		groupMembers: map[string][]Member{},
		deviceOwners: map[string][]map[string]any{},
		deviceUsers:  map[string][]map[string]any{},
		signInActivityResponse: deltaResponse[signInEntry]{
			Value: []signInEntry{
				{
					ID: "u1",
					SignInActivity: &SignInActivityDetails{
						LastSignInDateTime:               "2024-01-15T08:00:00Z",
						LastSignInRequestID:              "req-1",
						LastNonInteractiveSignInDateTime: "2024-01-15T08:30:00Z",
					},
				},
			},
		},
	})
	defer srv.Close()

	cfg.EnrichWith = []string{"sign_in_activity"}
	p := NewWithClient(cfg, srv.Client())
	store := newTestStore()
	docs := collectDocs(t.Context(), t, p, store, true)

	if len(docs) != 2 {
		t.Fatalf("got %d docs; want 2", len(docs))
	}

	sort.Slice(docs, func(i, j int) bool { return docs[i].ID < docs[j].ID })

	sia, ok := azureAD(t, docs[0])["signInActivity"].(*SignInActivityDetails)
	if !ok {
		t.Fatalf("u1 azure_ad.signInActivity is %T; want *SignInActivityDetails", azureAD(t, docs[0])["signInActivity"])
	}
	if sia.LastSignInDateTime != "2024-01-15T08:00:00Z" {
		t.Errorf("u1 LastSignInDateTime = %q; want 2024-01-15T08:00:00Z", sia.LastSignInDateTime)
	}
	if sia.LastSignInRequestID != "req-1" {
		t.Errorf("u1 LastSignInRequestID = %q; want req-1", sia.LastSignInRequestID)
	}
	if sia.LastNonInteractiveSignInDateTime != "2024-01-15T08:30:00Z" {
		t.Errorf("u1 LastNonInteractiveSignInDateTime = %q; want 2024-01-15T08:30:00Z", sia.LastNonInteractiveSignInDateTime)
	}

	if _, ok := azureAD(t, docs[1])["signInActivity"]; ok {
		t.Error("u2 should have no sign-in activity data")
	}
}

// TestSync_EnrichmentInAzureAD checks that MFA and sign-in activity are
// added inside the user's azure_ad map, next to its Graph fields, in both
// full and incremental syncs. The legacy provider writes them there and
// the Entra ID integration reads them there. A separate dotted key such as
// azure_ad.signInActivity next to the azure_ad map is lost when a
// publisher expands the keys in map order and sets azure_ad second.
func TestSync_EnrichmentInAzureAD(t *testing.T) {
	type mfaEntry struct {
		ID string `json:"id"`
		MFADetails
	}
	type signInEntry struct {
		ID             string                 `json:"id"`
		SignInActivity *SignInActivityDetails `json:"signInActivity"`
	}
	srv, cfg := startTestGraph(t, testGraphOpts{
		fullUsers: []json.RawMessage{
			rawUser("u1", map[string]any{"displayName": "Alice"}),
		},
		deltaUsers: []json.RawMessage{
			rawUser("u1", map[string]any{"displayName": "Alice Updated"}),
		},
		fullDevices:  []json.RawMessage{},
		groups:       []Group{},
		groupMembers: map[string][]Member{},
		deviceOwners: map[string][]map[string]any{},
		deviceUsers:  map[string][]map[string]any{},
		mfaResponse: deltaResponse[mfaEntry]{
			Value: []mfaEntry{{ID: "u1", MFADetails: MFADetails{IsMFARegistered: true}}},
		},
		signInActivityResponse: deltaResponse[signInEntry]{
			Value: []signInEntry{{ID: "u1", SignInActivity: &SignInActivityDetails{LastSignInDateTime: "2024-01-15T08:00:00Z"}}},
		},
	})
	defer srv.Close()

	cfg.EnrichWith = []string{"mfa", "sign_in_activity"}
	p := NewWithClient(cfg, srv.Client())

	for _, tc := range []struct {
		name        string
		full        bool
		displayName string
	}{
		{name: "full", full: true, displayName: "Alice"},
		{name: "incremental", full: false, displayName: "Alice Updated"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := newTestStore()
			if !tc.full {
				// Store the delta links that the incremental sync uses.
				_ = collectDocs(t.Context(), t, p, store, true)
			}
			docs := collectDocs(t.Context(), t, p, store, tc.full)
			if len(docs) != 1 {
				t.Fatalf("got %d docs; want 1", len(docs))
			}
			doc := docs[0]
			for k := range doc.Fields {
				for other := range doc.Fields {
					if strings.HasPrefix(other, k+".") {
						t.Errorf("field %q is set next to its parent %q; the parent can overwrite it", other, k)
					}
				}
			}
			ad := azureAD(t, doc)
			if got := ad["displayName"]; got != tc.displayName {
				t.Errorf("azure_ad.displayName = %v; want %s", got, tc.displayName)
			}
			if m, ok := ad["mfa"].(*MFADetails); !ok || !m.IsMFARegistered {
				t.Errorf("azure_ad.mfa = %#v; want registered MFA details", ad["mfa"])
			}
			if a, ok := ad["signInActivity"].(*SignInActivityDetails); !ok || a.LastSignInDateTime != "2024-01-15T08:00:00Z" {
				t.Errorf("azure_ad.signInActivity = %#v; want last sign-in 2024-01-15T08:00:00Z", ad["signInActivity"])
			}
		})
	}
}

func TestUserAzureADKeepsGraphFields(t *testing.T) {
	u := userEntry{id: "u1", Fields: map[string]any{"displayName": "Alice"}}
	mfa := map[string]*MFADetails{"u1": {IsMFARegistered: true}}
	signIn := map[string]*SignInActivityDetails{"u1": {LastSignInDateTime: "2024-01-15T08:00:00Z"}}

	got := userAzureAD(u, mfa, signIn)
	if len(got) != 3 {
		t.Errorf("userAzureAD returned %v; want displayName, mfa and signInActivity", got)
	}
	if len(u.Fields) != 1 {
		t.Errorf("u.Fields = %v after userAzureAD; want it unchanged", u.Fields)
	}
}

// azureAD returns the azure_ad map of doc.
func azureAD(t *testing.T, doc entcollect.Document) map[string]any {
	t.Helper()
	ad, ok := doc.Fields["azure_ad"].(map[string]any)
	if !ok {
		t.Fatalf("azure_ad is %T; want map[string]any", doc.Fields["azure_ad"])
	}
	return ad
}

func TestPublisherError_StopsSync(t *testing.T) {
	srv, cfg := startTestGraph(t, testGraphOpts{
		fullUsers: []json.RawMessage{
			rawUser("u1", nil),
			rawUser("u2", nil),
		},
		fullDevices:  []json.RawMessage{},
		groups:       []Group{},
		groupMembers: map[string][]Member{},
		deviceOwners: map[string][]map[string]any{},
		deviceUsers:  map[string][]map[string]any{},
	})
	defer srv.Close()

	p := NewWithClient(cfg, srv.Client())
	store := newTestStore()

	pubErr := errors.New("pipeline full")
	pub := func(_ context.Context, doc entcollect.Document) error {
		return pubErr
	}

	err := p.FullSync(t.Context(), store, pub, slog.Default())
	if !errors.Is(err, pubErr) {
		t.Errorf("error = %v; want pipeline full", err)
	}
}

// TestEntraidRateLimitProfile exercises doRequest's 429/Retry-After handling
// under a synthetic throttle policy and reports wall-clock cost for FullSync
// at various group counts. Skipped in short mode because it sleeps on
// Retry-After values.
//
// Throttle policy: 429 with Retry-After: 1s after every throttleEvery requests.
// This is synthetic — Microsoft Graph's actual rate model varies by tenant tier.
func TestEntraidRateLimitProfile(t *testing.T) {
	if testing.Short() {
		t.Skip("rate-limit profile uses real sleeps; run with -short=false")
	}

	const throttleEvery = 50
	const retryAfterSecs = 1

	for _, nGroups := range []int{10, 100} {
		t.Run(fmt.Sprintf("groups=%d", nGroups), func(t *testing.T) {
			groups, members := generateGroups(nGroups, 100)

			var reqCount atomic.Int64
			var srvURL string

			mux := http.NewServeMux()

			throttle := func(next http.HandlerFunc) http.HandlerFunc {
				return func(w http.ResponseWriter, r *http.Request) {
					n := reqCount.Add(1)
					if n%throttleEvery == 0 {
						w.Header().Set("Retry-After", fmt.Sprintf("%d", retryAfterSecs))
						w.WriteHeader(http.StatusTooManyRequests)
						return
					}
					next(w, r)
				}
			}

			mux.HandleFunc("POST /tenant-1/oauth2/v2.0/token", func(w http.ResponseWriter, r *http.Request) {
				err := json.NewEncoder(w).Encode(authTokenResponse{
					AccessToken: "test-token",
					TokenType:   "Bearer",
					ExpiresIn:   3600,
				})
				if err != nil {
					t.Errorf("encode token: %v", err)
				}
			})

			mux.HandleFunc("GET /v1.0/users/delta", throttle(func(w http.ResponseWriter, r *http.Request) {
				users := generateUsers(100)
				err := json.NewEncoder(w).Encode(deltaResponse[json.RawMessage]{
					Value:     users,
					DeltaLink: srvURL + "/v1.0/users/delta?$deltatoken=bench",
				})
				if err != nil {
					t.Errorf("encode users delta: %v", err)
				}
			}))

			mux.HandleFunc("GET /v1.0/devices/delta", throttle(func(w http.ResponseWriter, r *http.Request) {
				err := json.NewEncoder(w).Encode(deltaResponse[json.RawMessage]{
					DeltaLink: srvURL + "/v1.0/devices/delta?$deltatoken=bench",
				})
				if err != nil {
					t.Errorf("encode devices delta: %v", err)
				}
			}))

			mux.HandleFunc("GET /v1.0/groups", throttle(func(w http.ResponseWriter, r *http.Request) {
				err := json.NewEncoder(w).Encode(deltaResponse[Group]{Value: groups})
				if err != nil {
					t.Errorf("encode groups: %v", err)
				}
			}))

			mux.HandleFunc("GET /v1.0/groups/", throttle(func(w http.ResponseWriter, r *http.Request) {
				parts := strings.Split(r.URL.Path, "/")
				if len(parts) < 5 || parts[4] != "members" {
					http.NotFound(w, r)
					return
				}
				groupID := parts[3]
				err := json.NewEncoder(w).Encode(deltaResponse[Member]{Value: members[groupID]})
				if err != nil {
					t.Errorf("encode group members: %v", err)
				}
			}))

			mux.HandleFunc("GET /v1.0/reports/authenticationMethods/userRegistrationDetails", throttle(func(w http.ResponseWriter, r *http.Request) {
				err := json.NewEncoder(w).Encode(deltaResponse[any]{})
				if err != nil {
					t.Errorf("encode mfa response: %v", err)
				}
			}))

			srv := httptest.NewServer(mux)
			defer srv.Close()
			srvURL = srv.URL

			cfg := DefaultConfig()
			cfg.TenantID = "tenant-1"
			cfg.ClientID = "client-1"
			cfg.ClientSecret = "secret-1"
			cfg.LoginEndpoint = srv.URL
			cfg.APIEndpoint = srv.URL + "/v1.0"

			p := NewWithClient(cfg, srv.Client())

			store := newTestStore()
			pub := func(_ context.Context, doc entcollect.Document) error { return nil }
			log := benchLog()

			reqCount.Store(0)
			start := time.Now()
			err := p.FullSync(t.Context(), store, pub, log)
			elapsed := time.Since(start)

			if err != nil {
				t.Fatalf("FullSync failed: %v", err)
			}

			totalReqs := reqCount.Load()
			throttleHits := totalReqs / throttleEvery

			t.Logf("Rate-limit profile (groups=%d):", nGroups)
			t.Logf("  Throttle policy: 429 + Retry-After: %ds every %d requests", retryAfterSecs, throttleEvery)
			t.Logf("  Total requests:  %d", totalReqs)
			t.Logf("  Throttle hits:   %d", throttleHits)
			t.Logf("  Wall-clock time: %s", elapsed)
			t.Logf("  Estimated throttle wait: %s", time.Duration(throttleHits)*time.Duration(retryAfterSecs)*time.Second)
		})
	}
}

// TestEntraidEndToEndSanityCheck performs a single timed FullSync to validate
// that the decomposed scaling model tracks real sync behaviour. This is the
// confer-required sanity check for the scaling table.
func TestEntraidEndToEndSanityCheck(t *testing.T) {
	if testing.Short() {
		t.Skip("end-to-end sanity check; run with -short=false")
	}

	const nUsers = 1000
	const nGroups = 1000

	groups, members := generateGroups(nGroups, nUsers)
	opts := testGraphOpts{
		fullUsers:       generateUsers(nUsers),
		fullDevices:     []json.RawMessage{},
		alwaysFullUsers: true,
		groups:          groups,
		groupMembers:    members,
		deviceOwners:    map[string][]map[string]any{},
		deviceUsers:     map[string][]map[string]any{},
	}
	srv, cfg, rc := startGraph(t, opts)
	defer srv.Close()

	p := NewWithClient(cfg, srv.Client())
	store := newTestStore()

	var docs []entcollect.Document
	pub := func(_ context.Context, doc entcollect.Document) error {
		docs = append(docs, doc)
		return nil
	}
	log := benchLog()

	rc.reset()
	start := time.Now()
	err := p.FullSync(t.Context(), store, pub, log)
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("FullSync failed: %v", err)
	}

	totalBytes := docFieldsBytes(docs)
	avgBytes := totalBytes / len(docs)

	t.Logf("End-to-end sanity check (users=%d, groups=%d, flat):", nUsers, nGroups)
	t.Logf("  Documents published: %d", len(docs))
	t.Logf("  API calls:           %d", rc.total())
	t.Logf("  Wall-clock time:     %s", elapsed)
	t.Logf("  Per-API-call avg:    %s", elapsed/time.Duration(rc.total()))
	t.Logf("  Avg doc size:        %d B", avgBytes)
	t.Logf("  Total doc payload:   %d KB", totalBytes/1024)
}

// BenchmarkEntraidFullSync benchmarks a full sync at varying user/group counts.
func BenchmarkEntraidFullSync(b *testing.B) {
	for _, tc := range []struct {
		users  int
		groups int
	}{
		{100, 10},
		{1000, 10},
		{1000, 100},
		{1000, 1000},
		{1000, 10000},
	} {
		name := fmt.Sprintf("users=%d/groups=%d", tc.users, tc.groups)
		b.Run(name, func(b *testing.B) {
			groups, members := generateGroups(tc.groups, tc.users)
			opts := testGraphOpts{
				fullUsers:       generateUsers(tc.users),
				fullDevices:     []json.RawMessage{},
				alwaysFullUsers: true,
				groups:          groups,
				groupMembers:    members,
				deviceOwners:    map[string][]map[string]any{},
				deviceUsers:     map[string][]map[string]any{},
			}
			srv, cfg, rc := startGraph(b, opts)
			b.Cleanup(srv.Close)

			p := NewWithClient(cfg, srv.Client())
			log := benchLog()
			ctx := b.Context()

			b.ReportAllocs()
			rc.reset()
			b.ResetTimer()
			var lastDocs []entcollect.Document
			for range b.N {
				store := newTestStore()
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
			b.ReportMetric(float64(rc.total())/float64(b.N), "api-calls/op")
			if len(lastDocs) > 0 {
				total := docFieldsBytes(lastDocs)
				b.ReportMetric(float64(total)/float64(len(lastDocs)), "bytes/doc")
			}
		})
	}
}

// BenchmarkEntraidIncrementalSync_NoChange verifies that incremental sync
// with no changes skips the group fetch entirely.
func BenchmarkEntraidIncrementalSync_NoChange(b *testing.B) {
	groups, members := generateGroups(100, 1000)
	opts := testGraphOpts{
		fullUsers:    generateUsers(1000),
		deltaUsers:   []json.RawMessage{},
		fullDevices:  []json.RawMessage{},
		deltaDevices: []json.RawMessage{},
		groups:       groups,
		groupMembers: members,
		deviceOwners: map[string][]map[string]any{},
		deviceUsers:  map[string][]map[string]any{},
	}
	srv, cfg, rc := startGraph(b, opts)
	b.Cleanup(srv.Close)

	p := NewWithClient(cfg, srv.Client())
	log := benchLog()
	ctx := b.Context()

	// Run full sync once to establish delta links.
	store := newTestStore()
	pub := func(_ context.Context, doc entcollect.Document) error { return nil }
	err := p.FullSync(ctx, store, pub, log)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	rc.reset()
	b.ResetTimer()
	for range b.N {
		err = p.IncrementalSync(ctx, store, pub, log)
		if err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(rc.total())/float64(b.N), "api-calls/op")
}

// BenchmarkEntraidIncrementalSync_OneChange measures the cost when a single
// user changes — which triggers full group refetch + graph rebuild.
func BenchmarkEntraidIncrementalSync_OneChange(b *testing.B) {
	for _, nGroups := range []int{10, 100, 1000, 10000} {
		name := fmt.Sprintf("groups=%d", nGroups)
		b.Run(name, func(b *testing.B) {
			groups, members := generateGroups(nGroups, 1000)
			opts := testGraphOpts{
				fullUsers:    generateUsers(1000),
				deltaUsers:   []json.RawMessage{rawUser("u0", map[string]any{"displayName": "User 0 Updated"})},
				fullDevices:  []json.RawMessage{},
				groups:       groups,
				groupMembers: members,
				deviceOwners: map[string][]map[string]any{},
				deviceUsers:  map[string][]map[string]any{},
			}
			srv, cfg, rc := startGraph(b, opts)
			b.Cleanup(srv.Close)

			p := NewWithClient(cfg, srv.Client())
			log := benchLog()
			ctx := b.Context()

			// Establish delta links.
			store := newTestStore()
			pub := func(_ context.Context, doc entcollect.Document) error { return nil }
			err := p.FullSync(ctx, store, pub, log)
			if err != nil {
				b.Fatal(err)
			}

			b.ReportAllocs()
			rc.reset()
			b.ResetTimer()
			for range b.N {
				err = p.IncrementalSync(ctx, store, pub, log)
				if err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(rc.total())/float64(b.N), "api-calls/op")
		})
	}
}

// BenchmarkEntraidIncrementalSync_DeltaCardinality measures incremental
// sync cost at fixed group count with varying numbers of changed users.
// Group refetch + graph rebuild cost should be constant across all delta
// sizes; only delta page count and document publishing vary.
func BenchmarkEntraidIncrementalSync_DeltaCardinality(b *testing.B) {
	const nGroups = 1000
	const nUsers = 1000

	for _, nDelta := range []int{1, 100, 1000} {
		name := fmt.Sprintf("groups=%d/delta=%d", nGroups, nDelta)
		b.Run(name, func(b *testing.B) {
			groups, members := generateGroups(nGroups, nUsers)
			deltaUsers := make([]json.RawMessage, nDelta)
			for i := range nDelta {
				deltaUsers[i] = rawUser(fmt.Sprintf("u%d", i), map[string]any{
					"displayName": fmt.Sprintf("User %d Updated", i),
				})
			}
			opts := testGraphOpts{
				fullUsers:    generateUsers(nUsers),
				deltaUsers:   deltaUsers,
				fullDevices:  []json.RawMessage{},
				groups:       groups,
				groupMembers: members,
				deviceOwners: map[string][]map[string]any{},
				deviceUsers:  map[string][]map[string]any{},
			}
			srv, cfg, rc := startGraph(b, opts)
			b.Cleanup(srv.Close)

			p := NewWithClient(cfg, srv.Client())
			log := benchLog()
			ctx := b.Context()

			// Establish delta links.
			store := newTestStore()
			pub := func(_ context.Context, doc entcollect.Document) error { return nil }
			err := p.FullSync(ctx, store, pub, log)
			if err != nil {
				b.Fatal(err)
			}

			b.ReportAllocs()
			rc.reset()
			b.ResetTimer()
			for range b.N {
				err = p.IncrementalSync(ctx, store, pub, log)
				if err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(rc.total())/float64(b.N), "api-calls/op")
		})
	}
}

func collectDocs(ctx context.Context, t *testing.T, p *Provider, store entcollect.Store, fullSync bool) []entcollect.Document {
	t.Helper()
	var docs []entcollect.Document
	pub := func(_ context.Context, doc entcollect.Document) error {
		docs = append(docs, doc)
		return nil
	}
	var err error
	if fullSync {
		err = p.FullSync(ctx, store, pub, slog.Default())
	} else {
		err = p.IncrementalSync(ctx, store, pub, slog.Default())
	}
	if err != nil {
		t.Fatalf("sync: %v", err)
	}
	return docs
}

// startTestGraph is the common-case wrapper for startGraph that discards the
// request counter. Tests that need to count API calls use startGraph directly.
func startTestGraph(t *testing.T, opts testGraphOpts) (*httptest.Server, Config) {
	srv, cfg, _ := startGraph(t, opts)
	return srv, cfg
}

// requestCounter counts HTTP requests handled by the mock Graph API server.
type requestCounter struct {
	count atomic.Int64
}

func (c *requestCounter) reset()       { c.count.Store(0) }
func (c *requestCounter) total() int64 { return c.count.Load() }

// startGraph starts a mock Graph API server and returns the server, a
// pre-configured Config pointing at it, and a counter that tracks every
// HTTP request the server handles.
func startGraph(tb testing.TB, opts testGraphOpts) (*httptest.Server, Config, *requestCounter) {
	tb.Helper()
	var srvURL string
	rc := &requestCounter{}
	mux := testGraphMux(tb, opts, &srvURL)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc.count.Add(1)
		if code, ok := opts.pathStatus[r.URL.Path]; ok {
			http.Error(w, http.StatusText(code), code)
			return
		}
		mux.ServeHTTP(w, r)
	})
	srv := httptest.NewServer(handler)
	srvURL = srv.URL
	cfg := DefaultConfig()
	cfg.TenantID = "tenant-1"
	cfg.ClientID = "client-1"
	cfg.ClientSecret = "secret-1"
	cfg.LoginEndpoint = srv.URL
	cfg.APIEndpoint = srv.URL + "/v1.0"
	return srv, cfg, rc
}

func rawUser(id string, fields map[string]any) json.RawMessage {
	m := map[string]any{"id": id}
	for k, v := range fields {
		m[k] = v
	}
	b, _ := json.Marshal(m)
	return b
}

func rawRemovedUser(id string) json.RawMessage {
	m := map[string]any{
		"id":       id,
		"@removed": map[string]any{"reason": "deleted"},
	}
	b, _ := json.Marshal(m)
	return b
}

func rawDevice(id string, fields map[string]any) json.RawMessage {
	m := map[string]any{"id": id}
	for k, v := range fields {
		m[k] = v
	}
	b, _ := json.Marshal(m)
	return b
}

type testGraphOpts struct {
	fullUsers    []json.RawMessage
	deltaUsers   []json.RawMessage
	fullDevices  []json.RawMessage
	deltaDevices []json.RawMessage

	alwaysFullUsers   bool
	alwaysFullDevices bool

	groups       []Group
	groupMembers map[string][]Member
	// groupStatus holds the status code of the member requests for a
	// group, if they do not succeed.
	groupStatus map[string]int
	// groupLaterPageStatus holds the status code of the second page of
	// members for a group. The first page succeeds and links to it.
	groupLaterPageStatus map[string]int
	// pathStatus holds the status code of every request for a URL path.
	pathStatus map[string]int

	deviceOwners map[string][]map[string]any
	deviceUsers  map[string][]map[string]any

	mfaResponse            any
	signInActivityResponse any
}

func testGraphMux(t testing.TB, opts testGraphOpts, srvURL *string) *http.ServeMux {
	t.Helper()
	mux := http.NewServeMux()

	deltaLink := func(path string) string {
		return *srvURL + path
	}

	mux.HandleFunc("POST /tenant-1/oauth2/v2.0/token", func(w http.ResponseWriter, r *http.Request) {
		err := json.NewEncoder(w).Encode(authTokenResponse{
			AccessToken: "test-token",
			TokenType:   "Bearer",
			ExpiresIn:   3600,
		})
		if err != nil {
			t.Errorf("encode token: %v", err)
		}
	})

	var userDeltaCalls atomic.Int32
	mux.HandleFunc("GET /v1.0/users/delta", func(w http.ResponseWriter, r *http.Request) {
		n := userDeltaCalls.Add(1)
		var resp deltaResponse[json.RawMessage]
		if n == 1 || opts.alwaysFullUsers {
			resp.Value = opts.fullUsers
			resp.DeltaLink = deltaLink("/v1.0/users/delta?$deltatoken=full")
		} else {
			resp.Value = opts.deltaUsers
			resp.DeltaLink = deltaLink("/v1.0/users/delta?$deltatoken=incr")
		}
		err := json.NewEncoder(w).Encode(resp)
		if err != nil {
			t.Errorf("encode users delta: %v", err)
		}
	})

	var deviceDeltaCalls atomic.Int32
	mux.HandleFunc("GET /v1.0/devices/delta", func(w http.ResponseWriter, r *http.Request) {
		n := deviceDeltaCalls.Add(1)
		var resp deltaResponse[json.RawMessage]
		if n == 1 || opts.alwaysFullDevices {
			resp.Value = opts.fullDevices
			resp.DeltaLink = deltaLink("/v1.0/devices/delta?$deltatoken=full")
		} else {
			resp.Value = opts.deltaDevices
			resp.DeltaLink = deltaLink("/v1.0/devices/delta?$deltatoken=incr")
		}
		err := json.NewEncoder(w).Encode(resp)
		if err != nil {
			t.Errorf("encode devices delta: %v", err)
		}
	})

	mux.HandleFunc("GET /v1.0/groups", func(w http.ResponseWriter, r *http.Request) {
		groups := opts.groups
		// Graph returns createdDateTime only if it is selected.
		if sel := r.URL.Query().Get("$select"); sel != "" && !slices.Contains(strings.Split(sel, ","), "createdDateTime") {
			groups = slices.Clone(groups)
			for i := range groups {
				groups[i].CreatedDateTime = time.Time{}
			}
		}
		err := json.NewEncoder(w).Encode(deltaResponse[Group]{Value: groups})
		if err != nil {
			t.Errorf("encode groups: %v", err)
		}
	})

	mux.HandleFunc("GET /v1.0/groups/", func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(r.URL.Path, "/")
		if len(parts) < 5 || parts[4] != "members" {
			http.NotFound(w, r)
			return
		}
		groupID := parts[3]
		if code, ok := opts.groupStatus[groupID]; ok {
			http.Error(w, http.StatusText(code), code)
			return
		}
		members := opts.groupMembers[groupID]
		if code, ok := opts.groupLaterPageStatus[groupID]; ok {
			if r.URL.Query().Get("page") == "2" {
				http.Error(w, http.StatusText(code), code)
				return
			}
			err := json.NewEncoder(w).Encode(deltaResponse[Member]{
				Value:    members,
				NextLink: *srvURL + r.URL.Path + "?page=2",
			})
			if err != nil {
				t.Errorf("encode group members: %v", err)
			}
			return
		}
		err := json.NewEncoder(w).Encode(deltaResponse[Member]{Value: members})
		if err != nil {
			t.Errorf("encode group members: %v", err)
		}
	})

	mux.HandleFunc("GET /v1.0/devices/", func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(r.URL.Path, "/")
		if len(parts) < 5 {
			http.NotFound(w, r)
			return
		}
		deviceID := parts[3]
		relation := parts[4]
		var data []map[string]any
		switch relation {
		case "registeredOwners":
			data = opts.deviceOwners[deviceID]
		case "registeredUsers":
			data = opts.deviceUsers[deviceID]
		}
		err := json.NewEncoder(w).Encode(deltaResponse[map[string]any]{Value: data})
		if err != nil {
			t.Errorf("encode device relation: %v", err)
		}
	})

	mux.HandleFunc("GET /v1.0/reports/authenticationMethods/userRegistrationDetails", func(w http.ResponseWriter, r *http.Request) {
		err := json.NewEncoder(w).Encode(opts.mfaResponse)
		if err != nil {
			t.Errorf("encode mfa response: %v", err)
		}
	})

	mux.HandleFunc("GET /v1.0/users", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("$select") != "id,signInActivity" {
			http.NotFound(w, r)
			return
		}
		err := json.NewEncoder(w).Encode(opts.signInActivityResponse)
		if err != nil {
			t.Errorf("encode sign-in activity response: %v", err)
		}
	})

	return mux
}

type testStore struct {
	data map[string][]byte
}

func newTestStore() *testStore {
	return &testStore{data: make(map[string][]byte)}
}

func (s *testStore) Get(key string, dst any) error {
	b, ok := s.data[key]
	if !ok {
		return entcollect.ErrKeyNotFound
	}
	return json.Unmarshal(b, dst)
}

func (s *testStore) Set(key string, value any) error {
	b, err := json.Marshal(value)
	if err != nil {
		return err
	}
	s.data[key] = b
	return nil
}

func (s *testStore) Delete(key string) error {
	delete(s.data, key)
	return nil
}

func (s *testStore) Each(fn func(key string, decode func(any) error) (bool, error)) error {
	for k, v := range s.data {
		ok, err := fn(k, func(dst any) error {
			return json.Unmarshal(v, dst)
		})
		if err != nil {
			return err
		}
		if !ok {
			return nil
		}
	}
	return nil
}

func generateUsers(n int) []json.RawMessage {
	users := make([]json.RawMessage, n)
	for i := range n {
		users[i] = rawUser(fmt.Sprintf("u%d", i), map[string]any{
			"displayName": fmt.Sprintf("User %d", i),
		})
	}
	return users
}

// generateGroups creates nGroups groups and distributes nUsers user members
// across them round-robin so each group gets roughly nUsers/nGroups members.
func generateGroups(nGroups, nUsers int) ([]Group, map[string][]Member) {
	groups := make([]Group, nGroups)
	members := make(map[string][]Member, nGroups)
	for i := range nGroups {
		gid := fmt.Sprintf("g%d", i)
		groups[i] = Group{ID: gid, DisplayName: gid}
		var ms []Member
		for j := range nUsers {
			if j%nGroups == i {
				ms = append(ms, Member{
					ID:   fmt.Sprintf("u%d", j),
					Type: odataTypeUser,
				})
			}
		}
		members[gid] = ms
	}
	return groups, members
}

func benchLog() *slog.Logger {
	return slog.New(slog.NewTextHandler(&noopWriter{}, nil))
}

type noopWriter struct{}

func (noopWriter) Write(p []byte) (int, error) { return len(p), nil }

// docFieldsBytes returns the total JSON-encoded size of all document Fields
// maps. This approximates the on-disk cost in Elasticsearch (before
// compression and indexing overhead).
func docFieldsBytes(docs []entcollect.Document) int {
	total := 0
	for _, d := range docs {
		b, _ := json.Marshal(d.Fields)
		total += len(b)
	}
	return total
}
