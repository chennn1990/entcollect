// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License;
// you may not use this file except in compliance with the Elastic License.

package entraid

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/elastic/entcollect"
)

// setFastRetry shortens the request retry delays for the duration of the
// test. It changes a package variable, so it must not be used from
// parallel tests.
func setFastRetry(t *testing.T) {
	old := retryPolicy
	retryPolicy.BaseDelay = time.Millisecond
	retryPolicy.MaxDelay = 10 * time.Millisecond
	t.Cleanup(func() { retryPolicy = old })
}

// TestDoRequest checks which responses doRequest retries, and how it
// reports the others.
func TestDoRequest(t *testing.T) {
	setFastRetry(t)

	ok := func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, `{"value":[]}`) }
	status := func(code int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
			_, _ = io.WriteString(w, body)
		}
	}
	hang := func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }

	for _, test := range []struct {
		name       string
		responses  []http.HandlerFunc // In order; the last is repeated.
		timeout    time.Duration      // The client timeout, if not zero.
		wantErr    error
		wantText   string
		wantCalls  int64
		wantResets int64
	}{
		{name: "server_error", responses: []http.HandlerFunc{status(503, ""), ok}, wantCalls: 2},
		{name: "too_many_requests", responses: []http.HandlerFunc{status(429, ""), ok}, wantCalls: 2},
		{name: "client_timeout", responses: []http.HandlerFunc{hang, ok}, timeout: 100 * time.Millisecond, wantCalls: 2},
		{name: "unauthorized_once", responses: []http.HandlerFunc{status(401, ""), ok}, wantCalls: 2, wantResets: 1},
		{name: "unauthorized_twice", responses: []http.HandlerFunc{status(401, "")}, wantText: "unexpected status 401", wantCalls: 2, wantResets: 1},
		{name: "not_found", responses: []http.HandlerFunc{status(404, "")}, wantErr: errNotFound, wantCalls: 1},
		{
			name:      "not_found_sync_state",
			responses: []http.HandlerFunc{status(404, `{"error":{"code":"syncStateNotFound"}}`)},
			wantErr:   ErrDeltaExpired,
			wantCalls: 1,
		},
		{name: "gone", responses: []http.HandlerFunc{status(410, "")}, wantErr: ErrDeltaExpired, wantCalls: 1},
		{
			name:      "sync_state_not_found",
			responses: []http.HandlerFunc{status(400, `{"error":{"code":"badRequest","innerError":{"code":"syncStateNotFound"}}}`)},
			wantErr:   ErrDeltaExpired,
			wantCalls: 1,
		},
		{
			name:      "sync_state_invalid",
			responses: []http.HandlerFunc{status(400, `{"error":{"code":"syncStateInvalid"}}`)},
			wantErr:   ErrDeltaExpired,
			wantCalls: 1,
		},
		{
			name:      "resync_required",
			responses: []http.HandlerFunc{status(400, `{"error":{"code":"resyncRequired"}}`)},
			wantErr:   ErrDeltaExpired,
			wantCalls: 1,
		},
		{
			name:      "other_bad_request",
			responses: []http.HandlerFunc{status(400, `{"error":{"code":"Request_BadRequest"}}`)},
			wantText:  "unexpected status 400",
			wantCalls: 1,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls, resets atomic.Int64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := int(calls.Add(1))
				test.responses[min(n, len(test.responses))-1](w, r)
			}))
			defer srv.Close()
			client := srv.Client()
			client.Timeout = test.timeout
			gc := &graphClient{
				baseURL:    srv.URL,
				token:      func(context.Context) (string, error) { return "tok", nil },
				resetToken: func() { resets.Add(1) },
				client:     client,
				log:        slog.New(slog.DiscardHandler),
			}

			reqURL := srv.URL + "/v1.0/users/delta"
			_, err := gc.doRequest(t.Context(), reqURL, nil)
			switch {
			case test.wantErr != nil:
				if !errors.Is(err, test.wantErr) {
					t.Errorf("doRequest(%s) error = %v; want %v", reqURL, err, test.wantErr)
				}
			case test.wantText != "":
				if err == nil || !strings.Contains(err.Error(), test.wantText) || errors.Is(err, ErrDeltaExpired) {
					t.Errorf("doRequest(%s) error = %v; want one containing %q and not %v", reqURL, err, test.wantText, ErrDeltaExpired)
				}
			case err != nil:
				t.Errorf("doRequest(%s) error = %v; want none", reqURL, err)
			}
			if got := calls.Load(); got != test.wantCalls {
				t.Errorf("doRequest(%s) made %d requests; want %d", reqURL, got, test.wantCalls)
			}
			if got := resets.Load(); got != test.wantResets {
				t.Errorf("doRequest(%s) reset the token %d times; want %d", reqURL, got, test.wantResets)
			}
		})
	}
}

// TestDoRequest_TokenError checks that doRequest does not retry a failed
// token request, which the token source has already retried, and sends no
// request without a token.
func TestDoRequest_TokenError(t *testing.T) {
	setFastRetry(t)
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.WriteString(w, `{"value":[]}`)
	}))
	defer srv.Close()
	var tokenCalls atomic.Int64
	gc := &graphClient{
		baseURL: srv.URL,
		token: func(context.Context) (string, error) {
			tokenCalls.Add(1)
			return "", errors.New("token endpoint unavailable")
		},
		resetToken: func() {},
		client:     srv.Client(),
		log:        slog.New(slog.DiscardHandler),
	}

	reqURL := srv.URL + "/v1.0/users/delta"
	_, err := gc.doRequest(t.Context(), reqURL, nil)
	if err == nil || !strings.Contains(err.Error(), "get bearer token") {
		t.Errorf("doRequest(%s) error = %v; want a bearer token error", reqURL, err)
	}
	if got := tokenCalls.Load(); got != 1 {
		t.Errorf("doRequest(%s) asked for a token %d times; want 1", reqURL, got)
	}
	if got := calls.Load(); got != 0 {
		t.Errorf("doRequest(%s) made %d requests; want 0", reqURL, got)
	}
}

// TestFullSync_OwnershipBudget checks that when device ownership requests
// keep failing, their retries stop once the retry budget is spent.
func TestFullSync_OwnershipBudget(t *testing.T) {
	setFastRetry(t)
	const devices = 30
	var fullDevices []json.RawMessage
	pathStatus := make(map[string]int)
	for i := range devices {
		id := fmt.Sprintf("d%d", i)
		fullDevices = append(fullDevices, rawDevice(id, map[string]any{"displayName": id}))
		pathStatus["/v1.0/devices/"+id+"/registeredOwners"] = http.StatusServiceUnavailable
	}
	srv, cfg, rc := startGraph(t, testGraphOpts{
		fullDevices:  fullDevices,
		groups:       []Group{},
		groupMembers: map[string][]Member{},
		deviceOwners: map[string][]map[string]any{},
		deviceUsers:  map[string][]map[string]any{},
		pathStatus:   pathStatus,
	})
	defer srv.Close()
	p := NewWithClient(cfg, srv.Client())

	var published int
	pub := func(context.Context, entcollect.Document) error {
		published++
		return nil
	}
	err := p.FullSync(t.Context(), newTestStore(), pub, slog.New(slog.DiscardHandler))
	var incomplete *entcollect.IncompleteError
	if !errors.As(err, &incomplete) {
		t.Errorf("FullSync error = %v; want an incomplete sync", err)
	}
	if published != devices {
		t.Errorf("published %d documents; want %d", published, devices)
	}
	// Each device's ownership request is sent once, and the budget allows
	// ownershipRetryLimit retries in all. registeredUsers is not requested,
	// because registeredOwners fails first. The other requests are the
	// token, user, device and group listings.
	const otherRequests = 4
	want := int64(otherRequests + devices + ownershipRetryLimit)
	if got := rc.total(); got != want {
		t.Errorf("FullSync made %d requests; want %d", got, want)
	}
}

// TestTokenSource_Retry checks that a token request that fails for a
// reason that may be transient is retried, and one that is rejected is
// not.
func TestTokenSource_Retry(t *testing.T) {
	setFastRetry(t)
	for _, test := range []struct {
		name      string
		first     int
		wantErr   bool
		wantCalls int64
	}{
		{name: "server_error", first: http.StatusServiceUnavailable, wantCalls: 2},
		{name: "rejected", first: http.StatusBadRequest, wantErr: true, wantCalls: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) == 1 {
					w.WriteHeader(test.first)
					_ = json.NewEncoder(w).Encode(authErrorResponse{Error: "invalid_client", Description: "bad secret"})
					return
				}
				_ = json.NewEncoder(w).Encode(authTokenResponse{AccessToken: "tok", ExpiresIn: 3600})
			}))
			defer srv.Close()
			ts := newTokenSource(Config{TenantID: "t", ClientID: "c", ClientSecret: "s", LoginEndpoint: srv.URL}, srv.Client())

			_, err := ts.Token(t.Context(), slog.New(slog.DiscardHandler))
			if (err != nil) != test.wantErr {
				t.Errorf("Token error = %v; want error %t", err, test.wantErr)
			}
			if got := calls.Load(); got != test.wantCalls {
				t.Errorf("Token made %d requests; want %d", got, test.wantCalls)
			}
		})
	}
}

// TestSync_EnrichmentIncomplete checks that failed MFA, sign-in and device
// ownership enrichment makes a full or incremental sync incomplete, with
// the entities still published, and that a device deleted before its
// ownership is fetched does not make it incomplete.
func TestSync_EnrichmentIncomplete(t *testing.T) {
	for _, test := range []struct {
		name           string
		enrich         []string
		pathStatus     map[string]int
		wantIncomplete bool
	}{
		{name: "mfa", enrich: []string{"mfa"}, pathStatus: map[string]int{"/v1.0/reports/authenticationMethods/userRegistrationDetails": http.StatusForbidden}, wantIncomplete: true},
		{name: "sign_in", enrich: []string{"sign_in_activity"}, pathStatus: map[string]int{"/v1.0/users": http.StatusForbidden}, wantIncomplete: true},
		{name: "owners", pathStatus: map[string]int{"/v1.0/devices/d1/registeredOwners": http.StatusForbidden}, wantIncomplete: true},
		{name: "owners_device_deleted", pathStatus: map[string]int{"/v1.0/devices/d1/registeredOwners": http.StatusNotFound}},
		{name: "nothing_failed"},
	} {
		for _, full := range []bool{true, false} {
			name := test.name + "/incremental"
			if full {
				name = test.name + "/full"
			}
			t.Run(name, func(t *testing.T) {
				user := rawUser("u1", map[string]any{"displayName": "Alice"})
				device := rawDevice("d1", map[string]any{"displayName": "host"})
				srv, cfg := startTestGraph(t, testGraphOpts{
					fullUsers:    []json.RawMessage{user},
					fullDevices:  []json.RawMessage{device},
					groups:       []Group{},
					groupMembers: map[string][]Member{},
					deviceOwners: map[string][]map[string]any{},
					deviceUsers:  map[string][]map[string]any{},
					mfaResponse:  deltaResponse[json.RawMessage]{},
					pathStatus:   test.pathStatus,
				})
				defer srv.Close()
				cfg.EnrichWith = test.enrich
				p := NewWithClient(cfg, srv.Client())
				// With no stored delta links, the incremental sync
				// fetches every user and device.
				store := newTestStore()

				var ids []string
				pub := func(_ context.Context, doc entcollect.Document) error {
					ids = append(ids, doc.ID)
					return nil
				}
				log := slog.New(slog.DiscardHandler)
				var err error
				if full {
					err = p.FullSync(t.Context(), store, pub, log)
				} else {
					err = p.IncrementalSync(t.Context(), store, pub, log)
				}
				var incomplete *entcollect.IncompleteError
				gotIncomplete := errors.As(err, &incomplete)
				if gotIncomplete != test.wantIncomplete || (err != nil && !gotIncomplete) {
					t.Errorf("sync error = %v; want incomplete %t", err, test.wantIncomplete)
				}
				if !slices.Contains(ids, "u1") || !slices.Contains(ids, "d1") {
					t.Errorf("published %v; want u1 and d1", ids)
				}
			})
		}
	}
}

// TestSync_EnrichmentCancelled checks that a full or incremental sync
// cancelled while it enriches users or devices fails, and is not reported
// as incomplete, which would have it committed.
func TestSync_EnrichmentCancelled(t *testing.T) {
	for _, test := range []struct {
		name    string
		enrich  []string
		devices bool
		path    string // The request that cancels the sync.
	}{
		{name: "mfa", enrich: []string{"mfa"}, path: "/v1.0/reports/authenticationMethods/userRegistrationDetails"},
		{name: "sign_in", enrich: []string{"sign_in_activity"}, path: "/v1.0/users"},
		{name: "owners", devices: true, path: "/v1.0/devices/d1/registeredOwners"},
	} {
		for _, full := range []bool{true, false} {
			name := test.name + "/incremental"
			if full {
				name = test.name + "/full"
			}
			t.Run(name, func(t *testing.T) {
				opts := testGraphOpts{
					fullUsers:    []json.RawMessage{rawUser("u1", map[string]any{"displayName": "Alice"})},
					groups:       []Group{},
					groupMembers: map[string][]Member{},
					deviceOwners: map[string][]map[string]any{},
					deviceUsers:  map[string][]map[string]any{},
					mfaResponse:  deltaResponse[json.RawMessage]{},
				}
				if test.devices {
					opts.fullDevices = []json.RawMessage{rawDevice("d1", map[string]any{"displayName": "host"})}
				}
				srv, cfg := startTestGraph(t, opts)
				defer srv.Close()
				cfg.EnrichWith = test.enrich

				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				client := srv.Client()
				client.Transport = cancelOn{path: test.path, cancel: cancel, next: client.Transport}
				p := NewWithClient(cfg, client)

				pub := func(context.Context, entcollect.Document) error { return nil }
				log := slog.New(slog.DiscardHandler)
				// With no stored delta links, the incremental sync
				// fetches every user and device.
				var err error
				if full {
					err = p.FullSync(ctx, newTestStore(), pub, log)
				} else {
					err = p.IncrementalSync(ctx, newTestStore(), pub, log)
				}
				var incomplete *entcollect.IncompleteError
				if !errors.Is(err, context.Canceled) || errors.As(err, &incomplete) {
					t.Errorf("sync error = %v; want a failure wrapping %v, not an incomplete sync", err, context.Canceled)
				}
			})
		}
	}
}

// cancelOn is an http.RoundTripper that calls cancel, and fails, when it
// is asked to send a request for path. It sends other requests with next.
type cancelOn struct {
	path   string
	cancel context.CancelFunc
	next   http.RoundTripper
}

func (c cancelOn) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Path != c.path {
		return c.next.RoundTrip(req)
	}
	c.cancel()
	return nil, req.Context().Err()
}
