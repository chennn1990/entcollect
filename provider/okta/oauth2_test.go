// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License;
// you may not use this file except in compliance with the Elastic License.

package okta

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"github.com/elastic/entcollect/internal/httpretry"
)

// TestTokenRetryBudget checks that token requests made while the token
// endpoint is failing stop being retried once the token source's retry
// budget is spent.
func TestTokenRetryBudget(t *testing.T) {
	setFastRetry(t)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)

	cs := &clientSecretTokenSource{
		ctx: t.Context(),
		conf: &oauth2.Config{
			ClientID: "client",
			Endpoint: oauth2.Endpoint{TokenURL: srv.URL},
		},
		clientSecret: "secret",
		client:       srv.Client(),
		budget:       httpretry.NewBudget(1, time.Hour),
		log:          slog.New(slog.DiscardHandler),
	}
	// The first call spends the one retry in the budget, so the second
	// makes a single request.
	for i, want := range []int32{2, 1} {
		calls.Store(0)
		if _, err := cs.Token(); err == nil {
			t.Errorf("Token call %d: got no error; want one", i)
		}
		if got := calls.Load(); got != want {
			t.Errorf("Token call %d sent %d requests; want %d", i, got, want)
		}
	}
}
