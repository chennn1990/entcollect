// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License;
// you may not use this file except in compliance with the Elastic License.

// This file uses go-jose/v4 for JWK parsing and JWT signing rather than
// golang-jwt/jwt/v5 (which the legacy Okta provider uses). go-jose
// provides native JWK-to-key conversion, avoiding the manual RSA
// big-integer unmarshalling the legacy code needs. Since we're handling
// cryptographic key material, using a purpose-built library maintained
// by the Let's Encrypt/Certbot team is worth the dependency.

package okta

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/oauth2"

	"github.com/elastic/entcollect/internal/httpretry"
)

// OAuth2Config holds OAuth2 configuration for the Okta provider.
// JWK is raw JSON bytes representing an RSA private key in JWK format.
// The adapter reads from file or PEM and converts before constructing
// this struct.
type OAuth2Config struct {
	ClientID     string          `json:"client_id"`
	ClientSecret string          `json:"client_secret,omitempty"`
	TokenURL     string          `json:"token_url"`
	Scopes       []string        `json:"scopes,omitempty"`
	JWK          json.RawMessage `json:"jwk,omitempty"`
}

func (o *OAuth2Config) validate() error {
	switch {
	case o.ClientID == "":
		return errOAuth2MissingClientID
	case o.TokenURL == "":
		return errOAuth2MissingTokenURL
	case !validTokenURL(o.TokenURL):
		return errOAuth2InvalidTokenURL
	case len(o.Scopes) == 0:
		return errOAuth2MissingScopes
	case o.ClientSecret == "" && len(o.JWK) == 0:
		return errOAuth2NoCreds
	case o.ClientSecret != "" && len(o.JWK) > 0:
		return errOAuth2BothCreds
	}
	return nil
}

// validTokenURL reports whether s is an absolute https URL with a host.
// A token URL built from a domain without a scheme, such as
// example.okta.com/oauth2/v1/token, would otherwise fail every token
// request.
func validTokenURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Hostname() != ""
}

// newOAuth2Client creates an HTTP client with an OAuth2 transport. Its
// token requests are retried as requestToken describes, at most
// tokenRetryLimit times within any tokenRetryWindow, and the retries are
// logged to log.
func newOAuth2Client(ctx context.Context, base *http.Client, cfg OAuth2Config, log *slog.Logger) (*http.Client, error) {
	oauthConfig := &oauth2.Config{
		ClientID: cfg.ClientID,
		Scopes:   cfg.Scopes,
		Endpoint: oauth2.Endpoint{
			TokenURL: cfg.TokenURL,
		},
	}

	hasSecret := cfg.ClientSecret != ""
	hasJWK := len(cfg.JWK) > 0
	budget := httpretry.NewBudget(tokenRetryLimit, tokenRetryWindow)

	var tokenSource oauth2.TokenSource
	switch {
	case hasSecret:
		tokenSource = &clientSecretTokenSource{
			ctx:          ctx,
			conf:         oauthConfig,
			clientSecret: cfg.ClientSecret,
			client:       base,
			budget:       budget,
			log:          log,
		}
	case hasJWK:
		// Sign once to report an unusable key now. The token itself is
		// fetched with the first request.
		if _, err := generateJWT(cfg.JWK, oauthConfig); err != nil {
			return nil, fmt.Errorf("generate JWT: %w", err)
		}
		tokenSource = &jwtTokenSource{
			ctx:    ctx,
			conf:   oauthConfig,
			jwk:    cfg.JWK,
			client: base,
			budget: budget,
			log:    log,
		}
	default:
		return nil, errors.New("no OAuth2 credentials provided (need client_secret or jwk)")
	}

	ctxWithClient := context.WithValue(ctx, oauth2.HTTPClient, base)
	return oauth2.NewClient(ctxWithClient, tokenSource), nil
}

// A token that expires during a sync while the token endpoint is failing
// would otherwise be requested with a full set of retries for each later
// API request, since enrichment errors do not end the sync.
const (
	tokenRetryLimit  = 10
	tokenRetryWindow = 5 * time.Minute
)

// jwtTokenSource implements oauth2.TokenSource for JWT client assertion.
type jwtTokenSource struct {
	ctx    context.Context
	conf   *oauth2.Config
	jwk    json.RawMessage
	client *http.Client
	budget *httpretry.Budget
	log    *slog.Logger

	mu    sync.Mutex
	token *oauth2.Token
}

// Token returns a valid access token, requesting a new one if needed. Its
// errors are marked as not worth retrying, since requestToken has already
// retried the token request, and the error reaches httpretry through the
// API request that needed the token.
func (ts *jwtTokenSource) Token() (*oauth2.Token, error) {
	ts.mu.Lock()
	defer ts.mu.Unlock()

	if ts.token != nil && ts.token.Valid() {
		return ts.token, nil
	}

	signed, err := generateJWT(ts.jwk, ts.conf)
	if err != nil {
		return nil, httpretry.Permanent(fmt.Errorf("generate JWT: %w", err))
	}
	form := url.Values{
		"grant_type":            {"client_credentials"},
		"scope":                 {strings.Join(ts.conf.Scopes, " ")},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {signed},
	}
	token, err := requestToken(ts.ctx, ts.client, ts.conf.Endpoint.TokenURL, form, ts.budget, ts.log)
	if err != nil {
		return nil, httpretry.Permanent(fmt.Errorf("exchange JWT for bearer token: %w", err))
	}
	ts.token = token
	return token, nil
}

// clientSecretTokenSource implements oauth2.TokenSource for client_credentials
// with a client secret.
type clientSecretTokenSource struct {
	ctx          context.Context
	conf         *oauth2.Config
	clientSecret string
	client       *http.Client
	budget       *httpretry.Budget
	log          *slog.Logger

	mu    sync.Mutex
	token *oauth2.Token
}

// Token returns a valid access token, requesting a new one if needed. Its
// errors are marked as not worth retrying, as for jwtTokenSource.Token.
func (cs *clientSecretTokenSource) Token() (*oauth2.Token, error) {
	cs.mu.Lock()
	defer cs.mu.Unlock()

	if cs.token != nil && cs.token.Valid() {
		return cs.token, nil
	}

	form := url.Values{
		"grant_type":    {"client_credentials"},
		"scope":         {strings.Join(cs.conf.Scopes, " ")},
		"client_id":     {cs.conf.ClientID},
		"client_secret": {cs.clientSecret},
	}
	token, err := requestToken(cs.ctx, cs.client, cs.conf.Endpoint.TokenURL, form, cs.budget, cs.log)
	if err != nil {
		return nil, httpretry.Permanent(fmt.Errorf("exchange client credentials: %w", err))
	}
	cs.token = token
	return token, nil
}

// requestToken posts form to the token endpoint at tokenURL and returns
// the access token it is given. A request that fails for a reason that may
// be transient is retried (see httpretry). After a 429 response it waits
// for the rate limit to reset, as for API requests. A 4xx response other
// than 429, for example for wrong credentials, is not retried. Retries are
// limited by budget if it is not nil.
func requestToken(ctx context.Context, cli *http.Client, tokenURL string, form url.Values, budget *httpretry.Budget, log *slog.Logger) (*oauth2.Token, error) {
	policy := retryPolicy
	policy.Budget = budget
	policy.Pacer = resetPacer{}
	resp, err := httpretry.Do(ctx, policy, log.With("url", tokenURL), func(ctx context.Context) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
		if err != nil {
			return nil, httpretry.Permanent(fmt.Errorf("create token request: %w", err))
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "application/json")
		return cli.Do(req)
	})
	if err != nil {
		return nil, err
	}

	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error       string `json:"error"`
			Description string `json:"error_description"`
		}
		msg := fmt.Sprintf("token exchange failed: HTTP %d", resp.StatusCode)
		if json.Unmarshal(resp.Body, &e) == nil && e.Error != "" {
			msg += ": " + e.Error
			if e.Description != "" {
				msg += ": " + e.Description
			}
		}
		return nil, errors.New(msg)
	}

	var tok struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(resp.Body, &tok); err != nil {
		return nil, fmt.Errorf("decode token response: %w", err)
	}
	if tok.AccessToken == "" {
		return nil, errors.New("token response has no access token")
	}
	token := &oauth2.Token{
		AccessToken: tok.AccessToken,
		TokenType:   tok.TokenType,
	}
	// As in golang.org/x/oauth2, a token without expires_in does not
	// expire.
	if tok.ExpiresIn > 0 {
		token.Expiry = time.Now().Add(time.Duration(tok.ExpiresIn) * time.Second)
	}
	return token, nil
}

// generateJWT creates a signed JWT client assertion from a JWK in JSON
// format. Uses go-jose/v4 for JWK parsing and signing.
func generateJWT(jwkJSON json.RawMessage, cnf *oauth2.Config) (string, error) {
	var jwk jose.JSONWebKey
	if err := json.Unmarshal(jwkJSON, &jwk); err != nil {
		return "", fmt.Errorf("parse JWK: %w", err)
	}

	key, ok := jwk.Key.(crypto.Signer)
	if !ok {
		return "", errors.New("JWK does not contain a signing key")
	}

	sig, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: key},
		(&jose.SignerOptions{}).WithType("JWT"),
	)
	if err != nil {
		return "", fmt.Errorf("create signer: %w", err)
	}

	now := time.Now()
	claims := josejwt.Claims{
		Issuer:   cnf.ClientID,
		Subject:  cnf.ClientID,
		Audience: josejwt.Audience{cnf.Endpoint.TokenURL},
		IssuedAt: josejwt.NewNumericDate(now),
		Expiry:   josejwt.NewNumericDate(now.Add(time.Hour)),
	}

	signed, err := josejwt.Signed(sig).Claims(claims).Serialize()
	if err != nil {
		return "", fmt.Errorf("sign JWT: %w", err)
	}
	return signed, nil
}
