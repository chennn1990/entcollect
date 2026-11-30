// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License;
// you may not use this file except in compliance with the Elastic License.

// Package entraid provides an EntraID (Azure AD) identity provider for the
// entcollect library.
//
// The provider syncs users and devices from Microsoft Graph via delta queries.
// Deletion detection is native: the API annotates removed entities with
// @removed, so no idset is needed. Persistent state is two delta URL strings
// (one for users, one for devices).
//
// Transitive group membership is computed from a scratch-backed graph built
// fresh each sync by listing all groups and their members. This avoids
// storing group relationships between syncs but means every active sync
// (one where at least one user or device changed) incurs O(groups + members)
// API calls regardless of batch size. When no users or devices changed,
// the group fetch is skipped entirely.
//
// Group membership changes are invisible to IncrementalSync. The user
// delta endpoint does not report group membership changes — if a user's
// groups change but no user property changes, the user is not in the
// delta results. This is corrected on the next FullSync (default 24h).
// Operators in security-sensitive environments should lower sync_interval.
package entraid

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"time"

	"github.com/elastic/entcollect"
	"github.com/elastic/entcollect/internal/httpretry"
)

const (
	keyCursorUsersDelta   = "entraid.cursor.users_delta"
	keyCursorDevicesDelta = "entraid.cursor.devices_delta"
)

// Provider syncs EntraID identities via the entcollect.Provider interface.
type Provider struct {
	cfg    Config
	client *http.Client
	ts     *tokenSource

	// ownershipBudget limits retries of per-device ownership requests. A
	// failed ownership request is skipped, so when the endpoint keeps
	// failing, retrying every device would only slow the sync down.
	ownershipBudget *httpretry.Budget
}

var _ entcollect.Provider = (*Provider)(nil)

// New returns a Provider with a default HTTP client.
func New(cfg Config) *Provider {
	return NewWithClient(cfg, http.DefaultClient)
}

// NewWithClient returns a Provider using the given HTTP client.
func NewWithClient(cfg Config, client *http.Client) *Provider {
	return &Provider{
		cfg:             cfg,
		client:          client,
		ts:              newTokenSource(cfg, client),
		ownershipBudget: httpretry.NewBudget(ownershipRetryLimit, ownershipRetryWindow),
	}
}

// Per-device ownership requests may be retried at most ownershipRetryLimit
// times within any ownershipRetryWindow, across all devices.
const (
	ownershipRetryLimit  = 20
	ownershipRetryWindow = 5 * time.Minute
)

// FullSync enumerates all entities from EntraID, builds the transitive
// group graph, and emits a document for each entity. Stored delta URLs
// are cleared first so the API returns the full entity set.
func (p *Provider) FullSync(ctx context.Context, store entcollect.Store, pub entcollect.Publisher, log *slog.Logger) error {
	store.Delete(keyCursorUsersDelta)
	store.Delete(keyCursorDevicesDelta)

	gc := p.newGraphClient(log)

	var (
		users    []userEntry
		devices  []deviceEntry
		userDL   string
		deviceDL string
	)

	if p.cfg.wantUsers() {
		var err error
		users, userDL, err = gc.getUsers(ctx, "", p.cfg.SelectUsers)
		if err != nil {
			return fmt.Errorf("entraid: full sync users: %w", err)
		}
		log.Info("fetched users", "count", len(users))
	}

	if p.cfg.wantDevices() {
		var err error
		devices, deviceDL, err = gc.getDevices(ctx, "", p.cfg.SelectDevices)
		if err != nil {
			return fmt.Errorf("entraid: full sync devices: %w", err)
		}
		log.Info("fetched devices", "count", len(devices))
	}

	var skipped skippedData
	mg, err := p.buildGraph(ctx, gc, &skipped)
	if err != nil {
		return fmt.Errorf("entraid: build membership graph: %w", err)
	}
	defer mg.close()

	var mfa map[string]*MFADetails
	if p.cfg.wantMFA() && len(users) > 0 {
		mfa, err = gc.getMFADetails(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return fmt.Errorf("entraid: MFA enrichment: %w", err)
			}
			log.Warn("MFA enrichment failed, continuing without MFA data", "error", err)
			skipped.add("MFA details", err)
		}
	}

	var signIn map[string]*SignInActivityDetails
	if p.cfg.wantSignInActivity() && len(users) > 0 {
		signIn, err = gc.getSignInActivity(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return fmt.Errorf("entraid: sign-in activity enrichment: %w", err)
			}
			log.Warn("sign-in activity enrichment failed, continuing without sign-in data", "error", err)
			skipped.add("sign-in activity", err)
		}
	}

	now := time.Now().UTC()

	for _, u := range users {
		if u.id == "" {
			continue
		}
		action := entcollect.ActionDiscovered
		if u.removed {
			action = entcollect.ActionDeleted
		}
		fields := map[string]any{
			"azure_ad": userAzureAD(u, mfa, signIn),
			"user.id":  u.id,
		}
		if groups, err := userTransitiveGroups(mg, u.id); err != nil {
			return fmt.Errorf("entraid: transitive groups for user %s: %w", u.id, err)
		} else if len(groups) > 0 {
			fields["user.group"] = groups
		}
		if err := pub(ctx, entcollect.Document{
			ID:        u.id,
			Kind:      entcollect.KindUser,
			Action:    action,
			Timestamp: now,
			Fields:    fields,
		}); err != nil {
			return fmt.Errorf("entraid: publish user %s: %w", u.id, err)
		}
	}

	for _, d := range devices {
		if d.id == "" {
			continue
		}
		action := entcollect.ActionDiscovered
		if d.removed {
			action = entcollect.ActionDeleted
		}
		fields := map[string]any{
			"azure_ad":  d.Fields,
			"device.id": d.id,
		}
		if groups, err := deviceTransitiveGroups(mg, d.id); err != nil {
			return fmt.Errorf("entraid: transitive groups for device %s: %w", d.id, err)
		} else if len(groups) > 0 {
			fields["device.group"] = groups
		}
		if !d.removed {
			if err := p.enrichDeviceOwnership(ctx, gc, d.id, fields); err != nil {
				if ctx.Err() != nil {
					return fmt.Errorf("entraid: ownership of device %s: %w", d.id, err)
				}
				recordOwnershipFailure(log, &skipped, d.id, err)
			}
		}
		if err := pub(ctx, entcollect.Document{
			ID:        d.id,
			Kind:      entcollect.KindDevice,
			Action:    action,
			Timestamp: now,
			Fields:    fields,
		}); err != nil {
			return fmt.Errorf("entraid: publish device %s: %w", d.id, err)
		}
	}

	if userDL != "" {
		if err := store.Set(keyCursorUsersDelta, userDL); err != nil {
			return fmt.Errorf("entraid: store user delta link: %w", err)
		}
	}
	if deviceDL != "" {
		if err := store.Set(keyCursorDevicesDelta, deviceDL); err != nil {
			return fmt.Errorf("entraid: store device delta link: %w", err)
		}
	}

	return skipped.err()
}

// IncrementalSync fetches only entities changed since the last sync
// using stored delta links. If no entities changed, the group fetch
// is skipped entirely.
func (p *Provider) IncrementalSync(ctx context.Context, store entcollect.Store, pub entcollect.Publisher, log *slog.Logger) error {
	gc := p.newGraphClient(log)

	var (
		users    []userEntry
		devices  []deviceEntry
		userDL   string
		deviceDL string
	)

	if p.cfg.wantUsers() {
		storedDL, err := loadDeltaLink(store, keyCursorUsersDelta)
		if err != nil {
			return err
		}
		users, userDL, err = gc.getUsers(ctx, storedDL, p.cfg.SelectUsers)
		if errors.Is(err, ErrDeltaExpired) {
			log.Warn("user delta link expired, falling back to full fetch")
			store.Delete(keyCursorUsersDelta)
			users, userDL, err = gc.getUsers(ctx, "", p.cfg.SelectUsers)
		}
		if err != nil {
			return fmt.Errorf("entraid: incremental sync users: %w", err)
		}
		log.Info("fetched user delta", "count", len(users))
	}

	if p.cfg.wantDevices() {
		storedDL, err := loadDeltaLink(store, keyCursorDevicesDelta)
		if err != nil {
			return err
		}
		devices, deviceDL, err = gc.getDevices(ctx, storedDL, p.cfg.SelectDevices)
		if errors.Is(err, ErrDeltaExpired) {
			log.Warn("device delta link expired, falling back to full fetch")
			store.Delete(keyCursorDevicesDelta)
			devices, deviceDL, err = gc.getDevices(ctx, "", p.cfg.SelectDevices)
		}
		if err != nil {
			return fmt.Errorf("entraid: incremental sync devices: %w", err)
		}
		log.Info("fetched device delta", "count", len(devices))
	}

	if len(users) == 0 && len(devices) == 0 {
		if userDL != "" {
			if err := store.Set(keyCursorUsersDelta, userDL); err != nil {
				return fmt.Errorf("entraid: store user delta link: %w", err)
			}
		}
		if deviceDL != "" {
			if err := store.Set(keyCursorDevicesDelta, deviceDL); err != nil {
				return fmt.Errorf("entraid: store device delta link: %w", err)
			}
		}
		log.Info("no changes detected, skipping group fetch")
		return nil
	}

	var skipped skippedData
	mg, err := p.buildGraph(ctx, gc, &skipped)
	if err != nil {
		return fmt.Errorf("entraid: build membership graph: %w", err)
	}
	defer mg.close()

	var mfa map[string]*MFADetails
	if p.cfg.wantMFA() && len(users) > 0 {
		mfa, err = gc.getMFADetails(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return fmt.Errorf("entraid: MFA enrichment: %w", err)
			}
			log.Warn("MFA enrichment failed, continuing without MFA data", "error", err)
			skipped.add("MFA details", err)
		}
	}

	var signIn map[string]*SignInActivityDetails
	if p.cfg.wantSignInActivity() && len(users) > 0 {
		signIn, err = gc.getSignInActivity(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return fmt.Errorf("entraid: sign-in activity enrichment: %w", err)
			}
			log.Warn("sign-in activity enrichment failed, continuing without sign-in data", "error", err)
			skipped.add("sign-in activity", err)
		}
	}

	now := time.Now().UTC()

	for _, u := range users {
		if u.id == "" {
			continue
		}
		action := entcollect.ActionModified
		if u.removed {
			action = entcollect.ActionDeleted
		}
		fields := map[string]any{
			"azure_ad": userAzureAD(u, mfa, signIn),
			"user.id":  u.id,
		}
		if groups, err := userTransitiveGroups(mg, u.id); err != nil {
			return fmt.Errorf("entraid: transitive groups for user %s: %w", u.id, err)
		} else if len(groups) > 0 {
			fields["user.group"] = groups
		}
		if err := pub(ctx, entcollect.Document{
			ID:        u.id,
			Kind:      entcollect.KindUser,
			Action:    action,
			Timestamp: now,
			Fields:    fields,
		}); err != nil {
			return fmt.Errorf("entraid: publish user %s: %w", u.id, err)
		}
	}

	for _, d := range devices {
		if d.id == "" {
			continue
		}
		action := entcollect.ActionModified
		if d.removed {
			action = entcollect.ActionDeleted
		}
		fields := map[string]any{
			"azure_ad":  d.Fields,
			"device.id": d.id,
		}
		if groups, err := deviceTransitiveGroups(mg, d.id); err != nil {
			return fmt.Errorf("entraid: transitive groups for device %s: %w", d.id, err)
		} else if len(groups) > 0 {
			fields["device.group"] = groups
		}
		if !d.removed {
			if err := p.enrichDeviceOwnership(ctx, gc, d.id, fields); err != nil {
				if ctx.Err() != nil {
					return fmt.Errorf("entraid: ownership of device %s: %w", d.id, err)
				}
				recordOwnershipFailure(log, &skipped, d.id, err)
			}
		}
		if err := pub(ctx, entcollect.Document{
			ID:        d.id,
			Kind:      entcollect.KindDevice,
			Action:    action,
			Timestamp: now,
			Fields:    fields,
		}); err != nil {
			return fmt.Errorf("entraid: publish device %s: %w", d.id, err)
		}
	}

	if userDL != "" {
		if err := store.Set(keyCursorUsersDelta, userDL); err != nil {
			return fmt.Errorf("entraid: store user delta link: %w", err)
		}
	}
	if deviceDL != "" {
		if err := store.Set(keyCursorDevicesDelta, deviceDL); err != nil {
			return fmt.Errorf("entraid: store device delta link: %w", err)
		}
	}

	return skipped.err()
}

func (p *Provider) newGraphClient(log *slog.Logger) *graphClient {
	return &graphClient{
		baseURL: p.cfg.APIEndpoint,
		token: func(ctx context.Context) (string, error) {
			return p.ts.Token(ctx, log)
		},
		resetToken: p.ts.Reset,
		client:     p.client,
		log:        log,
	}
}

// buildGraph builds the group membership graph. A group that may still
// exist but whose members could not be fetched is left out and recorded in
// skipped.
func (p *Provider) buildGraph(ctx context.Context, gc *graphClient, skipped *skippedData) (membershipGraph, error) {
	groups, err := gc.getGroups(ctx, p.cfg.SelectGroups)
	if err != nil {
		return nil, err
	}

	mg, err := newScratchBackend(p.cfg.ScratchDir)
	if err != nil {
		return nil, fmt.Errorf("open scratch storage: %w", err)
	}

	now := time.Now()
	for _, g := range groups {
		if g.ID == "" {
			gc.log.Warn("skipping group with empty id", slog.String("displayName", g.DisplayName))
			continue
		}
		// A group that is skipped is left out of every membership.
		members, err := gc.getGroupMembers(ctx, g.ID)
		switch {
		case errors.Is(err, errLaterPageNotFound):
			gc.log.Warn("group members incomplete, skipping group", slog.String("group", g.ID), slog.String("displayName", g.DisplayName), slog.Any("error", err))
			skipped.add("group "+g.ID, err)
			continue
		case errors.Is(err, errNotFound) && g.CreatedDateTime.IsZero():
			// The group's age is unknown because createdDateTime was
			// not selected, so it may be a new group that has not
			// replicated. Most such groups were deleted, so the sync
			// is not reported as incomplete.
			gc.log.Warn("group not found, it may be new and not yet replicated, skipping group", slog.String("group", g.ID), slog.String("displayName", g.DisplayName))
			continue
		case errors.Is(err, errNotFound) && now.Sub(g.CreatedDateTime) < recentGroupAge:
			// Graph returns 404 for a new group until it has
			// replicated, as it does for a deleted group.
			gc.log.Warn("group not found, it may be new and not yet replicated, skipping group", slog.String("group", g.ID), slog.String("displayName", g.DisplayName), slog.Time("created", g.CreatedDateTime))
			skipped.add("group "+g.ID, err)
			continue
		case errors.Is(err, errNotFound):
			gc.log.Info("group deleted during sync, skipping", slog.String("group", g.ID), slog.String("displayName", g.DisplayName))
			continue
		case err != nil:
			return nil, errors.Join(fmt.Errorf("members for group %s: %w", g.ID, err), mg.close())
		}
		if err := mg.addGroup(g); err != nil {
			return nil, errors.Join(fmt.Errorf("add group %s: %w", g.ID, err), mg.close())
		}
		if err := mg.addMembers(g.ID, members); err != nil {
			return nil, errors.Join(fmt.Errorf("add members for group %s: %w", g.ID, err), mg.close())
		}
	}
	return mg, nil
}

// recentGroupAge is how long after a group is created a 404 for it may
// mean it has not replicated yet. Replication normally takes seconds to
// minutes.
const recentGroupAge = time.Hour

// skippedData records data that could not be collected although it may
// still exist: groups left out of the membership graph, and failed
// enrichment.
type skippedData struct {
	n     int
	first error
}

// add records that what, for example "group 123" or "MFA details", was
// not collected because of err.
func (s *skippedData) add(what string, err error) {
	if s.n == 0 {
		s.first = fmt.Errorf("%s: %w", what, err)
	}
	s.n++
}

// err returns an *entcollect.IncompleteError describing the skipped data,
// or nil if there was none.
func (s *skippedData) err() error {
	if s.n == 0 {
		return nil
	}
	return &entcollect.IncompleteError{Err: fmt.Errorf("entraid: %d items could not be collected and were skipped; first: %w", s.n, s.first)}
}

// userAzureAD returns the azure_ad field of the document for u: its
// Graph fields, with any MFA and sign-in activity enrichment for u added
// as mfa and signInActivity. Keeping one azure_ad map, instead of adding
// dotted keys next to it, means the enrichment cannot be overwritten when
// the document's keys are expanded in map order. u.Fields is not modified.
func userAzureAD(u userEntry, mfa map[string]*MFADetails, signIn map[string]*SignInActivityDetails) map[string]any {
	m, hasMFA := mfa[u.id]
	s, hasSignIn := signIn[u.id]
	if !hasMFA && !hasSignIn {
		return u.Fields
	}
	fields := make(map[string]any, len(u.Fields)+2)
	maps.Copy(fields, u.Fields)
	if hasMFA {
		fields["mfa"] = m
	}
	if hasSignIn {
		fields["signInActivity"] = s
	}
	return fields
}

func (p *Provider) enrichDeviceOwnership(ctx context.Context, gc *graphClient, deviceID string, fields map[string]any) error {
	owners, err := gc.getDeviceRegistered(ctx, deviceID, "registeredOwners", p.ownershipBudget)
	if err != nil {
		return fmt.Errorf("registered owners: %w", err)
	}
	if len(owners) > 0 {
		fields["device.registered_owners"] = owners
	}

	users, err := gc.getDeviceRegistered(ctx, deviceID, "registeredUsers", p.ownershipBudget)
	if err != nil {
		return fmt.Errorf("registered users: %w", err)
	}
	if len(users) > 0 {
		fields["device.registered_users"] = users
	}

	return nil
}

// recordOwnershipFailure logs a failure to enrich device deviceID with its
// owners and users, and records it in skipped. A 404 means the device was
// deleted after it was listed, so it is not recorded.
func recordOwnershipFailure(log *slog.Logger, skipped *skippedData, deviceID string, err error) {
	if errors.Is(err, errNotFound) {
		log.Info("device deleted during sync, skipping ownership enrichment", "device", deviceID)
		return
	}
	log.Warn("device ownership enrichment failed", "device", deviceID, "error", err)
	skipped.add("ownership of device "+deviceID, err)
}

func loadDeltaLink(store entcollect.Store, key string) (string, error) {
	var dl string
	err := store.Get(key, &dl)
	if errors.Is(err, entcollect.ErrKeyNotFound) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("entraid: load %s: %w", key, err)
	}
	return dl, nil
}
