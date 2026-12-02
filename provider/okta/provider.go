// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License;
// you may not use this file except in compliance with the Elastic License.

// Package okta provides an Okta identity provider for the entcollect library.
//
// The provider syncs users and devices from an Okta domain via the REST API.
// FullSync performs exhaustive enumeration with idset-based deletion detection
// and bulk-fetch group enrichment (O(groups) rather than O(users)).
// IncrementalSync fetches only entities changed since the last sync using the
// lastUpdated filter, with per-user group enrichment for the changed batch.
//
// Deletion detection is full-sync-only. Between full syncs (default 24h),
// entities removed from Okta produce no ActionDeleted event. Users with
// DEPROVISIONED status are published as normal entities — they are not treated
// as deletions. Idset deletion detects users truly purged from the API.
//
// Supervises enrichment is computed from profile.managerId across the current
// batch. On full sync this is complete. On incremental sync it only covers
// users in the batch — managers outside the batch whose reports changed won't
// be re-emitted until the next full sync.
package okta

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/elastic/entcollect"
	"github.com/elastic/entcollect/idset"
	"github.com/elastic/entcollect/internal/httpretry"
)

const (
	keyCursorUserLastSync     = "okta.cursor.user.last_sync"
	keyCursorUserLastUpdate   = "okta.cursor.user.last_update"
	keyCursorDeviceLastSync   = "okta.cursor.device.last_sync"
	keyCursorDeviceLastUpdate = "okta.cursor.device.last_update"
	keyCursorGroupLastSync    = "okta.cursor.group.last_sync"
	keyCursorGroupLastUpdate  = "okta.cursor.group.last_update"
)

// Provider syncs Okta identities via the entcollect.Provider interface.
type Provider struct {
	cfg    Config
	client *http.Client

	// enrichBudget limits retries of per-user enrichment requests. A
	// failed enrichment is skipped, so when an enrichment endpoint keeps
	// failing, retrying every user would only slow the sync down.
	enrichBudget *httpretry.Budget
}

var _ entcollect.Provider = (*Provider)(nil)

// New returns a Provider with a default HTTP client.
func New(cfg Config) *Provider {
	return NewWithClient(cfg, nil)
}

// NewWithClient returns a Provider using the given HTTP client as the
// base transport. For OAuth2, the OAuth2 transport wraps this client.
// A nil client uses http.DefaultClient. An https:// prefix on cfg.Domain,
// in any letter case, is removed.
func NewWithClient(cfg Config, client *http.Client) *Provider {
	if client == nil {
		client = http.DefaultClient
	}
	cfg.Domain = domainHost(cfg.Domain)
	return &Provider{
		cfg:          cfg,
		client:       client,
		enrichBudget: httpretry.NewBudget(enrichRetryLimit, enrichRetryWindow),
	}
}

// Per-user enrichment requests may be retried at most enrichRetryLimit
// times within any enrichRetryWindow, across all users.
const (
	enrichRetryLimit  = 20
	enrichRetryWindow = 5 * time.Minute
)

// FullSync enumerates all entities from Okta, emits a document for each,
// and detects deletions via idsets.
func (p *Provider) FullSync(ctx context.Context, store entcollect.Store, pub entcollect.Publisher, log *slog.Logger) error {
	var skipped skippedEnrichment
	cli, key, err := p.authClient(ctx)
	if err != nil {
		return fmt.Errorf("okta: auth: %w", err)
	}
	lim := NewRateLimiter(p.cfg.LimitWindow, p.cfg.LimitFixed)
	now := time.Now().UTC()
	enrich := p.cfg.enrichmentSet()

	// Groups are listed once and serve up to two purposes: the per-user
	// membership mapping, and group documents. The listing is org-wide
	// because a group with no members appears in no user's membership and
	// would otherwise never be seen at all.
	var (
		allGroups   []Group
		gs          *groupStore
		wantMapping = p.cfg.wantUsers() && enrich["groups"]
	)
	if wantMapping || p.cfg.wantGroups() {
		allGroups, err = p.paginateGroups(ctx, cli, key, lim, log)
		if err != nil {
			return err
		}
	}
	if wantMapping {
		gs, err = p.buildGroupMapping(ctx, cli, key, allGroups, lim, log)
		if err != nil {
			return err
		}
		defer gs.Close()
	}

	if p.cfg.wantUsers() {
		users := idset.New(p.cfg.IDSetShards, idset.WithPrefix("okta.users."))
		if err := users.Load(store); err != nil {
			return fmt.Errorf("okta: load users idset: %w", err)
		}

		allUsers, latestUser, err := p.fetchAllUsers(ctx, cli, key, lim, log)
		if err != nil {
			return err
		}

		var supervisesMapping map[string][]SupervisedUser
		if enrich["supervises"] {
			supervisesMapping = buildSupervisesMap(allUsers)
		}

		permCache := make(map[string][]Permission)
		for _, u := range allUsers {
			users.Add(u.ID)

			action := entcollect.ActionDiscovered
			if users.WasPresent(u.ID) {
				action = entcollect.ActionModified
			}

			fields := map[string]any{
				"okta":    u,
				"user.id": u.ID,
			}
			if gs != nil {
				if groups, err := gs.groups(u.ID); err != nil {
					return fmt.Errorf("okta: lookup groups for user %s: %w", u.ID, err)
				} else if len(groups) > 0 {
					fields["groups"] = groups
				}
			}
			if supervisesMapping != nil {
				if subs := supervisesMapping[u.ID]; subs != nil {
					fields["supervises"] = subs
				}
			}
			if err := p.enrichUser(ctx, cli, key, lim, log, enrich, permCache, &skipped, &u, fields); err != nil {
				return err
			}

			if err := pub(ctx, entcollect.Document{
				ID:        u.ID,
				Kind:      entcollect.KindUser,
				Action:    action,
				Timestamp: now,
				Fields:    fields,
			}); err != nil {
				return fmt.Errorf("okta: publish user: %w", err)
			}
		}

		for _, id := range users.Missing() {
			if err := pub(ctx, entcollect.Document{
				ID:        id,
				Kind:      entcollect.KindUser,
				Action:    entcollect.ActionDeleted,
				Timestamp: now,
				Fields:    map[string]any{"user.id": id},
			}); err != nil {
				return fmt.Errorf("okta: publish user deletion: %w", err)
			}
		}

		if err := users.Save(store); err != nil {
			return fmt.Errorf("okta: save users idset: %w", err)
		}
		if !latestUser.IsZero() {
			if err := store.Set(keyCursorUserLastSync, latestUser); err != nil {
				return fmt.Errorf("okta: set user cursor: %w", err)
			}
		}
	}

	if p.cfg.wantDevices() {
		devices := idset.New(p.cfg.IDSetShards, idset.WithPrefix("okta.devices."))
		if err := devices.Load(store); err != nil {
			return fmt.Errorf("okta: load devices idset: %w", err)
		}

		allDevices, err := p.fetchAllDevices(ctx, cli, key, lim, log)
		if err != nil {
			return err
		}

		var latestDevice time.Time
		for i := range allDevices {
			d := &allDevices[i]
			if d.LastUpdated.After(latestDevice) {
				latestDevice = d.LastUpdated
			}

			devUsers, _, err := getDeviceUsers(ctx, cli, p.cfg.Domain, key, d.ID, nil, OmitNone, lim, log)
			if errors.As(err, new(notFoundError)) {
				// The device was deleted after it was listed. Leaving it
				// out of the set reports its deletion below if an earlier
				// sync saw it.
				log.Info("device deleted during sync, skipping", "device", d.ID)
				continue
			}
			if err != nil {
				return fmt.Errorf("okta: get device users for %s: %w", d.ID, err)
			}
			d.Users = devUsers
			devices.Add(d.ID)

			action := entcollect.ActionDiscovered
			if devices.WasPresent(d.ID) {
				action = entcollect.ActionModified
			}

			if err := pub(ctx, entcollect.Document{
				ID:        d.ID,
				Kind:      entcollect.KindDevice,
				Action:    action,
				Timestamp: now,
				Fields:    map[string]any{"okta": d, "device.id": d.ID},
			}); err != nil {
				return fmt.Errorf("okta: publish device: %w", err)
			}
		}

		for _, id := range devices.Missing() {
			if err := pub(ctx, entcollect.Document{
				ID:        id,
				Kind:      entcollect.KindDevice,
				Action:    entcollect.ActionDeleted,
				Timestamp: now,
				Fields:    map[string]any{"device.id": id},
			}); err != nil {
				return fmt.Errorf("okta: publish device deletion: %w", err)
			}
		}

		if err := devices.Save(store); err != nil {
			return fmt.Errorf("okta: save devices idset: %w", err)
		}
		if !latestDevice.IsZero() {
			if err := store.Set(keyCursorDeviceLastSync, latestDevice); err != nil {
				return fmt.Errorf("okta: set device cursor: %w", err)
			}
		}
	}

	if p.cfg.wantGroups() {
		groups := idset.New(p.cfg.IDSetShards, idset.WithPrefix("okta.groups."))
		if err := groups.Load(store); err != nil {
			return fmt.Errorf("okta: load groups idset: %w", err)
		}

		// Fetched once for the whole sync, not once per group. A failure is
		// not fatal: the group nodes are still worth collecting without the
		// roles they grant.
		var appRoles *groupAppRoles
		if p.cfg.wantGroupAppRoles() {
			appRoles, err = p.fetchGroupAppRoles(ctx, cli, key, lim, log)
			if err != nil {
				log.Warn("group application roles enrichment failed, continuing without it", "error", err)
				skipped.add("group application roles", err)
			}
		}

		var latestGroup time.Time
		for i := range allGroups {
			g := &allGroups[i]
			if g.LastUpdated != nil && g.LastUpdated.After(latestGroup) {
				latestGroup = *g.LastUpdated
			}
			groups.Add(g.ID)

			action := entcollect.ActionDiscovered
			if groups.WasPresent(g.ID) {
				action = entcollect.ActionModified
			}

			fields := map[string]any{"okta": g, "group.id": g.ID}
			groupName, _ := g.Profile["name"].(string)
			if a := appRoles.forGroup(g.ID, groupName); len(a) != 0 {
				fields["app_assignments"] = a
			}
			if err := pub(ctx, entcollect.Document{
				ID:        g.ID,
				Kind:      entcollect.KindGroup,
				Action:    action,
				Timestamp: now,
				Fields:    fields,
			}); err != nil {
				return fmt.Errorf("okta: publish group: %w", err)
			}
		}

		for _, id := range groups.Missing() {
			if err := pub(ctx, entcollect.Document{
				ID:        id,
				Kind:      entcollect.KindGroup,
				Action:    entcollect.ActionDeleted,
				Timestamp: now,
				Fields:    map[string]any{"group.id": id},
			}); err != nil {
				return fmt.Errorf("okta: publish group deletion: %w", err)
			}
		}

		if err := groups.Save(store); err != nil {
			return fmt.Errorf("okta: save groups idset: %w", err)
		}
		if !latestGroup.IsZero() {
			if err := store.Set(keyCursorGroupLastSync, latestGroup); err != nil {
				return fmt.Errorf("okta: set group cursor: %w", err)
			}
		}
	}

	return skipped.err()
}

// IncrementalSync fetches only entities changed since the last sync. Idsets
// are not touched — incremental sync cannot distinguish "unchanged" from
// "deleted", so running the idset would cause false deletions on the next
// full sync.
func (p *Provider) IncrementalSync(ctx context.Context, store entcollect.Store, pub entcollect.Publisher, log *slog.Logger) error {
	var skipped skippedEnrichment
	cli, key, err := p.authClient(ctx)
	if err != nil {
		return fmt.Errorf("okta: auth: %w", err)
	}
	lim := NewRateLimiter(p.cfg.LimitWindow, p.cfg.LimitFixed)
	now := time.Now().UTC()
	enrich := p.cfg.enrichmentSet()

	if p.cfg.wantUsers() {
		userSince, err := loadCursor(store, keyCursorUserLastUpdate, keyCursorUserLastSync)
		if err != nil {
			return err
		}

		query := url.Values{}
		if !userSince.IsZero() {
			query.Set("search", fmt.Sprintf(`lastUpdated ge "%s" and status pr`, userSince.Format(ISO8601)))
		} else {
			query.Set("search", "status pr")
		}

		users, latestUser, err := p.paginateUsers(ctx, cli, key, query, lim, log)
		if err != nil {
			return err
		}

		var supervisesMapping map[string][]SupervisedUser
		if enrich["supervises"] {
			supervisesMapping = buildSupervisesMap(users)
		}

		permCache := make(map[string][]Permission)
		for _, u := range users {
			fields := map[string]any{
				"okta":    u,
				"user.id": u.ID,
			}

			if enrich["groups"] {
				groups, _, err := getUserGroups(ctx, cli, p.cfg.Domain, key, u.ID, lim, p.enrichBudget, log)
				switch {
				case err == nil:
					fields["groups"] = groups
				case ctx.Err() != nil:
					return fmt.Errorf("okta: get groups for user %s: %w", u.ID, err)
				default:
					log.Warn("groups enrichment failed, continuing without groups data", "user", u.ID, "error", err)
					skipped.add("groups for user "+u.ID, err)
				}
			}
			if supervisesMapping != nil {
				if subs := supervisesMapping[u.ID]; subs != nil {
					fields["supervises"] = subs
				}
			}
			if err := p.enrichUser(ctx, cli, key, lim, log, enrich, permCache, &skipped, &u, fields); err != nil {
				return err
			}

			if err := pub(ctx, entcollect.Document{
				ID:        u.ID,
				Kind:      entcollect.KindUser,
				Action:    entcollect.ActionModified,
				Timestamp: now,
				Fields:    fields,
			}); err != nil {
				return fmt.Errorf("okta: publish user: %w", err)
			}
		}

		if !latestUser.IsZero() {
			if err := store.Set(keyCursorUserLastUpdate, latestUser); err != nil {
				return fmt.Errorf("okta: set user cursor: %w", err)
			}
		}
	}

	if p.cfg.wantDevices() {
		deviceSince, err := loadCursor(store, keyCursorDeviceLastUpdate, keyCursorDeviceLastSync)
		if err != nil {
			return err
		}

		query := url.Values{}
		if !deviceSince.IsZero() {
			query.Set("search", fmt.Sprintf(`lastUpdated ge "%s" and status pr`, deviceSince.Format(ISO8601)))
		}

		devices, err := p.paginateDevices(ctx, cli, key, query, lim, log)
		if err != nil {
			return err
		}

		var latestDevice time.Time
		for i := range devices {
			d := &devices[i]
			if d.LastUpdated.After(latestDevice) {
				latestDevice = d.LastUpdated
			}
			devUsers, _, err := getDeviceUsers(ctx, cli, p.cfg.Domain, key, d.ID, nil, OmitNone, lim, log)
			if errors.As(err, new(notFoundError)) {
				// The device was deleted after it was listed. The next
				// full sync reports its deletion.
				log.Info("device deleted during sync, skipping", "device", d.ID)
				continue
			}
			if err != nil {
				return fmt.Errorf("okta: get device users for %s: %w", d.ID, err)
			}
			d.Users = devUsers

			if err := pub(ctx, entcollect.Document{
				ID:        d.ID,
				Kind:      entcollect.KindDevice,
				Action:    entcollect.ActionModified,
				Timestamp: now,
				Fields:    map[string]any{"okta": d, "device.id": d.ID},
			}); err != nil {
				return fmt.Errorf("okta: publish device: %w", err)
			}
		}

		if !latestDevice.IsZero() {
			if err := store.Set(keyCursorDeviceLastUpdate, latestDevice); err != nil {
				return fmt.Errorf("okta: set device cursor: %w", err)
			}
		}
	}

	if p.cfg.wantGroups() {
		groupSince, err := loadCursor(store, keyCursorGroupLastUpdate, keyCursorGroupLastSync)
		if err != nil {
			return err
		}

		query := url.Values{}
		if !groupSince.IsZero() {
			query.Set("search", fmt.Sprintf(`lastUpdated ge "%s"`, groupSince.Format(ISO8601)))
		}

		// The cursor tracks lastUpdated, which covers renames and profile
		// edits. Membership changes move lastMembershipUpdated instead, and
		// are not tracked here because the group document carries no members:
		// membership reaches the graph from the user side.
		groups, err := p.paginateGroupsQuery(ctx, cli, key, query, lim, log)
		if err != nil {
			return err
		}

		// Fetched once for the whole sync, not once per group, and only when
		// there are groups to attach them to. A failure is not fatal: the
		// group is still worth republishing without the roles it grants.
		var appRoles *groupAppRoles
		if p.cfg.wantGroupAppRoles() && len(groups) != 0 {
			appRoles, err = p.fetchGroupAppRoles(ctx, cli, key, lim, log)
			if err != nil {
				log.Warn("group application roles enrichment failed, continuing without it", "error", err)
				skipped.add("group application roles", err)
			}
		}

		var latestGroup time.Time
		for i := range groups {
			g := &groups[i]
			if g.LastUpdated != nil && g.LastUpdated.After(latestGroup) {
				latestGroup = *g.LastUpdated
			}
			fields := map[string]any{"okta": g, "group.id": g.ID}
			groupName, _ := g.Profile["name"].(string)
			if a := appRoles.forGroup(g.ID, groupName); len(a) != 0 {
				fields["app_assignments"] = a
			}
			if err := pub(ctx, entcollect.Document{
				ID:        g.ID,
				Kind:      entcollect.KindGroup,
				Action:    entcollect.ActionModified,
				Timestamp: now,
				Fields:    fields,
			}); err != nil {
				return fmt.Errorf("okta: publish group: %w", err)
			}
		}

		if !latestGroup.IsZero() {
			if err := store.Set(keyCursorGroupLastUpdate, latestGroup); err != nil {
				return fmt.Errorf("okta: set group cursor: %w", err)
			}
		}
	}

	return skipped.err()
}

// loadCursor reads the incremental update cursor, falling back to the
// full sync cursor if no incremental value has been written yet.
func loadCursor(store entcollect.Store, updateKey, syncKey string) (time.Time, error) {
	var t time.Time
	err := store.Get(updateKey, &t)
	if err != nil && !isKeyNotFound(err) {
		return time.Time{}, fmt.Errorf("okta: get cursor %s: %w", updateKey, err)
	}
	if !t.IsZero() {
		return t, nil
	}
	err = store.Get(syncKey, &t)
	if err != nil && !isKeyNotFound(err) {
		return time.Time{}, fmt.Errorf("okta: get cursor %s: %w", syncKey, err)
	}
	return t, nil
}

// authClient returns an HTTP client and API key for requests. For token
// auth, the base client is returned with the token. For OAuth2, a new
// client with an OAuth2 transport is returned (key is empty since the
// transport sets Authorization).
func (p *Provider) authClient(ctx context.Context) (*http.Client, string, error) {
	if p.cfg.Token != "" {
		return p.client, p.cfg.Token, nil
	}
	if p.cfg.OAuth2 != nil {
		cli, err := newOAuth2Client(ctx, p.client, *p.cfg.OAuth2)
		if err != nil {
			return nil, "", err
		}
		return cli, "", nil
	}
	return nil, "", errors.New("no auth configured")
}

// fetchAllUsers retrieves all users from Okta with search=status pr to
// include all statuses. Returns all users and the latest lastUpdated.
func (p *Provider) fetchAllUsers(ctx context.Context, cli *http.Client, key string, lim *RateLimiter, log *slog.Logger) ([]User, time.Time, error) {
	query := url.Values{"search": {"status pr"}}
	if p.cfg.BatchSize > 0 {
		query.Set("limit", fmt.Sprint(p.cfg.BatchSize))
	}
	return p.paginateUsers(ctx, cli, key, query, lim, log)
}

// paginateUsers fetches users with pagination, tracking the latest lastUpdated.
func (p *Provider) paginateUsers(ctx context.Context, cli *http.Client, key string, query url.Values, lim *RateLimiter, log *slog.Logger) ([]User, time.Time, error) {
	omit := OmitCredentials | OmitCredentialsLinks | OmitTransitioningToStatus
	var all []User
	var latest time.Time

	for {
		batch, headers, err := getUsers(ctx, cli, p.cfg.Domain, key, query, omit, lim, log)
		if err != nil {
			return nil, time.Time{}, fmt.Errorf("okta: get users: %w", err)
		}
		for _, u := range batch {
			if u.LastUpdated.After(latest) {
				latest = u.LastUpdated
			}
		}
		all = append(all, batch...)
		log.Info("received users from API", "count", len(batch), "total", len(all))

		query, err = Next(headers)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, time.Time{}, fmt.Errorf("okta: parse pagination: %w", err)
		}
	}
	return all, latest, nil
}

// buildGroupMapping fetches the members of each listed group, writing
// edges into a scratch database. Returns a groupStore handle for per-user
// group lookup. The caller must call Close on the returned handle.
func (p *Provider) buildGroupMapping(ctx context.Context, cli *http.Client, key string, allGroups []Group, lim *RateLimiter, log *slog.Logger) (*groupStore, error) {
	gs, err := newGroupStore(p.cfg.ScratchDir)
	if err != nil {
		return nil, fmt.Errorf("okta: open scratch for groups: %w", err)
	}

	for _, g := range allGroups {
		members, err := p.paginateGroupMembers(ctx, cli, key, g.ID, lim, log)
		if err != nil {
			gs.Close()
			return nil, err
		}
		// Only the fields the per-user membership endpoint would have
		// returned are kept here. The org-wide listing carries more, but
		// putting it on the user document would both change that document's
		// shape and make it differ from the legacy collector's, which has
		// only the per-user endpoint to work from.
		membership := Group{ID: g.ID, Profile: g.Profile}
		if err := gs.addGroupMembers(membership, members); err != nil {
			gs.Close()
			return nil, fmt.Errorf("okta: write group %s members: %w", g.ID, err)
		}
	}
	log.Info("built bulk group mapping", "groups", len(allGroups))
	return gs, nil
}

func (p *Provider) paginateGroups(ctx context.Context, cli *http.Client, key string, lim *RateLimiter, log *slog.Logger) ([]Group, error) {
	return p.paginateGroupsQuery(ctx, cli, key, url.Values{}, lim, log)
}

// fetchGroupAppRoles returns, per group ID, the application assignments that
// grant it roles. The listing is per application rather than per group: one
// call finds the applications, then one paged listing per application returns
// every group assigned to it. That keeps the cost proportional to the number
// of federation applications, which is small, rather than to the number of
// groups.
func (p *Provider) fetchGroupAppRoles(ctx context.Context, cli *http.Client, key string, lim *RateLimiter, log *slog.Logger) (*groupAppRoles, error) {
	out := &groupAppRoles{byGroupID: make(map[string][]AppAssignment)}

	for _, name := range p.cfg.groupAppNames() {
		query := url.Values{}
		query.Set("filter", fmt.Sprintf(`name eq %q`, name))
		if p.cfg.BatchSize > 0 {
			query.Set("limit", fmt.Sprint(p.cfg.BatchSize))
		}

		var apps []App
		for {
			batch, headers, err := getApps(ctx, cli, p.cfg.Domain, key, query, lim, log)
			if err != nil {
				return nil, fmt.Errorf("okta: list %s applications: %w", name, err)
			}
			apps = append(apps, batch...)

			query, err = Next(headers)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return nil, fmt.Errorf("okta: parse application pagination: %w", err)
			}
		}
		if len(apps) == 0 {
			log.Info("no application found, no group roles to collect", "app", name)
			continue
		}

		for _, app := range apps {
			// With group mapping enabled the application derives roles from
			// group names and stores nothing on the assignment, usually
			// dropping the explicit assignment altogether. Listing its groups
			// would return an empty set, so take the mapper instead.
			mapper, err := NewGroupRoleMapper(app)
			if err != nil {
				return nil, err
			}
			if mapper != nil {
				log.Info("application maps roles from group names", "app", app.ID)
				out.mappers = append(out.mappers, mapper)
				continue
			}

			groupQuery := url.Values{}
			if p.cfg.BatchSize > 0 {
				groupQuery.Set("limit", fmt.Sprint(p.cfg.BatchSize))
			}
			for {
				batch, headers, err := getAppGroupAssignments(ctx, cli, p.cfg.Domain, key, app.ID, groupQuery, lim, log)
				if err != nil {
					return nil, fmt.Errorf("okta: list group assignments for application %s: %w", app.ID, err)
				}
				for _, a := range batch {
					out.byGroupID[a.ID] = append(out.byGroupID[a.ID], AppAssignment{
						AppID:    app.ID,
						AppName:  app.Name,
						AppLabel: app.Label,
						Profile:  a.Profile,
						Roles:    NormalizeSAMLRoles(a.Profile),
					})
				}

				groupQuery, err = Next(headers)
				if errors.Is(err, io.EOF) {
					break
				}
				if err != nil {
					return nil, fmt.Errorf("okta: parse assignment pagination: %w", err)
				}
			}
		}
	}

	return out, nil
}

// groupAppRoles holds the result of reading the configured applications. The
// two fields are the two ways an application can express what it grants a
// group: byGroupID for applications that store roles on the assignment, and
// mappers for those that derive them from the group's name.
type groupAppRoles struct {
	byGroupID map[string][]AppAssignment
	mappers   []*GroupRoleMapper
}

// forGroup returns everything the configured applications grant one group.
func (g *groupAppRoles) forGroup(id, name string) []AppAssignment {
	if g == nil {
		return nil
	}
	assignments := g.byGroupID[id]
	for _, m := range g.mappers {
		if a := m.Assignment(name); a != nil {
			assignments = append(assignments, *a)
		}
	}
	return assignments
}

// paginateGroupsQuery pages the org-wide group listing, optionally filtered.
func (p *Provider) paginateGroupsQuery(ctx context.Context, cli *http.Client, key string, query url.Values, lim *RateLimiter, log *slog.Logger) ([]Group, error) {
	if p.cfg.BatchSize > 0 {
		query.Set("limit", fmt.Sprint(p.cfg.BatchSize))
	}
	var all []Group
	for {
		batch, headers, err := getGroups(ctx, cli, p.cfg.Domain, key, query, lim, log)
		if err != nil {
			return nil, fmt.Errorf("okta: get groups: %w", err)
		}
		all = append(all, batch...)

		query, err = Next(headers)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("okta: parse group pagination: %w", err)
		}
	}
	log.Info("received groups from API", "count", len(all))
	return all, nil
}

func (p *Provider) paginateGroupMembers(ctx context.Context, cli *http.Client, key, groupID string, lim *RateLimiter, log *slog.Logger) ([]User, error) {
	var all []User
	query := url.Values{}
	if p.cfg.BatchSize > 0 {
		query.Set("limit", fmt.Sprint(p.cfg.BatchSize))
	}
	for {
		batch, headers, err := getGroupMembers(ctx, cli, p.cfg.Domain, key, groupID, query, lim, log)
		if err != nil {
			return nil, fmt.Errorf("okta: get group %s members: %w", groupID, err)
		}
		all = append(all, batch...)

		query, err = Next(headers)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("okta: parse group member pagination: %w", err)
		}
	}
	return all, nil
}

// fetchAllDevices retrieves all devices from Okta.
func (p *Provider) fetchAllDevices(ctx context.Context, cli *http.Client, key string, lim *RateLimiter, log *slog.Logger) ([]Device, error) {
	return p.paginateDevices(ctx, cli, key, nil, lim, log)
}

func (p *Provider) paginateDevices(ctx context.Context, cli *http.Client, key string, query url.Values, lim *RateLimiter, log *slog.Logger) ([]Device, error) {
	if query == nil {
		query = url.Values{}
	}
	var all []Device
	for {
		batch, headers, err := getDevices(ctx, cli, p.cfg.Domain, key, query, lim, log)
		if err != nil {
			return nil, fmt.Errorf("okta: get devices: %w", err)
		}
		all = append(all, batch...)

		query, err = Next(headers)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("okta: parse device pagination: %w", err)
		}
	}
	log.Info("received devices from API", "count", len(all))
	return all, nil
}

// enrichUser adds optional per-user enrichment to fields.
//
// Enrichment failures are not fatal: an entity that disappears between
// the bulk fetch and the enrichment call (typically a deleted user or
// role, surfacing as an API 404) is logged and skipped so that a single
// stale entity cannot abort the whole sync. This matches the legacy
// filebeat provider's behaviour. The one exception is the sync's own
// context being done (ctx.Err() != nil): then the failure is propagated
// so that a cancelled sync aborts promptly instead of warning through
// every remaining user.
func (p *Provider) enrichUser(ctx context.Context, cli *http.Client, key string, lim *RateLimiter, log *slog.Logger, enrich map[string]bool, permCache map[string][]Permission, skipped *skippedEnrichment, u *User, fields map[string]any) error {
	if enrich["factors"] {
		factors, _, err := getUserFactors(ctx, cli, p.cfg.Domain, key, u.ID, lim, p.enrichBudget, log)
		switch {
		case err == nil:
			fields["factors"] = factors
		case ctx.Err() != nil:
			return fmt.Errorf("okta: get factors for user %s: %w", u.ID, err)
		default:
			log.Warn("factors enrichment failed, continuing without factors data", "user", u.ID, "error", err)
			skipped.add("factors for user "+u.ID, err)
		}
	}
	if enrich["roles"] {
		roles, _, err := getUserRoles(ctx, cli, p.cfg.Domain, key, u.ID, lim, p.enrichBudget, log)
		switch {
		case err == nil:
			if enrich["permissions"] {
				for i := range roles {
					// Okta has permissions only for custom roles.
					if roles[i].Type != "CUSTOM" {
						continue
					}
					roleID := roles[i].RoleID
					if roleID == "" {
						roleID = roles[i].ID
					}
					if cached, ok := permCache[roleID]; ok {
						roles[i].Permissions = cached
						continue
					}
					perms, _, err := getRolePermissions(ctx, cli, p.cfg.Domain, key, roleID, lim, p.enrichBudget, log)
					if err != nil {
						if ctx.Err() != nil {
							return fmt.Errorf("okta: get permissions for role %s: %w", roleID, err)
						}
						log.Warn("permissions enrichment failed, continuing without permissions data", "user", u.ID, "role", roleID, "error", err)
						skipped.add("permissions for role "+roleID, err)
						continue
					}
					permCache[roleID] = perms
					roles[i].Permissions = perms
				}
			}
			fields["roles"] = roles
		case ctx.Err() != nil:
			return fmt.Errorf("okta: get roles for user %s: %w", u.ID, err)
		default:
			log.Warn("roles enrichment failed, continuing without roles data", "user", u.ID, "error", err)
			skipped.add("roles for user "+u.ID, err)
		}
	}
	if enrich["devices"] {
		devs, _, err := getUserDevices(ctx, cli, p.cfg.Domain, key, u.ID, lim, p.enrichBudget, log)
		switch {
		case err == nil:
			fields["devices"] = devs
		case ctx.Err() != nil:
			return fmt.Errorf("okta: get devices for user %s: %w", u.ID, err)
		default:
			log.Warn("devices enrichment failed, continuing without devices data", "user", u.ID, "error", err)
			skipped.add("devices for user "+u.ID, err)
		}
	}
	return nil
}

// skippedEnrichment records per-user enrichment requests that failed and
// were skipped during a sync.
type skippedEnrichment struct {
	n     int
	first error
}

// add records a skipped request for what, for example "factors for user
// 00u1". A 404 is not recorded: it means the user or role was deleted
// after it was listed, and the next sync will not see it.
func (s *skippedEnrichment) add(what string, err error) {
	if errors.As(err, new(notFoundError)) {
		return
	}
	if s.n == 0 {
		s.first = fmt.Errorf("%s: %w", what, err)
	}
	s.n++
}

// err returns an *entcollect.IncompleteError describing the skipped
// requests, or nil if there were none.
func (s *skippedEnrichment) err() error {
	if s.n == 0 {
		return nil
	}
	return &entcollect.IncompleteError{Err: fmt.Errorf("okta: %d enrichment requests failed and were skipped; first: %w", s.n, s.first)}
}

// buildSupervisesMap builds a map from manager user ID to the users they
// manage, based on profile.managerId. Only users in the given slice
// contribute — managers outside the set won't appear.
func buildSupervisesMap(users []User) map[string][]SupervisedUser {
	m := make(map[string][]SupervisedUser)
	for _, u := range users {
		if u.Profile == nil {
			continue
		}
		managerID, _ := u.Profile["managerId"].(string)
		if managerID == "" {
			continue
		}
		email, _ := u.Profile["email"].(string)
		login, _ := u.Profile["login"].(string)
		m[managerID] = append(m[managerID], SupervisedUser{
			ID:       u.ID,
			Email:    email,
			Username: login,
		})
	}
	return m
}

func isKeyNotFound(err error) bool {
	return errors.Is(err, entcollect.ErrKeyNotFound)
}
