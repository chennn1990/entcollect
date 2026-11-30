// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License;
// you may not use this file except in compliance with the Elastic License.

// Package ad provides an Active Directory identity provider for the
// entcollect library.
//
// The provider syncs users, devices (computers), and optionally empty
// groups from an Active Directory domain via LDAP. FullSync performs
// exhaustive enumeration with idset-based deletion detection;
// IncrementalSync fetches only entities changed since the last sync
// (via the whenChanged LDAP attribute) and does not touch idsets.
package ad

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/elastic/entcollect"
	"github.com/elastic/entcollect/idset"
)

// keyCursorWhenChanged is the key of the whenChanged cursor that users,
// devices and empty groups used to share. Each now has its own cursor (see
// cursorKey). IncrementalSync falls back to the shared cursor for a kind
// with no cursor of its own, and FullSync deletes it.
const keyCursorWhenChanged = "ad.cursor.when_changed"

// cursorKey returns the key of the whenChanged cursor for kind: "user",
// "device" or "group". Each kind has its own cursor because a cursor shared
// across kinds skips a change to one kind that is older than the latest
// change to another.
func cursorKey(kind string) string {
	return "ad.cursor." + kind + ".when_changed"
}

// Provider syncs Active Directory identities via the entcollect.Provider
// interface.
type Provider struct {
	cfg    Config
	baseDN *ldap.DN

	// dropMember is whether to remove the member attribute from the
	// groups embedded in user and device documents.
	dropMember bool
}

var _ entcollect.Provider = (*Provider)(nil)

// New returns a Provider. The Config must have been validated.
func New(cfg Config) (*Provider, error) {
	base, err := ldap.ParseDN(cfg.BaseDN)
	if err != nil {
		return nil, fmt.Errorf("ad: parse base DN: %w", err)
	}
	cfg.UserAttrs = withMandatory(cfg.UserAttrs, "distinguishedName", "whenChanged")
	cfg.GrpAttrs = withMandatory(cfg.GrpAttrs, "distinguishedName", "whenChanged")
	drop := !cfg.PreserveGroupMemberList && !slices.ContainsFunc(cfg.GrpAttrs, isMember)
	return &Provider{cfg: cfg, baseDN: base, dropMember: drop}, nil
}

// FullSync enumerates all entities from Active Directory, emits a
// document for each, and detects deletions via idsets. It ignores the
// whenChanged cursors, and sets each kind's cursor to the latest
// whenChanged it saw for that kind.
func (p *Provider) FullSync(ctx context.Context, store entcollect.Store, pub entcollect.Publisher, log *slog.Logger) error {
	now := time.Now().UTC()

	// The ID set of each kind synced, in the order synced. Deletions are
	// reported, and the sets and cursors saved, after every kind has been
	// collected.
	type kindSet struct {
		name    string
		kind    entcollect.EntityKind
		idField string
		ids     *idset.Set
		// emptiable is whether the set can legitimately become empty.
		emptiable bool
		// cursor is the kind's cursor name for setCursor, and wc the
		// latest whenChanged seen for the kind.
		cursor string
		wc     time.Time
	}
	var sets []kindSet

	if p.cfg.wantUsers() {
		users := idset.New(p.cfg.IDSetShards, idset.WithPrefix("ad.users."))
		if err := users.Load(store); err != nil {
			return fmt.Errorf("ad: load users idset: %w", err)
		}
		wc, err := p.syncEntities(ctx, pub, log, users, "user", now, time.Time{})
		if err != nil {
			return err
		}
		sets = append(sets, kindSet{"users", entcollect.KindUser, "user.id", users, false, "user", wc})
	}

	if p.cfg.wantDevices() {
		devices := idset.New(p.cfg.IDSetShards, idset.WithPrefix("ad.devices."))
		if err := devices.Load(store); err != nil {
			return fmt.Errorf("ad: load devices idset: %w", err)
		}
		wc, err := p.syncEntities(ctx, pub, log, devices, "device", now, time.Time{})
		if err != nil {
			return err
		}
		sets = append(sets, kindSet{"devices", entcollect.KindDevice, "device.id", devices, false, "device", wc})
	}

	if p.cfg.IncludeEmptyGroups {
		groups := idset.New(p.cfg.IDSetShards, idset.WithPrefix("ad.groups."))
		if err := groups.Load(store); err != nil {
			return fmt.Errorf("ad: load groups idset: %w", err)
		}
		wc, err := p.syncEmptyGroups(ctx, pub, log, groups, now, time.Time{})
		if err != nil {
			return err
		}
		// The empty groups can all gain members in normal use.
		sets = append(sets, kindSet{"groups", entcollect.KindGroup, "group.id", groups, true, "group", wc})
	}

	// Check every kind before reporting any deletions, so that a kind that
	// came back empty stops them all.
	for _, k := range sets {
		if k.emptiable {
			continue
		}
		if err := k.ids.CheckNotEmptied(); err != nil {
			return fmt.Errorf("ad: %s: %w", k.name, err)
		}
	}
	for _, k := range sets {
		if err := p.emitDeletions(ctx, pub, k.ids, k.kind, k.idField, now); err != nil {
			return err
		}
		if err := k.ids.Save(store); err != nil {
			return fmt.Errorf("ad: save %s idset: %w", k.name, err)
		}
		if err := setCursor(store, k.cursor, k.wc); err != nil {
			return err
		}
	}
	// Every kind now has its own cursor, or none if it has no entities.
	if err := store.Delete(keyCursorWhenChanged); err != nil {
		return fmt.Errorf("ad: delete shared cursor: %w", err)
	}
	return nil
}

// IncrementalSync fetches only entities changed since the last sync.
// Idsets are not loaded, updated, or saved: incremental sync has no
// way to distinguish "not returned because unchanged" from "deleted",
// so running the idset would cause false deletions on the next full sync.
func (p *Provider) IncrementalSync(ctx context.Context, store entcollect.Store, pub entcollect.Publisher, log *slog.Logger) error {
	now := time.Now().UTC()

	if p.cfg.wantUsers() {
		since, err := getCursor(store, "user")
		if err != nil {
			return err
		}
		wc, err := p.syncEntities(ctx, pub, log, nil, "user", now, since)
		if err != nil {
			return err
		}
		if err := setCursor(store, "user", wc); err != nil {
			return err
		}
	}

	if p.cfg.wantDevices() {
		since, err := getCursor(store, "device")
		if err != nil {
			return err
		}
		wc, err := p.syncEntities(ctx, pub, log, nil, "device", now, since)
		if err != nil {
			return err
		}
		if err := setCursor(store, "device", wc); err != nil {
			return err
		}
	}

	if p.cfg.IncludeEmptyGroups {
		since, err := getCursor(store, "group")
		if err != nil {
			return err
		}
		wc, err := p.syncEmptyGroups(ctx, pub, log, nil, now, since)
		if err != nil {
			return err
		}
		if err := setCursor(store, "group", wc); err != nil {
			return err
		}
	}
	return nil
}

// getCursor returns the whenChanged cursor for kind. If kind has no cursor
// of its own, it returns the shared cursor from before each kind had one,
// or the zero time if there is neither.
func getCursor(store entcollect.Store, kind string) (time.Time, error) {
	var since time.Time
	key := cursorKey(kind)
	err := store.Get(key, &since)
	if isKeyNotFound(err) {
		key = keyCursorWhenChanged
		err = store.Get(key, &since)
	}
	if err != nil && !isKeyNotFound(err) {
		return time.Time{}, fmt.Errorf("ad: get %s cursor %s: %w", kind, key, err)
	}
	return since, nil
}

// setCursor sets the whenChanged cursor for kind to wc, unless wc is zero
// because the sync saw no entities of that kind.
func setCursor(store entcollect.Store, kind string, wc time.Time) error {
	if wc.IsZero() {
		return nil
	}
	if err := store.Set(cursorKey(kind), wc); err != nil {
		return fmt.Errorf("ad: set %s cursor: %w", kind, err)
	}
	return nil
}

// syncEntities fetches users or devices (controlled by entTyp) from AD
// and publishes a document for each. If ids is non-nil, entity IDs are
// added to it for deletion detection. Returns the latest whenChanged
// timestamp seen.
func (p *Provider) syncEntities(ctx context.Context, pub entcollect.Publisher, log *slog.Logger, ids *idset.Set, entTyp string, now, since time.Time) (time.Time, error) {
	query, kind, idField := p.entityParams(entTyp)
	entries, err := GetDetails(ctx, query, p.cfg.URL, p.cfg.User, p.cfg.Password, p.baseDN, since, p.cfg.UserAttrs, p.cfg.GrpAttrs, p.cfg.PagingSize, nil, p.cfg.TLS, entTyp)
	if err != nil {
		return time.Time{}, fmt.Errorf("ad: get %s details: %w", entTyp, err)
	}
	log.Info("received entities from API", "type", entTyp, "count", len(entries))

	var latestWC time.Time
	for _, e := range entries {
		if ids != nil {
			ids.Add(e.ID)
		}

		action := entcollect.ActionDiscovered
		if ids != nil && ids.WasPresent(e.ID) {
			action = entcollect.ActionModified
		}

		if p.dropMember {
			dropMember(e.Groups)
		}
		err := pub(ctx, entcollect.Document{
			ID:        e.ID,
			Kind:      kind,
			Action:    action,
			Timestamp: now,
			Fields:    map[string]any{"activedirectory": e, idField: e.ID},
		})
		if err != nil {
			return time.Time{}, fmt.Errorf("ad: publish %s: %w", entTyp, err)
		}
		if e.WhenChanged.After(latestWC) {
			latestWC = e.WhenChanged
		}
	}
	return latestWC, nil
}

// dropMember removes the member attribute from groups. Groups are embedded
// in every entity that belongs to them, and member lists the DN of every
// member, so it can make each entity's document very large.
func dropMember(groups []any) {
	for _, g := range groups {
		g, ok := g.(map[string]any)
		if !ok {
			continue
		}
		for name := range g {
			if isMember(name) {
				delete(g, name)
			}
		}
	}
}

// isMember reports whether name is the member attribute. Active Directory
// names it member;range=0-1499, for example, when a group has more members
// than it returns in one response.
func isMember(name string) bool {
	attr, _, _ := strings.Cut(name, ";")
	return strings.EqualFold(attr, "member")
}

func (p *Provider) entityParams(entTyp string) (query string, kind entcollect.EntityKind, idField string) {
	switch entTyp {
	case "user":
		query = "(&(objectCategory=person)(objectClass=user))"
		if p.cfg.UserQuery != "" {
			query = p.cfg.UserQuery
		}
		return query, entcollect.KindUser, "user.id"
	case "device":
		query = "(&(objectClass=computer)(objectClass=user))"
		if p.cfg.DeviceQuery != "" {
			query = p.cfg.DeviceQuery
		}
		return query, entcollect.KindDevice, "device.id"
	default:
		panic("unreachable: invalid entTyp " + entTyp)
	}
}

// syncEmptyGroups fetches groups with no direct members and publishes a
// document for each. If ids is non-nil, group IDs are added. Returns the
// latest whenChanged timestamp seen.
func (p *Provider) syncEmptyGroups(ctx context.Context, pub entcollect.Publisher, log *slog.Logger, ids *idset.Set, now, since time.Time) (time.Time, error) {
	entries, err := GetEmptyGroups(ctx, p.cfg.URL, p.cfg.User, p.cfg.Password, p.baseDN, since, p.cfg.GrpAttrs, p.cfg.PagingSize, nil, p.cfg.TLS)
	if err != nil {
		return time.Time{}, fmt.Errorf("ad: get empty groups: %w", err)
	}
	log.Info("received empty groups from API", "count", len(entries))

	var latestWC time.Time
	for _, e := range entries {
		if ids != nil {
			ids.Add(e.ID)
		}

		action := entcollect.ActionDiscovered
		if ids != nil && ids.WasPresent(e.ID) {
			action = entcollect.ActionModified
		}

		err := pub(ctx, entcollect.Document{
			ID:        e.ID,
			Kind:      entcollect.KindGroup,
			Action:    action,
			Timestamp: now,
			Fields:    map[string]any{"activedirectory": e, "group.id": e.ID},
		})
		if err != nil {
			return time.Time{}, fmt.Errorf("ad: publish group: %w", err)
		}
		if e.WhenChanged.After(latestWC) {
			latestWC = e.WhenChanged
		}
	}
	return latestWC, nil
}

func (p *Provider) emitDeletions(ctx context.Context, pub entcollect.Publisher, ids *idset.Set, kind entcollect.EntityKind, idField string, now time.Time) error {
	for _, id := range ids.Missing() {
		err := pub(ctx, entcollect.Document{
			ID:        id,
			Kind:      kind,
			Action:    entcollect.ActionDeleted,
			Timestamp: now,
			Fields:    map[string]any{idField: id},
		})
		if err != nil {
			return fmt.Errorf("ad: publish %s deletion: %w", strings.TrimSuffix(idField, ".id"), err)
		}
	}
	return nil
}

func isKeyNotFound(err error) bool {
	return errors.Is(err, entcollect.ErrKeyNotFound)
}
