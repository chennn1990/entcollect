// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License;
// you may not use this file except in compliance with the Elastic License.

package okta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/elastic/entcollect/internal/httpretry"
)

// ISO8601 is the time format accepted by Okta queries.
const ISO8601 = "2006-01-02T15:04:05.000Z"

// User is an Okta user's details.
//
// See https://developer.okta.com/docs/reference/api/users/#user-properties for details.
type User struct {
	ID                    string         `json:"id"`
	Status                string         `json:"status"`
	Created               time.Time      `json:"created"`
	Activated             time.Time      `json:"activated"`
	StatusChanged         *time.Time     `json:"statusChanged,omitempty"`
	LastLogin             *time.Time     `json:"lastLogin,omitempty"`
	LastUpdated           time.Time      `json:"lastUpdated"`
	PasswordChanged       *time.Time     `json:"passwordChanged,omitempty"`
	Type                  map[string]any `json:"type"`
	TransitioningToStatus *string        `json:"transitioningToStatus,omitempty"`
	Profile               map[string]any `json:"profile"`
	Credentials           *Credentials   `json:"credentials,omitempty"`
	Links                 HAL            `json:"_links,omitempty"`
	Embedded              map[string]any `json:"_embedded,omitempty"`
}

// Credentials is a redacted Okta user's credential details. Only the
// credential provider is retained.
//
// See https://developer.okta.com/docs/reference/api/users/#credentials-object for details.
type Credentials struct {
	Password         *struct{}    `json:"password,omitempty"`
	RecoveryQuestion *struct{}    `json:"recovery_question,omitempty"`
	Provider         AuthProvider `json:"provider"`
}

// AuthProvider is an Okta credential provider.
//
// See https://developer.okta.com/docs/reference/api/users/#provider-object for details.
type AuthProvider struct {
	Type string  `json:"type"`
	Name *string `json:"name,omitempty"`
}

// Group is an Okta group.
//
// See https://developer.okta.com/docs/reference/api/groups/ for details.
type Group struct {
	ID      string         `json:"id"`
	Profile map[string]any `json:"profile"`

	// The fields below are returned by the org-wide group listing but not by
	// the per-user membership endpoint. They are pointers so that a group
	// parsed from a user's membership marshals exactly as it did before,
	// leaving user documents unchanged.
	Type                  string     `json:"type,omitempty"`
	ObjectClass           []string   `json:"objectClass,omitempty"`
	Created               *time.Time `json:"created,omitempty"`
	LastUpdated           *time.Time `json:"lastUpdated,omitempty"`
	LastMembershipUpdated *time.Time `json:"lastMembershipUpdated,omitempty"`
}

// App is an Okta application. Only the fields needed to recognise an
// application and report which one granted a role are retained.
type App struct {
	ID         string      `json:"id"`
	Name       string      `json:"name"`
	Label      string      `json:"label"`
	Status     string      `json:"status"`
	SignOnMode string      `json:"signOnMode"`
	Settings   AppSettings `json:"settings"`
}

// AppSettings holds the application-specific configuration. For a cloud
// federation application this is where the role mapping lives.
type AppSettings struct {
	App AppConfig `json:"app"`
}

// AppConfig is the role mapping configuration of a cloud federation
// application. The two modes it describes store roles in completely
// different places, see GroupRoleMapper.
type AppConfig struct {
	// UseGroupMapping selects how roles are expressed. When true, a role is
	// derived from the group's NAME via GroupFilter and RoleValuePattern and
	// nothing is stored per assignment. When false, roles are set on each
	// individual assignment profile instead.
	UseGroupMapping bool `json:"useGroupMapping"`
	// GroupFilter matches group names, capturing the parts that are
	// substituted into RoleValuePattern. Okta writes named captures in its
	// own "(?{{name}}...)" form rather than Go's "(?P<name>...)".
	GroupFilter string `json:"groupFilter"`
	// RoleValuePattern is the role value to emit, with "${name}" references
	// to the captures in GroupFilter.
	RoleValuePattern string `json:"roleValuePattern"`
	// JoinAllRoles grants every matching role rather than letting the user
	// choose one at sign-in. It does not change which roles a group confers.
	JoinAllRoles bool `json:"joinAllRoles"`
}

// oktaNamedCapture matches Okta's "(?{{name}}" named capture opening, which
// is not valid Go regexp syntax and has to be rewritten before compiling.
var oktaNamedCapture = regexp.MustCompile(`\(\?\{\{(\w+)\}\}`)

// GroupRoleMapper derives the roles a group confers from the group's name,
// using a cloud federation application's own filter and pattern.
//
// This is the only mechanism such an application has for expressing
// group-to-role mapping: with group mapping enabled it stores nothing on the
// group assignment, and typically removes the explicit assignment entirely,
// so the group's name is the whole record.
type GroupRoleMapper struct {
	appID    string
	appName  string
	appLabel string
	re       *regexp.Regexp
	pattern  string
}

// NewGroupRoleMapper compiles an application's group filter. It returns a nil
// mapper and no error when the application has no usable mapping configured,
// so a caller can skip it without treating that as a failure.
func NewGroupRoleMapper(app App) (*GroupRoleMapper, error) {
	cfg := app.Settings.App
	if !cfg.UseGroupMapping || cfg.GroupFilter == "" || cfg.RoleValuePattern == "" {
		return nil, nil
	}
	expr := oktaNamedCapture.ReplaceAllString(cfg.GroupFilter, "(?P<$1>")
	re, err := regexp.Compile("^" + expr + "$")
	if err != nil {
		return nil, fmt.Errorf("okta: compiling group filter for app %s: %w", app.ID, err)
	}
	return &GroupRoleMapper{
		appID: app.ID, appName: app.Name, appLabel: app.Label,
		re: re, pattern: cfg.RoleValuePattern,
	}, nil
}

// Assignment returns the application assignment a group's name earns it, or
// nil when the name does not match the application's filter and the group
// therefore confers nothing.
func (m *GroupRoleMapper) Assignment(groupName string) *AppAssignment {
	if m == nil {
		return nil
	}
	match := m.re.FindStringSubmatch(groupName)
	if match == nil {
		return nil
	}
	value := m.pattern
	for i, name := range m.re.SubexpNames() {
		if name == "" || i >= len(match) {
			continue
		}
		value = strings.ReplaceAll(value, "${"+name+"}", match[i])
	}
	return &AppAssignment{
		AppID:    m.appID,
		AppName:  m.appName,
		AppLabel: m.appLabel,
		Profile:  map[string]any{"role": value, "derived_from": "group_name"},
		Roles:    NormalizeSAMLRoles(map[string]any{"role": value}),
	}
}

// AppGroupAssignment is an application's assignment to a group. ID is the
// group's ID. Profile carries the application-specific attributes, which for
// a cloud federation application is where the roles it grants are held.
type AppGroupAssignment struct {
	ID      string         `json:"id"`
	Profile map[string]any `json:"profile,omitempty"`
}

// AppAssignment is an application assignment as published on a group
// document. Profile is the assignment profile verbatim, and Roles is the
// normalised set of roles the assignment grants, see NormalizeSAMLRoles.
type AppAssignment struct {
	AppID    string         `json:"app_id"`
	AppName  string         `json:"app_name"`
	AppLabel string         `json:"app_label,omitempty"`
	Profile  map[string]any `json:"profile,omitempty"`
	Roles    []string       `json:"roles,omitempty"`
}

// NormalizeSAMLRoles extracts role identifiers from an application assignment
// profile. A cloud federation application records roles in one of two shapes,
// and both have to be handled:
//
//   - a comma joined pair of the role and the identity provider, in which case
//     only the role half is wanted
//   - a bare role name, which cannot be resolved to a full identifier without
//     the account it belongs to, and is returned unchanged for the consumer to
//     assemble
//
// Values are returned in the order encountered, without duplicates.
func NormalizeSAMLRoles(profile map[string]any) []string {
	if profile == nil {
		return nil
	}
	var raw []string
	for _, key := range []string{"role", "samlRoles", "roles", "awsRoles"} {
		switch v := profile[key].(type) {
		case string:
			raw = append(raw, v)
		case []any:
			for _, e := range v {
				if s, ok := e.(string); ok {
					raw = append(raw, s)
				}
			}
		case []string:
			raw = append(raw, v...)
		}
	}

	seen := make(map[string]bool, len(raw))
	var out []string
	for _, value := range raw {
		for _, part := range strings.Split(value, ",") {
			part = strings.TrimSpace(part)
			// The identity provider half of a pair is not a role.
			if part == "" || strings.Contains(part, ":saml-provider/") {
				continue
			}
			if !seen[part] {
				seen[part] = true
				out = append(out, part)
			}
		}
	}
	return out
}

// Factor is an Okta identity factor description.
//
// See https://developer.okta.com/docs/api/openapi/okta-management/management/tag/UserFactor/#tag/UserFactor/operation/listFactors.
type Factor struct {
	ID          string         `json:"id"`
	FactorType  string         `json:"factorType"`
	Provider    string         `json:"provider"`
	VendorName  string         `json:"vendorName"`
	Status      string         `json:"status"`
	Created     time.Time      `json:"created"`
	LastUpdated time.Time      `json:"lastUpdated"`
	Profile     map[string]any `json:"profile"`
	Links       HAL            `json:"_links,omitempty"`
	Embedded    map[string]any `json:"_embedded,omitempty"`
}

// Role is an Okta user role description.
//
// See https://developer.okta.com/docs/api/openapi/okta-management/management/tag/RoleAssignmentAUser/#tag/RoleAssignmentAUser/operation/listAssignedRolesForUser.
type Role struct {
	ID             string       `json:"id"`
	RoleID         string       `json:"role,omitempty"`
	Label          string       `json:"label"`
	Type           string       `json:"type"`
	Status         string       `json:"status"`
	Created        time.Time    `json:"created"`
	LastUpdated    time.Time    `json:"lastUpdated"`
	AssignmentType string       `json:"assignmentType"`
	Links          HAL          `json:"_links"`
	Permissions    []Permission `json:"permissions,omitempty"`
}

// Permission is an Okta role permission.
//
// See https://developer.okta.com/docs/api/openapi/okta-management/management/tags/roleecustompermission.
type Permission struct {
	Label       string    `json:"label"`
	Created     time.Time `json:"created"`
	LastUpdated time.Time `json:"lastUpdated"`
	Links       HAL       `json:"_links,omitempty"`
}

// Device is an Okta device's details.
//
// See https://developer.okta.com/docs/api/openapi/okta-management/management/tag/Device/#tag/Device/operation/listDevices for details.
type Device struct {
	Created             time.Time         `json:"created"`
	ID                  string            `json:"id"`
	LastUpdated         time.Time         `json:"lastUpdated"`
	Profile             map[string]any    `json:"profile"`
	ResourceAlternateID string            `json:"resourceAlternateID"`
	ResourceDisplayName DeviceDisplayName `json:"resourceDisplayName"`
	ResourceID          string            `json:"resourceID"`
	ResourceType        string            `json:"resourceType"`
	Status              string            `json:"status"`
	Links               HAL               `json:"_links,omitempty"`

	// Users is populated by getDeviceUsers, not the list devices response.
	Users []User `json:"users,omitempty"`
}

// DeviceDisplayName is an Okta device's annotated display name.
type DeviceDisplayName struct {
	Sensitive bool   `json:"sensitive"`
	Value     string `json:"value"`
}

// SupervisedUser holds the subset of Okta user fields used for the
// supervises enrichment.
type SupervisedUser struct {
	ID       string `json:"id"`
	Email    string `json:"email"`
	Username string `json:"username"`
}

// HAL is a JSON Hypertext Application Language object.
//
// See https://datatracker.ietf.org/doc/html/draft-kelly-json-hal-06 for details.
type HAL map[string]any

// Response controls which parts of the Okta API response are omitted.
//
// See https://developer.okta.com/docs/reference/api/users/#content-type-header-fields-2.
type Response uint8

const (
	OmitCredentials Response = 1 << iota
	OmitCredentialsLinks
	OmitTransitioningToStatus
	OmitNone Response = 0
)

var oktaResponseFields = [...]string{
	"omitCredentials",
	"omitCredentialsLinks",
	"omitTransitioningToStatus",
}

func (o Response) String() string {
	if o == OmitNone {
		return ""
	}
	var buf strings.Builder
	buf.WriteString("okta-response=")
	var n int
	for i, s := range &oktaResponseFields {
		if o&(1<<i) != 0 {
			if n != 0 {
				buf.WriteByte(',')
			}
			buf.WriteString(s)
			n++
		}
	}
	return buf.String()
}

// Error is an Okta API error value.
type Error struct {
	Code    string  `json:"errorCode,omitempty"`
	Summary string  `json:"errorSummary,omitempty"`
	Link    string  `json:"errorLink,omitempty"`
	ID      string  `json:"errorId,omitempty"`
	Causes  []Error `json:"errorCauses,omitempty"`
}

func (e *Error) Error() string {
	summary := strings.ToLower(strings.TrimRight(e.Summary, "."))
	if len(e.Causes) == 0 {
		return summary
	}
	causes := make([]string, len(e.Causes))
	for i, c := range e.Causes {
		causes[i] = c.Error()
	}
	return fmt.Sprintf("%s: %s", summary, strings.Join(causes, ","))
}

// permissionsWrapper deserialises the /api/v1/iam/roles/{roleId}/permissions
// response, which returns {"permissions":[...]} rather than a plain JSON array.
type permissionsWrapper struct {
	Permissions []Permission `json:"permissions"`
}

// devUser unwraps the _embedded.user object in device user responses.
type devUser struct {
	User `json:"user"`
}

// entity is the type constraint for the generic get function.
type entity interface {
	User | Group | Role | Factor | Device | devUser | permissionsWrapper | App | AppGroupAssignment
}

// getUsers returns users from the Okta list users API. If query is nil, all
// active users are returned (excluding DEPROVISIONED). To include all statuses,
// pass search=status pr.
func getUsers(ctx context.Context, cli *http.Client, host, key string, query url.Values, omit Response, lim *RateLimiter, log *slog.Logger) ([]User, http.Header, error) {
	u := &url.URL{
		Scheme:   "https",
		Host:     host,
		Path:     "/api/v1/users",
		RawQuery: query.Encode(),
	}
	return get[User](ctx, cli, u, "/api/v1/users", key, omit, lim, nil, log)
}

// getGroups returns all groups from the Okta list groups API (paginated).
func getGroups(ctx context.Context, cli *http.Client, host, key string, query url.Values, lim *RateLimiter, log *slog.Logger) ([]Group, http.Header, error) {
	u := &url.URL{
		Scheme:   "https",
		Host:     host,
		Path:     "/api/v1/groups",
		RawQuery: query.Encode(),
	}
	return get[Group](ctx, cli, u, "/api/v1/groups", key, OmitNone, lim, nil, log)
}

// getGroupMembers returns the users that are members of the specified group.
func getGroupMembers(ctx context.Context, cli *http.Client, host, key, groupID string, query url.Values, lim *RateLimiter, log *slog.Logger) ([]User, http.Header, error) {
	if groupID == "" {
		return nil, nil, errors.New("no group specified")
	}
	const endpoint = "/api/v1/groups/{groupId}/users"
	path := strings.Replace(endpoint, "{groupId}", groupID, 1)
	u := &url.URL{Scheme: "https", Host: host, Path: path, RawQuery: query.Encode()}
	return get[User](ctx, cli, u, endpoint, key, OmitNone, lim, nil, log)
}

// getUserGroups returns the groups a specific user belongs to.
func getUserGroups(ctx context.Context, cli *http.Client, host, key, userID string, lim *RateLimiter, budget *httpretry.Budget, log *slog.Logger) ([]Group, http.Header, error) {
	if userID == "" {
		return nil, nil, errors.New("no user specified")
	}
	const endpoint = "/api/v1/users/{user}/groups"
	path := strings.Replace(endpoint, "{user}", userID, 1)
	u := &url.URL{Scheme: "https", Host: host, Path: path}
	return get[Group](ctx, cli, u, endpoint, key, OmitNone, lim, budget, log)
}

// getUserFactors returns the enrolled factors for a user.
func getUserFactors(ctx context.Context, cli *http.Client, host, key, userID string, lim *RateLimiter, budget *httpretry.Budget, log *slog.Logger) ([]Factor, http.Header, error) {
	if userID == "" {
		return nil, nil, errors.New("no user specified")
	}
	const endpoint = "/api/v1/users/{user}/factors"
	path := strings.Replace(endpoint, "{user}", userID, 1)
	u := &url.URL{Scheme: "https", Host: host, Path: path}
	return get[Factor](ctx, cli, u, endpoint, key, OmitNone, lim, budget, log)
}

// getUserRoles returns the assigned roles for a user.
func getUserRoles(ctx context.Context, cli *http.Client, host, key, userID string, lim *RateLimiter, budget *httpretry.Budget, log *slog.Logger) ([]Role, http.Header, error) {
	if userID == "" {
		return nil, nil, errors.New("no user specified")
	}
	const endpoint = "/api/v1/users/{user}/roles"
	path := strings.Replace(endpoint, "{user}", userID, 1)
	u := &url.URL{Scheme: "https", Host: host, Path: path}
	return get[Role](ctx, cli, u, endpoint, key, OmitNone, lim, budget, log)
}

// getRolePermissions returns the permissions for a custom role.
// The Okta API returns a single object {"permissions":[...]} here,
// not a JSON array, so we use getSingle rather than get.
func getRolePermissions(ctx context.Context, cli *http.Client, host, key, roleID string, lim *RateLimiter, budget *httpretry.Budget, log *slog.Logger) ([]Permission, http.Header, error) {
	if roleID == "" {
		return nil, nil, errors.New("no role ID specified")
	}
	const endpoint = "/api/v1/iam/roles/{roleId}/permissions"
	path := strings.Replace(endpoint, "{roleId}", roleID, 1)
	u := &url.URL{Scheme: "https", Host: host, Path: path}
	result, h, err := getSingle[permissionsWrapper](ctx, cli, u, endpoint, key, lim, budget, log)
	if err != nil {
		return nil, h, err
	}
	return result.Permissions, h, nil
}

// getDevices returns devices from the Okta list devices API.
func getApps(ctx context.Context, cli *http.Client, host, key string, query url.Values, lim *RateLimiter, log *slog.Logger) ([]App, http.Header, error) {
	const endpoint = "/api/v1/apps"
	u := &url.URL{Scheme: "https", Host: host, Path: endpoint, RawQuery: query.Encode()}
	return get[App](ctx, cli, u, endpoint, key, OmitNone, lim, nil, log)
}

func getAppGroupAssignments(ctx context.Context, cli *http.Client, host, key, app string, query url.Values, lim *RateLimiter, log *slog.Logger) ([]AppGroupAssignment, http.Header, error) {
	endpoint := "/api/v1/apps/{app}/groups"
	path := strings.Replace(endpoint, "{app}", app, 1)
	u := &url.URL{Scheme: "https", Host: host, Path: path, RawQuery: query.Encode()}
	return get[AppGroupAssignment](ctx, cli, u, endpoint, key, OmitNone, lim, nil, log)
}

func getDevices(ctx context.Context, cli *http.Client, host, key string, query url.Values, lim *RateLimiter, log *slog.Logger) ([]Device, http.Header, error) {
	u := &url.URL{
		Scheme:   "https",
		Host:     host,
		Path:     "/api/v1/devices",
		RawQuery: query.Encode(),
	}
	return get[Device](ctx, cli, u, "/api/v1/devices", key, OmitNone, lim, nil, log)
}

// getDeviceUsers returns the users associated with a device.
func getDeviceUsers(ctx context.Context, cli *http.Client, host, key, deviceID string, query url.Values, omit Response, lim *RateLimiter, log *slog.Logger) ([]User, http.Header, error) {
	if deviceID == "" {
		return nil, nil, nil
	}
	const endpoint = "/api/v1/devices/{device}/users"
	path := strings.Replace(endpoint, "{device}", deviceID, 1)
	u := &url.URL{
		Scheme:   "https",
		Host:     host,
		Path:     path,
		RawQuery: query.Encode(),
	}
	raw, h, err := get[devUser](ctx, cli, u, endpoint, key, omit, lim, nil, log)
	if err != nil {
		return nil, h, err
	}
	users := make([]User, len(raw))
	for i := range raw {
		users[i] = raw[i].User
	}
	return users, h, nil
}

// getUserDevices returns the devices enrolled by a user.
func getUserDevices(ctx context.Context, cli *http.Client, host, key, userID string, lim *RateLimiter, budget *httpretry.Budget, log *slog.Logger) ([]Device, http.Header, error) {
	if userID == "" {
		return nil, nil, errors.New("no user specified")
	}
	const endpoint = "/api/v1/users/{user}/devices"
	path := strings.Replace(endpoint, "{user}", userID, 1)
	u := &url.URL{Scheme: "https", Host: host, Path: path}
	return get[Device](ctx, cli, u, endpoint, key, OmitNone, lim, budget, log)
}

// get is the generic HTTP request function for the Okta API.
// It unmarshals the JSON response body as an array of E.
func get[E entity](ctx context.Context, cli *http.Client, u *url.URL, endpoint, key string, omit Response, lim *RateLimiter, budget *httpretry.Budget, log *slog.Logger) ([]E, http.Header, error) {
	body, h, err := doRequest(ctx, cli, u, endpoint, key, omit, lim, budget, log)
	if err != nil {
		return nil, h, err
	}
	var e []E
	if err := json.Unmarshal(body, &e); err != nil {
		return nil, nil, recoverError(body)
	}
	return e, h, nil
}

// getSingle is like get but unmarshals the response as a single JSON
// object rather than an array. Use for endpoints that return an object
// wrapping a nested array (e.g. /api/v1/iam/roles/{roleId}/permissions).
func getSingle[E entity](ctx context.Context, cli *http.Client, u *url.URL, endpoint, key string, lim *RateLimiter, budget *httpretry.Budget, log *slog.Logger) (E, http.Header, error) {
	var zero E
	body, h, err := doRequest(ctx, cli, u, endpoint, key, OmitNone, lim, budget, log)
	if err != nil {
		return zero, h, err
	}
	var e E
	if err := json.Unmarshal(body, &e); err != nil {
		return zero, nil, recoverError(body)
	}
	return e, h, nil
}

// retryPolicy is the retry policy for Okta API requests.
var retryPolicy = httpretry.Policy{
	Attempts:  5,
	BaseDelay: time.Second,
	MaxDelay:  30 * time.Second,
}

// doRequest executes an HTTP GET with rate limiting, retrying transient
// failures with exponential backoff (see httpretry). Retries are limited by
// budget if it is not nil. It returns the raw response body on success.
func doRequest(ctx context.Context, cli *http.Client, u *url.URL, endpoint, key string, omit Response, lim *RateLimiter, budget *httpretry.Budget, log *slog.Logger) ([]byte, http.Header, error) {
	target := u.String()
	log = log.With("url", target)
	policy := retryPolicy
	policy.Budget = budget
	policy.Pacer = resetPacer{}
	resp, err := httpretry.Do(ctx, policy, log, func(ctx context.Context) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return nil, httpretry.Permanent(err)
		}
		req.Header.Set("Accept", "application/json")
		contentType := "application/json"
		if omit != OmitNone {
			contentType += "; " + omit.String()
		}
		req.Header.Set("Content-Type", contentType)
		if key != "" {
			req.Header.Set("Authorization", "SSWS "+key)
		}

		if err := lim.Wait(ctx, endpoint); err != nil {
			return nil, httpretry.Permanent(err)
		}
		resp, err := cli.Do(req)
		if err != nil {
			return nil, err
		}
		if err := lim.Update(endpoint, resp.Header, log); err != nil {
			resp.Body.Close()
			return nil, httpretry.Permanent(err)
		}
		return resp, nil
	})
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusOK {
		err := responseError(resp.Status, resp.Body)
		if resp.StatusCode == http.StatusNotFound {
			err = notFoundError{err}
		}
		return nil, resp.Header, err
	}
	return resp.Body, resp.Header, nil
}

// resetPacer makes Do wait after a 429 response until the rate limit
// resets, at the time given by Okta's X-Rate-Limit-Reset header. It keeps
// no state between requests: once the limit has reset, later requests
// need not wait for it again.
type resetPacer struct{}

func (resetPacer) Delay(resp *http.Response) (time.Duration, bool) {
	d := resetWait(resp.Header, time.Now())
	return d, d > 0
}

// resetWait returns how long to wait, from now, for the rate limit reset
// given by h's X-Rate-Limit-Reset header, up to maxWait. The reset time
// is in the server's clock, so it is measured from h's Date header when
// there is one. It returns zero if there is no valid reset time ahead.
func resetWait(h http.Header, now time.Time) time.Duration {
	secs, err := strconv.ParseInt(h.Get("X-Rate-Limit-Reset"), 10, 64)
	if err != nil {
		return 0
	}
	reset := time.Unix(secs, 0)
	if date, err := http.ParseTime(h.Get("Date")); err == nil {
		return min(max(reset.Sub(date), 0), maxWait)
	}
	return min(max(reset.Sub(now), 0), maxWait)
}

// responseError returns the error for a response with the given status,
// other than 200. It uses Okta's error details when body holds them, and
// otherwise the start of body.
func responseError(status string, body []byte) error {
	if len(body) == 0 {
		return fmt.Errorf("%s: empty response body", status)
	}
	var e Error
	if err := json.Unmarshal(body, &e); err == nil && e.Summary != "" {
		return fmt.Errorf("%s: %w", status, &e)
	}
	const limit = 256
	if len(body) > limit {
		body = append(body[:limit:limit], "..."...)
	}
	return fmt.Errorf("%s: %s", status, body)
}

// notFoundError marks the error for a 404 response. Its text is that of
// the error it wraps.
type notFoundError struct{ error }

func (e notFoundError) Unwrap() error { return e.error }

func recoverError(msg []byte) error {
	var e Error
	if err := json.Unmarshal(msg, &e); err != nil {
		return err
	}
	return &e
}

// Next returns the next URL query for a pagination sequence. If no further
// page is available, Next returns io.EOF.
func Next(h http.Header) (url.Values, error) {
	for _, v := range h.Values("link") {
		f := strings.Split(v, ";")
		if len(f) == 1 {
			continue
		}
		for _, p := range f[1:] {
			_, rel, ok := strings.Cut(p, "rel")
			if !ok {
				continue
			}
			_, rel, ok = strings.Cut(rel, "=")
			if !ok {
				continue
			}
			if strings.HasPrefix(strings.TrimSpace(rel), `"next"`) {
				u, err := url.Parse(strings.TrimFunc(f[0], func(r rune) bool { return r == '<' || r == '>' || r == ' ' }))
				if err != nil {
					return nil, err
				}
				return u.Query(), nil
			}
		}
	}
	return nil, io.EOF
}
