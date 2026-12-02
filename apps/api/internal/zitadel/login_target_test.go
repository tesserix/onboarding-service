package zitadel

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTenantLoginSubjectRequiresOneActiveVerifiedHumanInsideTheExactOrg(t *testing.T) {
	for _, tc := range []struct {
		name, org     string
		count, status int
		verified      bool
		want          error
	}{
		{"own", "helivanta-tenant", 1, 200, true, nil}, {"foreign", "other", 1, 200, true, ErrIdentityMissing}, {"ambiguous", "helivanta-tenant", 2, 200, true, ErrIdentityMissing}, {"unknown", "helivanta-tenant", 0, 200, true, ErrIdentityMissing}, {"unverified", "helivanta-tenant", 1, 200, false, ErrIdentityMissing}, {"outage", "helivanta-tenant", 0, 503, false, ErrIdentityUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			native := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "POST" || r.URL.Path != "/v2/users" || r.Header.Get("X-Zitadel-Orgid") != "helivanta-tenant" {
					t.Error("unscoped native request")
				}
				var in struct {
					Query   map[string]string              `json:"query"`
					Queries []map[string]map[string]string `json:"queries"`
				}
				_ = json.NewDecoder(r.Body).Decode(&in)
				if in.Query["limit"] != "2" || len(in.Queries) != 2 || in.Queries[0]["organizationIdQuery"]["organizationId"] != "helivanta-tenant" || in.Queries[1]["emailQuery"]["emailAddress"] != "same@example.test" {
					t.Error("unbounded or unscoped identity search")
				}
				w.WriteHeader(tc.status)
				users := []any{}
				for range tc.count {
					users = append(users, map[string]any{"userId": "staff", "state": "USER_STATE_ACTIVE", "details": map[string]string{"resourceOwner": tc.org}, "human": map[string]any{"email": map[string]any{"email": "same@example.test", "isVerified": tc.verified}}})
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"result": users})
			}))
			defer native.Close()
			c := New(native.URL, StaticToken("synthetic"), "platform", nil)
			subject, err := c.TenantLoginSubject(t.Context(), "helivanta-tenant", "same@example.test")
			if tc.want != nil {
				if !errors.Is(err, tc.want) || subject != "" {
					t.Fatalf("invalid proof accepted: %v", err)
				}
			} else if err != nil || subject != "staff" {
				t.Fatalf("own account rejected: %v", err)
			}
		})
	}
}

func TestStaffContactInUseCountsAnyOtherAccountForTheMailboxInTheExactOrg(t *testing.T) {
	user := func(id, owner, state string, verified bool) map[string]any {
		return map[string]any{"userId": id, "state": state, "details": map[string]string{"resourceOwner": owner}, "human": map[string]any{"email": map[string]any{"email": "Same@Example.test", "isVerified": verified}}}
	}
	for _, tc := range []struct {
		name   string
		body   map[string]any
		status int
		inUse  bool
		err    error
	}{
		{"none", map[string]any{"details": map[string]string{"totalResult": "0"}}, 200, false, nil},
		{"only own reserved account", map[string]any{"details": map[string]string{}, "result": []any{user("own", "helivanta-tenant", "USER_STATE_INITIAL", false)}}, 200, false, nil},
		{"owner signup", map[string]any{"details": map[string]string{}, "result": []any{user("owner", "helivanta-tenant", "USER_STATE_ACTIVE", true)}}, 200, true, nil},
		{"unverified initial", map[string]any{"details": map[string]string{}, "result": []any{user("other", "helivanta-tenant", "USER_STATE_INITIAL", false)}}, 200, true, nil},
		{"locked", map[string]any{"details": map[string]string{}, "result": []any{user("other", "helivanta-tenant", "USER_STATE_LOCKED", true)}}, 200, true, nil},
		{"own and another", map[string]any{"details": map[string]string{}, "result": []any{user("own", "helivanta-tenant", "USER_STATE_ACTIVE", true), user("other", "helivanta-tenant", "USER_STATE_INACTIVE", true)}}, 200, true, nil},
		{"foreign row", map[string]any{"details": map[string]string{}, "result": []any{user("other", "elsewhere", "USER_STATE_ACTIVE", true)}}, 200, false, ErrIdentityUnavailable},
		{"malformed id", map[string]any{"details": map[string]string{}, "result": []any{user("bad id", "helivanta-tenant", "USER_STATE_ACTIVE", true)}}, 200, false, ErrIdentityUnavailable},
		{"no list details", map[string]any{}, 200, false, ErrIdentityUnavailable},
		{"outage", map[string]any{}, 503, false, ErrIdentityUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			native := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var in struct {
					Query   map[string]string              `json:"query"`
					Queries []map[string]map[string]string `json:"queries"`
				}
				_ = json.NewDecoder(r.Body).Decode(&in)
				if r.URL.Path != "/v2/users" || r.Header.Get("X-Zitadel-Orgid") != "helivanta-tenant" || in.Query["limit"] != "2" || len(in.Queries) != 2 ||
					in.Queries[0]["organizationIdQuery"]["organizationId"] != "helivanta-tenant" || in.Queries[1]["emailQuery"]["emailAddress"] != "same@example.test" ||
					in.Queries[1]["emailQuery"]["method"] != "TEXT_QUERY_METHOD_EQUALS_IGNORE_CASE" {
					t.Error("contact lookup is not the bounded case-insensitive search login uses")
				}
				w.WriteHeader(tc.status)
				_ = json.NewEncoder(w).Encode(tc.body)
			}))
			defer native.Close()
			c := New(native.URL, StaticToken("synthetic"), "platform", nil)
			inUse, err := c.StaffContactInUse(t.Context(), "helivanta-tenant", "same@example.test", "own")
			if !errors.Is(err, tc.err) || (tc.err == nil && err != nil) || inUse != tc.inUse {
				t.Fatalf("inUse=%v err=%v, want inUse=%v err=%v", inUse, err, tc.inUse, tc.err)
			}
		})
	}
}
