package tamga

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"testing"
)

func TestListReleases_SendsFiltersAndDecodesThePage(t *testing.T) {
	var gotPath, gotAuth string
	var gotQuery url.Values
	c, closeFn := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotQuery, gotAuth = r.URL.Path, r.URL.Query(), r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`{"data":[` + serverReleaseJSON + `],"meta":{"page":{"number":2,"size":10,"total":11,"totalPages":2}}}`))
	})
	defer closeFn()

	page, err := c.ListReleases(context.Background(), ListReleasesOptions{
		Query:      "2.0",
		Sort:       "-version",
		ProductIDs: []string{"p1", "p2"},
		Channels:   []string{"stable"},
		Statuses:   []string{"PUBLISHED"},
		Page:       2,
		PageSize:   10,
	})
	if err != nil {
		t.Fatalf("ListReleases() error = %v", err)
	}
	if gotPath != "/v1/accounts/acct-123/releases" || gotAuth == "" {
		t.Errorf("path = %s, authorization = %q", gotPath, gotAuth)
	}
	want := url.Values{
		"page[number]": {"2"}, "page[size]": {"10"}, "sort": {"-version"}, "filter[q]": {"2.0"},
		"filter[product]": {"p1,p2"}, "filter[channel]": {"stable"}, "filter[status]": {"PUBLISHED"},
	}
	if gotQuery.Encode() != want.Encode() {
		t.Errorf("query = %s, want %s", gotQuery.Encode(), want.Encode())
	}
	if len(page.Items) != 1 || page.Items[0].Attributes.Version != "2.0.0" {
		t.Errorf("items = %+v", page.Items)
	}
	if page.Page != (PageMeta{Number: 2, Size: 10, Total: 11, TotalPages: 2}) {
		t.Errorf("page = %+v", page.Page)
	}
}

func TestListReleases_ZeroOptionsSendOnlyThePageSize(t *testing.T) {
	var gotQuery string
	c, closeFn := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		_, _ = w.Write([]byte(`{"data":[]}`))
	})
	defer closeFn()

	if _, err := c.ListReleases(context.Background(), ListReleasesOptions{}); err != nil {
		t.Fatalf("ListReleases() error = %v", err)
	}
	if gotQuery != "page%5Bsize%5D=100" {
		t.Errorf("query = %s", gotQuery)
	}
}

func TestGetRelease(t *testing.T) {
	var gotPath string
	c, closeFn := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.EscapedPath()
		_, _ = w.Write([]byte(`{"data":` + serverReleaseJSON + `}`))
	})
	defer closeFn()

	release, err := c.GetRelease(context.Background(), "a/b")
	if err != nil {
		t.Fatalf("GetRelease() error = %v", err)
	}
	if gotPath != "/v1/accounts/acct-123/releases/a%2Fb" || release.Attributes.ProductID != "prod-uuid" {
		t.Errorf("path = %s, release = %+v", gotPath, release)
	}
}

func TestReleaseReads_SurfaceServerErrors(t *testing.T) {
	for _, tc := range []struct {
		sentinel *APIError
		name     string
		status   int
	}{
		{name: "not found", status: 404, sentinel: ErrNotFound},
		{name: "rejected query", status: 400, sentinel: ErrInvalidQuery},
		{name: "rejected path", status: 400, sentinel: ErrInvalidPath},
		{name: "rejected body", status: 400, sentinel: ErrInvalidRequestBody},
		{name: "media type", status: 415, sentinel: ErrUnsupportedMediaType},
		{name: "unprocessable body", status: 422, sentinel: ErrUnprocessableBody},
		{name: "not ready", status: 409, sentinel: ErrArtifactNotReady},
		{name: "unknown code", status: 418, sentinel: &APIError{Err: Error{Code: "SOMETHING_NEW"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, closeFn := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(`{"errors":[{"code":"` + tc.sentinel.Err.Code + `","detail":"why"}]}`))
			})
			defer closeFn()

			_, listErr := c.ListReleases(context.Background(), ListReleasesOptions{})
			_, getErr := c.GetRelease(context.Background(), "rel-1")

			for _, err := range []error{listErr, getErr} {
				var apiErr *APIError
				if !errors.Is(err, tc.sentinel) || !errors.As(err, &apiErr) || apiErr.HTTPStatus != tc.status || apiErr.Err.Detail != "why" {
					t.Fatalf("error = %v", err)
				}
			}
		})
	}
}
