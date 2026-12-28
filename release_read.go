package tamga

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// ListReleasesOptions filters and paginates ListReleases. Every field is
// optional; the zero value lists the first page newest-first.
//
// The id, channel and status filters are each comma-joined into one query
// value, as in ListMachinesOptions.
type ListReleasesOptions struct {
	// Query is the free-text filter[q] term.
	Query string
	// Sort is one of created_at, updated_at, version or name, with a leading
	// "-" for descending. version sorts as text, not by semver precedence.
	Sort string
	// ProductIDs restricts the listing to these products (filter[product]).
	// Naming a product the caller may not see is an error (404 or 403), not an
	// empty page.
	ProductIDs []string
	// Channels restricts the listing to these channels (filter[channel]).
	Channels []string
	// Statuses restricts the listing to these statuses (filter[status]), such
	// as "PUBLISHED". It can only narrow what the caller may see.
	Statuses []string
	// Page is the 1-based page number (page[number]).
	Page int
	// PageSize is the rows per page (page[size]), 1..100. When unset this SDK
	// sends 100.
	PageSize int
}

func (o ListReleasesOptions) query() url.Values {
	q := url.Values{}
	q.Set("page[size]", strconv.Itoa(effectivePageLimit(o.PageSize)))
	if o.Page > 0 {
		q.Set("page[number]", strconv.Itoa(o.Page))
	}
	if o.Sort != "" {
		q.Set("sort", o.Sort)
	}
	if o.Query != "" {
		q.Set("filter[q]", o.Query)
	}
	for name, values := range map[string][]string{
		"filter[product]": o.ProductIDs,
		"filter[channel]": o.Channels,
		"filter[status]":  o.Statuses,
	} {
		if len(values) > 0 {
			q.Set(name, strings.Join(values, ","))
		}
	}
	return q
}

// ReleasePage is one page of ListReleases results with the server's page
// metadata. Ask for Page.Number+1 while Page.Number < Page.TotalPages.
type ReleasePage struct {
	Items []Release
	Page  PageMeta
}

// ListReleases lists releases, offset-paginated.
// GET /v1/accounts/{account_id}/releases.
//
// A license sees only the published releases it may reach, and Page.Total
// counts only those.
func (c *Client) ListReleases(ctx context.Context, opts ListReleasesOptions) (*ReleasePage, error) {
	path := "/releases?" + opts.query().Encode()
	items, meta, err := decodeJSONAPIWithMeta[[]Release, pageMetaEnvelope](ctx, c, "GET", path, nil)
	if err != nil {
		return nil, err
	}
	return &ReleasePage{Items: items, Page: meta.Page}, nil
}

// GetRelease fetches one release.
// GET /v1/accounts/{account_id}/releases/{release_id}.
func (c *Client) GetRelease(ctx context.Context, releaseID string) (*Release, error) {
	release, err := decodeJSONAPI[Release](ctx, c, "GET", fmt.Sprintf("/releases/%s", escapePathSegment(releaseID)), nil)
	if err != nil {
		return nil, err
	}
	return &release, nil
}
