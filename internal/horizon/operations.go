package horizon

import (
	"context"
	"fmt"
	"net/url"
)

// This file serves the attester's issuer watcher (internal/attester). It is
// kept apart from client.go on purpose: nothing here feeds a severity, which is
// what makes client.go a maintainer-owned path in scripts/merge-gate.sh.

// Operation is the subset of Horizon's operation record the issuer watcher
// reads. Field names are the Horizon wire names; set_flags/clear_flags are the
// protocol's AccountFlags bit values (1 auth_required, 2 auth_revocable,
// 4 auth_immutable, 8 auth_clawback_enabled) on set_options. On
// set_trust_line_flags the same keys carry the protocol's TrustLineFlags bits
// (1 authorized, 2 authorized_to_maintain_liabilities, 4 clawback_enabled).
type Operation struct {
	ID                    string `json:"id"`
	PagingToken           string `json:"paging_token"`
	Type                  string `json:"type"`
	TransactionSuccessful bool   `json:"transaction_successful"`
	TransactionHash       string `json:"transaction_hash"`
	CreatedAt             string `json:"created_at"`
	SourceAccount         string `json:"source_account"`
	// SetFlags and ClearFlags are the flag bits a set_options sets and clears
	// on an account, or a set_trust_line_flags sets and clears on a trustline.
	// The two operations use the same keys with different bit meanings.
	SetFlags   []int `json:"set_flags"`
	ClearFlags []int `json:"clear_flags"`

	// The fields below are read by the issuer watcher to report an issuer
	// exercising a power (issue #617). Each is present only on the operation
	// types noted; Horizon omits it elsewhere.

	// AssetType, AssetCode and AssetIssuer name the asset a clawback,
	// set_trust_line_flags or allow_trust acted on.
	AssetType   string `json:"asset_type,omitempty"`
	AssetCode   string `json:"asset_code,omitempty"`
	AssetIssuer string `json:"asset_issuer,omitempty"`
	// Amount is the amount a clawback took, as Horizon's decimal string.
	Amount string `json:"amount,omitempty"`
	// From is the account a clawback took the amount from.
	From string `json:"from,omitempty"`
	// Trustor is the account whose trustline a set_trust_line_flags or
	// allow_trust changed.
	Trustor string `json:"trustor,omitempty"`
	// BalanceID is the claimable balance a clawback_claimable_balance
	// clawed back.
	BalanceID string `json:"balance_id,omitempty"`
	// Authorize and AuthorizeToMaintainLiabilities are allow_trust's new
	// authorization state for the trustline. They are pointers so that an
	// absent field is not read as a revocation.
	Authorize                      *bool `json:"authorize,omitempty"`
	AuthorizeToMaintainLiabilities *bool `json:"authorize_to_maintain_liabilities,omitempty"`
}

// Order is the direction an operations page is returned in.
type Order string

const (
	// Ascending returns the oldest operations after the cursor first.
	Ascending Order = "asc"
	// Descending returns the newest operations first.
	Descending Order = "desc"
)

// Operations returns one page of the operations whose source or participant
// is account, after cursor (empty means from the start of the history in
// order's direction), at most limit records.
//
// No `type=` filter is sent: the public Horizon instances silently ignore it
// (docs/freshness.md, verified 2026-09-24), so callers filter client-side on
// Operation.Type rather than trusting a server-side filter.
func (c *Client) Operations(ctx context.Context, account, cursor string, order Order, limit int) ([]Operation, error) {
	q := url.Values{}
	q.Set("order", string(order))
	q.Set("limit", fmt.Sprint(limit))
	if cursor != "" {
		q.Set("cursor", cursor)
	}
	var page struct {
		Embedded struct {
			Records []Operation `json:"records"`
		} `json:"_embedded"`
	}
	if err := c.get(ctx, "/accounts/"+url.PathEscape(account)+"/operations?"+q.Encode(), &page); err != nil {
		return nil, err
	}
	return page.Embedded.Records, nil
}
