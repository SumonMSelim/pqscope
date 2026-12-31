// Package prioritize ranks an inventory into a migration backlog. The rules
// follow the official guidance:
//
//   - Key exchange before signatures (BSI, OMB M-26-15, AWS): traffic recorded
//     today can be decrypted later, a signature checked today cannot be forged
//     after the fact.
//   - Rank confidentiality by shelf life. The EU PQC roadmap calls a use case
//     high risk "if compromising confidentiality after 10 years or more would
//     still cause significant damage". NIST disallows new key establishment
//     on curves under 384 bits after 2027 and deprecates RSA and larger curves
//     after 2028, so P1 targets end of 2027 and P2 end of 2028.
//   - An unknown shelf life counts as high until its owner says otherwise.
package prioritize

import (
	"cmp"
	"slices"
	"strconv"

	"github.com/SumonMSelim/pqscope/internal/inventory"
)

// Tag keys read from each resource.
const (
	TagShelfLife = inventory.TagPrefix + "shelf-life" // years the data must stay secret, for example "10"
	TagOwner     = inventory.TagPrefix + "owner"      // the team that owns the fix
)

// HighRiskYears is the EU roadmap's high-risk threshold.
const HighRiskYears = 10

// Priority is a backlog tier.
type Priority string

const (
	P1 Priority = "P1" // confidentiality, shelf life of 10+ years or unknown: by end of 2027
	P2 Priority = "P2" // confidentiality, shorter shelf life: by end of 2028
	P3 Priority = "P3" // authenticity (signatures, certificates): its own track
)

// Unknown is the ShelfLife of an asset without a valid shelf-life tag.
const Unknown = -1

// Item is one backlog entry.
type Item struct {
	inventory.Asset
	Priority  Priority
	ShelfLife int // years, or Unknown
	Owner     string
}

// Rank returns the assets that still need work, most urgent first.
func Rank(assets []inventory.Asset) []Item {
	var items []Item
	for _, a := range assets {
		if a.Status != inventory.StatusVulnerable && a.Status != inventory.StatusVerify {
			continue
		}
		items = append(items, Classify(a))
	}
	slices.SortFunc(items, func(a, b Item) int {
		return cmp.Or(
			cmp.Compare(a.Priority, b.Priority),
			cmp.Compare(sortableShelfLife(b.ShelfLife), sortableShelfLife(a.ShelfLife)), // longest first, unknown before all
			cmp.Compare(statusOrder(a.Status), statusOrder(b.Status)),
			cmp.Compare(a.Account, b.Account), cmp.Compare(a.Region, b.Region),
			cmp.Compare(a.Service, b.Service), cmp.Compare(a.Resource, b.Resource))
	})
	return items
}

// Classify gives one asset its tier, shelf life and owner, whatever its status.
func Classify(a inventory.Asset) Item {
	it := Item{Asset: a, ShelfLife: shelfLife(a.Tags[TagShelfLife]), Owner: a.Tags[TagOwner]}
	switch {
	case a.Purpose == inventory.PurposeAuthenticity:
		it.Priority = P3
	case it.ShelfLife == Unknown || it.ShelfLife >= HighRiskYears:
		it.Priority = P1 // an empty purpose (an older CBOM) is treated as confidentiality, the safer guess
	default:
		it.Priority = P2
	}
	return it
}

func shelfLife(v string) int {
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return Unknown
	}
	return n
}

func sortableShelfLife(n int) int {
	if n == Unknown {
		return int(^uint(0) >> 1)
	}
	return n
}

// statusOrder puts confirmed problems before ones that still need a probe.
func statusOrder(s inventory.Status) int {
	if s == inventory.StatusVulnerable {
		return 0
	}
	return 1
}
