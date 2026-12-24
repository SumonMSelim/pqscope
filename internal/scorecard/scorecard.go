// Package scorecard measures progress between two inventories: the share of
// assets already on post-quantum crypto, per tier, and what changed since the
// last scan. A regression (an asset that was post-quantum and is not anymore)
// is the one result that should page someone.
package scorecard

import (
	"cmp"
	"slices"

	"github.com/SumonMSelim/pqscope/internal/inventory"
	"github.com/SumonMSelim/pqscope/internal/prioritize"
)

// Count is done out of total.
type Count struct{ Done, Total int }

// Card is one scorecard.
type Card struct {
	All    Count
	ByTier map[prioritize.Priority]Count
	// Open counts the assets still to fix, and how many of them have an owner and a shelf life.
	Open, OpenWithOwner, OpenWithShelfLife int
	// Set only when a previous inventory is given.
	Fixed, New, Regressed []inventory.Asset
}

// Build scores cur. prev is the last inventory, or nil for a first scorecard.
// Assets that use only symmetric crypto are left out: they need no change.
func Build(cur, prev []inventory.Asset) Card {
	c := Card{ByTier: map[prioritize.Priority]Count{}}
	for _, a := range cur {
		if a.Status == inventory.StatusNotAffected {
			continue
		}
		it := prioritize.Classify(a)
		t := c.ByTier[it.Priority]
		t.Total++
		c.All.Total++
		if done(a.Status) {
			t.Done++
			c.All.Done++
		} else {
			c.Open++
			if it.Owner != "" {
				c.OpenWithOwner++
			}
			if it.ShelfLife != prioritize.Unknown {
				c.OpenWithShelfLife++
			}
		}
		c.ByTier[it.Priority] = t
	}
	if prev == nil {
		return c
	}

	before := make(map[key]inventory.Status, len(prev))
	for _, a := range prev {
		before[keyOf(a)] = a.Status
	}
	for _, a := range cur {
		was, seen := before[keyOf(a)]
		switch {
		case a.Status == inventory.StatusNotAffected:
		case !seen && !done(a.Status):
			c.New = append(c.New, a)
		case seen && done(was) && !done(a.Status):
			c.Regressed = append(c.Regressed, a)
		case seen && !done(was) && was != inventory.StatusNotAffected && done(a.Status):
			c.Fixed = append(c.Fixed, a)
		}
	}
	for _, list := range [][]inventory.Asset{c.Fixed, c.New, c.Regressed} {
		slices.SortFunc(list, func(a, b inventory.Asset) int { return cmp.Compare(keyOf(a).String(), keyOf(b).String()) })
	}
	return c
}

func done(s inventory.Status) bool {
	return s == inventory.StatusPQ || s == inventory.StatusPQHybrid
}

// key identifies an asset across scans. Region is part of it because some
// resources are known by an ID, not an ARN.
type key struct{ account, region, service, resource string }

func keyOf(a inventory.Asset) key { return key{a.Account, a.Region, a.Service, a.Resource} }

func (k key) String() string { return k.account + "/" + k.region + "/" + k.service + "/" + k.resource }
