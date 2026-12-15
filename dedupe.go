package main

import (
	"slices"
	"sort"
	"strings"
)

// Dedupe merges records that are the same physical device:
//
//  1. Same hardware: the API's hardwareFingerprint, or failing that the hardware part of the
//     UDID (before the ':'). Shared kiosks, where several users sign in on one machine, collapse here.
//  2. Same hostname + user: catches VMs and laptops that were rebuilt or re-enrolled and came back
//     with a new hardware ID. Two records with different hardware are only merged this way when
//     one of them has gone quiet (not registered, or last seen more than rebuildGapDays before
//     the other), because one person can own two machines with the same default name.
//
// The newest registered record represents the group. Hardware keys that look generic (all zeros,
// or shared by many different hostnames, as cloned VM templates can be) are ignored.

// rebuildGapDays is how far apart two records with different hardware must have last checked
// in before they are taken to be one rebuilt machine, not two machines in use.
const rebuildGapDays = 2

// DupInfo describes what was merged into one physical device.
type DupInfo struct {
	Merged     int      // records in the group, including the representative
	Users      []string // every user seen on the device
	OtherUDIDs []string // UDIDs of the merged-away records
}

func hardwareKey(d *Device) string {
	if fp := strings.ToLower(strings.TrimSpace(d.HardwareFP)); fp != "" {
		return "fp:" + fp
	}
	u := strings.TrimSpace(d.UDID)
	if i := strings.Index(u, ":"); i > 0 {
		u = u[:i]
	} else {
		return "" // no hardware part (mobile UDIDs, synthetic ids): leave it to hostname + user
	}
	if len(u) < 8 || strings.Trim(u, "0-") == "" {
		return ""
	}
	return "hw:" + strings.ToLower(u)
}

func hostUserKey(d *Device) string {
	h, u := strings.ToLower(strings.TrimSpace(d.Hostname)), strings.ToLower(strings.TrimSpace(d.User))
	if h == "" || u == "" {
		return ""
	}
	return h + "\x00" + u
}

// sameMachine reports whether two records that share a hostname and user are one machine.
// ha and hb are their hardware keys ("" when unknown).
func sameMachine(a, b *Device, ha, hb string) bool {
	if ha == "" || hb == "" || ha == hb {
		return true
	}
	if !isRegistered(a.RegState) || !isRegistered(b.RegState) || a.LastSeen == nil || b.LastSeen == nil {
		return true
	}
	gap := *a.LastSeen - *b.LastSeen
	return gap > rebuildGapDays*86400 || gap < -rebuildGapDays*86400
}

// better reports whether a should represent its group instead of b.
func better(a, b *Device) bool {
	ra, rb := isRegistered(a.RegState), isRegistered(b.RegState)
	if ra != rb {
		return ra
	}
	la, lb := int64(0), int64(0)
	if a.LastSeen != nil {
		la = *a.LastSeen
	}
	if b.LastSeen != nil {
		lb = *b.LastSeen
	}
	if la != lb {
		return la > lb
	}
	ga, gb := int64(0), int64(0)
	if a.RegisteredAt != nil {
		ga = *a.RegisteredAt
	}
	if b.RegisteredAt != nil {
		gb = *b.RegisteredAt
	}
	if ga != gb {
		return ga > gb
	}
	return a.UDID < b.UDID
}

// Dedupe returns one Device per physical device plus merge details keyed by the kept UDID.
func Dedupe(devs []Device) ([]Device, map[string]DupInfo) {
	n := len(devs)
	parent := make([]int, n)
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(i int) int {
		for parent[i] != i {
			parent[i] = parent[parent[i]]
			i = parent[i]
		}
		return i
	}
	union := func(a, b int) {
		ra, rb := find(a), find(b)
		if ra != rb {
			parent[rb] = ra
		}
	}
	// hardware keys shared by many different hostnames are templates, not devices
	hosts := map[string]map[string]bool{}
	hw := make([]string, n)
	for i := range devs {
		hw[i] = hardwareKey(&devs[i])
		if hw[i] != "" {
			if hosts[hw[i]] == nil {
				hosts[hw[i]] = map[string]bool{}
			}
			hosts[hw[i]][strings.ToLower(devs[i].Hostname)] = true
		}
	}
	firstHW, byHU := map[string]int{}, map[string][]int{}
	for i := range devs {
		if k := hw[i]; k != "" && len(hosts[k]) <= 3 {
			if j, ok := firstHW[k]; ok {
				union(j, i)
			} else {
				firstHW[k] = i
			}
		}
		if k := hostUserKey(&devs[i]); k != "" {
			byHU[k] = append(byHU[k], i)
		}
	}
	// Records sharing a hostname and user are compared best record first, so the result does
	// not depend on the order the API returned them in.
	for _, idx := range byHU {
		if len(idx) < 2 {
			continue
		}
		slices.SortFunc(idx, func(a, b int) int {
			if better(&devs[a], &devs[b]) {
				return -1
			}
			return 1
		})
		for n, i := range idx[1:] {
			for _, j := range idx[:n+1] {
				if sameMachine(&devs[j], &devs[i], hw[j], hw[i]) {
					union(j, i)
					break
				}
			}
		}
	}
	groups := map[int][]int{}
	for i := range devs {
		r := find(i)
		groups[r] = append(groups[r], i)
	}
	out := make([]Device, 0, len(groups))
	info := map[string]DupInfo{}
	for _, idx := range groups {
		best := idx[0]
		for _, i := range idx[1:] {
			if better(&devs[i], &devs[best]) {
				best = i
			}
		}
		users := map[string]bool{}
		var others []string
		for _, i := range idx {
			if u := strings.TrimSpace(devs[i].User); u != "" {
				users[u] = true
			}
			if i != best {
				others = append(others, devs[i].UDID)
			}
		}
		ul := make([]string, 0, len(users))
		for u := range users {
			ul = append(ul, u)
		}
		sort.Strings(ul)
		sort.Strings(others)
		rep := devs[best]
		out = append(out, rep)
		info[rep.UDID] = DupInfo{Merged: len(idx), Users: ul, OtherUDIDs: others}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].UDID < out[j].UDID })
	return out, info
}
