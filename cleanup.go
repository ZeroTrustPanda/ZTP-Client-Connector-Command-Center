package main

// Cleanup: soft remove registered devices that haven't checked in for a long time (45 days before
// the last pull, unless changed). Soft remove marks the device Removal Pending; Client Connector
// logs the user out at its next check-in, and devices that never check in again stay Removal
// Pending until the tenant's own cleanup or an admin force-removes them. Nothing is uninstalled.
//
// This is the only part of the app that changes anything in the tenant. It only runs when an
// admin selects devices, confirms the exact count, and the API client has remove permission.

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"slices"
	"sort"
	"strings"
)

const (
	removeDevicesPath = "/zcc/papi/public/v1/removeDevices"
	removeBatchSize   = 100  // devices per removeDevices call
	maxRemovePerRun   = 5000 // devices one run may remove
	maxCandidateRows  = 5000 // candidates sent to the page at once
	sentHoldDays      = 14   // a device sent for removal is hidden from the candidates this long
	sentForgetDays    = 30   // after this the record that it was sent is dropped
	removalsKept      = 50   // runs kept in the history
)

var cleanupChoices = []int{30, 45, 60, 90, 180}

// CleanupCandidate is one device record that qualifies for soft remove.
type CleanupCandidate struct {
	UDID      string `json:"udid"`
	Hostname  string `json:"hostname"`
	User      string `json:"user"`
	OS        string `json:"os"`
	OSVersion string `json:"os_version"`
	Policy    string `json:"policy"`
	Version   string `json:"agent_version"`
	LastSeen  *int64 `json:"last_seen"`
	DaysQuiet int    `json:"days_quiet"`
	Note      string `json:"note"`
}

// RemovalRecord is the log of one soft-remove run.
type RemovalRecord struct {
	At        int64              `json:"at"`
	Requested int                `json:"requested"`
	Removed   int                `json:"removed"`
	Errors    []string           `json:"errors,omitempty"`
	Days      int                `json:"days"`
	Devices   []CleanupCandidate `json:"devices"`
	Demo      bool               `json:"demo,omitempty"`
}

func (t *Tracker) cleanupDays() int {
	if d := t.cfg.Effective().CleanupDays; slices.Contains(cleanupChoices, d) {
		return d
	}
	return 45
}

// CleanupCandidates lists device records (not merged: every record is removed on its own)
// that are registered and were last seen more than N days before the last pull.
// q: os, policy, q (search).
func (t *Tracker) CleanupCandidates(q map[string]string) ([]CleanupCandidate, map[string]any) {
	days := t.cleanupDays()
	rows, snap := t.store.CurrentDevices()
	e := t.extras.get()
	out := []CleanupCandidate{}
	info := map[string]any{"days": days, "choices": cleanupChoices, "as_of": nil}
	if snap == nil {
		info["total"] = 0
		return out, info
	}
	info["as_of"] = snap.TakenAt
	cut := snap.TakenAt - int64(days)*86400
	// which records were merged into a device that has a newer record
	all, _, _ := t.estate(t.campaign())
	newer := map[string]*AnnotatedDevice{}
	for i := range all {
		for _, u := range all[i].OtherUDIDs {
			newer[u] = &all[i]
		}
	}
	search := strings.ToLower(strings.TrimSpace(q["q"]))
	requested := 0
	byOS := map[string]int{}
	for _, d := range rows {
		if !isRegistered(d.RegState) || d.LastSeen == nil || *d.LastSeen >= cut {
			continue
		}
		if at, ok := e.Requested[d.UDID]; ok && snap.TakenAt-at < sentHoldDays*86400 {
			requested++
			continue
		}
		if (q["os"] != "" && d.OS != q["os"]) || (q["policy"] != "" && d.Policy != q["policy"]) {
			continue
		}
		c := CleanupCandidate{UDID: d.UDID, Hostname: d.Hostname, User: d.User, OS: d.OS, OSVersion: d.OSVersion,
			Policy: d.Policy, Version: d.AgentVersion, LastSeen: d.LastSeen, DaysQuiet: int((snap.TakenAt - *d.LastSeen) / 86400)}
		if n := newer[d.UDID]; n != nil {
			c.Note = "Looks like an older record of " + orDefault(n.Hostname, n.UDID) + ", which has a newer record in the tenant"
		}
		if search != "" && !strings.Contains(strings.ToLower(c.Hostname+" "+c.User+" "+c.UDID+" "+c.Policy), search) {
			continue
		}
		byOS[d.OS]++
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].DaysQuiet != out[j].DaysQuiet {
			return out[i].DaysQuiet > out[j].DaysQuiet
		}
		if out[i].Hostname != out[j].Hostname {
			return out[i].Hostname < out[j].Hostname
		}
		return out[i].UDID < out[j].UDID
	})
	osl := []map[string]any{}
	for _, o := range allOS() {
		if byOS[o] > 0 {
			osl = append(osl, map[string]any{"os": o, "n": byOS[o]})
		}
	}
	hist := []RemovalRecord{}
	for i := len(e.Removals) - 1; i >= 0; i-- { // newest first, without the device lists
		r := e.Removals[i]
		r.Devices = nil
		hist = append(hist, r)
	}
	info["total"], info["by_os"], info["recently_requested"], info["history"] = len(out), osl, requested, hist
	info["demo"] = t.demo
	return out, info
}

// SoftRemove removes the given UDIDs, which must all be current candidates. Only the devices
// in batches the API confirmed are recorded as sent; a batch that failed stays in the list.
func (t *Tracker) SoftRemove(ctx context.Context, udids []string) map[string]any {
	fail := func(msg string) map[string]any { return map[string]any{"ok": false, "error": msg} }
	if len(udids) == 0 {
		return fail("Select at least one device.")
	}
	if len(udids) > maxRemovePerRun {
		return fail(fmt.Sprintf("Remove at most %d devices at a time.", maxRemovePerRun))
	}
	t.removeMu.Lock() // one run at a time, so a double click cannot send a device twice
	defer t.removeMu.Unlock()

	cands, _ := t.CleanupCandidates(map[string]string{})
	byID := make(map[string]CleanupCandidate, len(cands))
	for _, c := range cands {
		byID[c.UDID] = c
	}
	sel := []CleanupCandidate{}
	seen := map[string]bool{}
	for _, u := range udids {
		c, ok := byID[u]
		if !ok {
			return fail("Some selected devices are no longer cleanup candidates. Refresh the list and try again.")
		}
		if !seen[u] {
			seen[u] = true
			sel = append(sel, c)
		}
	}
	rec := RemovalRecord{At: nowTS(), Requested: len(sel), Days: t.cleanupDays(), Devices: sel, Demo: t.demo}
	var sent []string
	forbidden := false
	if t.demo {
		rec.Removed = len(sel)
		for _, c := range sel {
			sent = append(sent, c.UDID)
		}
	} else {
		cfg := t.cfg.Effective()
		if !cfg.Configured() {
			return fail("API credentials are not configured. Open Settings.")
		}
		cl, err := t.apiClient(cfg)
		if err != nil {
			return fail(err.Error())
		}
		_, api := cfg.Endpoints()
		sent, forbidden = removeBatches(ctx, cl, api, sel, &rec)
		log.Printf("Soft remove: %d requested, %d removed, %d errors", rec.Requested, rec.Removed, len(rec.Errors))
	}
	t.extras.update(func(e *Enrichment) {
		if e.Requested == nil {
			e.Requested = map[string]int64{}
		}
		for _, u := range sent {
			e.Requested[u] = rec.At
		}
		for u, at := range e.Requested { // forget old requests
			if rec.At-at > sentForgetDays*86400 {
				delete(e.Requested, u)
			}
		}
		e.Removals = append(e.Removals, rec)
		if len(e.Removals) > removalsKept {
			e.Removals = slices.Clone(e.Removals[len(e.Removals)-removalsKept:])
		}
	})
	ok := len(rec.Errors) == 0
	out := map[string]any{"ok": ok, "requested": rec.Requested, "removed": rec.Removed, "errors": rec.Errors, "at": rec.At, "demo": t.demo}
	if !ok {
		msg := fmt.Sprintf("%d of %d devices were soft removed. The rest failed: ", rec.Removed, rec.Requested)
		if rec.Removed == 0 {
			msg = "No devices were removed. "
		}
		msg += strings.Join(rec.Errors, " ")
		if forbidden {
			msg += " The API client needs a Client Connector role that can remove devices."
		}
		out["error"] = msg
	}
	return out
}

// removeBatches sends the selection to removeDevices in batches per OS. It returns the UDIDs
// of the batches the API confirmed, and whether it stopped because the API refused (401 or
// 403). Problems are added to rec.Errors and confirmed removals to rec.Removed.
func removeBatches(ctx context.Context, cl *OneAPIClient, api string, sel []CleanupCandidate, rec *RemovalRecord) (sent []string, forbidden bool) {
	typeOf := map[string]int{}
	for n, o := range osByType {
		typeOf[o] = n
	}
	byOS := map[string][]string{}
	for _, c := range sel {
		byOS[c.OS] = append(byOS[c.OS], c.UDID)
	}
	for _, o := range allOS() {
		for batch := range slices.Chunk(byOS[o], removeBatchSize) {
			body := map[string]any{"udids": batch}
			if n, ok := typeOf[o]; ok {
				body["osType"] = n
			}
			b, err := cl.postJSON(ctx, fmt.Sprintf("%s%s?pageSize=%d", api, removeDevicesPath, len(batch)), body)
			if err != nil {
				rec.Errors = append(rec.Errors, fmt.Sprintf("%s, %d devices: %v", o, len(batch), err))
				if s := statusOf(err); s == http.StatusUnauthorized || s == http.StatusForbidden {
					return sent, true // no permission: stop, don't keep trying
				}
				if ctx.Err() != nil {
					return sent, false
				}
				continue
			}
			var res struct {
				DevicesRemoved int    `json:"devicesRemoved"`
				ErrorMsg       string `json:"errorMsg"`
			}
			if err := json.Unmarshal(b, &res); err != nil {
				rec.Errors = append(rec.Errors, fmt.Sprintf("%s, %d devices: the API answered, but not in the expected format, so the result is unknown. Check these devices in the Client Connector portal.", o, len(batch)))
				continue
			}
			switch {
			case res.DevicesRemoved > 0:
				rec.Removed += res.DevicesRemoved
				sent = append(sent, batch...)
				if res.ErrorMsg != "" {
					rec.Errors = append(rec.Errors, o+": "+res.ErrorMsg)
				}
			case res.ErrorMsg != "":
				rec.Errors = append(rec.Errors, o+": "+res.ErrorMsg)
			default:
				rec.Errors = append(rec.Errors, fmt.Sprintf("%s, %d devices: the API reported that none were removed.", o, len(batch)))
			}
		}
	}
	return sent, false
}

// RemovalLog returns one removal run (with its devices), by its time.
func (t *Tracker) RemovalLog(at int64) (RemovalRecord, bool) {
	for _, r := range t.extras.get().Removals {
		if r.At == at {
			return r, true
		}
	}
	return RemovalRecord{}, false
}
