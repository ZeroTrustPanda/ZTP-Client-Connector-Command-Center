package main

import (
	"cmp"
	"fmt"
	"slices"
	"sort"
	"strings"
)

// ---------------------------------------------------------------- targets

type versionChoice struct {
	Version  string   `json:"version"`
	N        int      `json:"n"`
	Advisory []string `json:"zcc_advisories"`
}

// Targets returns the target per OS plus the versions seen on physical devices (newest first).
func (t *Tracker) Targets() map[string]any {
	c := t.campaign()
	all, _, _ := t.estate(c)
	counts := map[string]map[string]int{}
	for _, a := range all {
		if a.EstateState != "active" {
			continue
		}
		if counts[a.OS] == nil {
			counts[a.OS] = map[string]int{}
		}
		counts[a.OS][a.AgentVersion]++
	}
	choices := map[string][]versionChoice{}
	oses := []string{}
	for _, o := range osOrder {
		vs := counts[o]
		if vs == nil && (c == nil || c.Targets[o] == "") {
			continue
		}
		oses = append(oses, o)
		list := make([]string, 0, len(vs))
		for v := range vs {
			list = append(list, v)
		}
		sortVersionsDesc(list)
		cl := []versionChoice{}
		for _, v := range list {
			adv := ZCCAdvisoriesFor(o, v)
			if adv == nil {
				adv = []string{}
			}
			cl = append(cl, versionChoice{v, vs[v], adv})
		}
		choices[o] = cl
	}
	targets := map[string]any{}
	if c != nil {
		for o, v := range c.Targets {
			targets[o] = map[string]any{"version": v, "set_at": c.SetAt(o)}
		}
	}
	return map[string]any{"oses": oses, "targets": targets, "choices": choices}
}

// ---------------------------------------------------------------- estate

// EstateList returns every physical device that matches the filters, plus the estate totals.
// q: state, os, policy, dupes, vuln, advisory, release, support, version, q (search), sort, dir.
func (t *Tracker) EstateList(q map[string]string) ([]AnnotatedDevice, map[string]any) {
	c := t.campaign()
	all, raw, snap := t.estate(c)
	merged := 0
	byState := map[string]int{"active": 0, "stale": 0, "not_registered": 0}
	vuln := 0
	for _, a := range all {
		merged += a.Merged - 1
		byState[a.EstateState]++
		if len(a.Advisories) > 0 && a.EstateState == "active" {
			vuln++
		}
	}
	// per OS and per ZCC version (active physical devices)
	type osRow struct {
		OS       string `json:"os"`
		Devices  int    `json:"devices"`
		Active   int    `json:"active"`
		Versions int    `json:"versions"`
		Top      string `json:"top_version"`
		Vuln     int    `json:"vulnerable"`
	}
	type verRow struct {
		OS       string   `json:"os"`
		Version  string   `json:"version"`
		N        int      `json:"n"`
		Advisory []string `json:"zcc_advisories"`
	}
	osm := map[string]*osRow{}
	vc := map[string]map[string]int{}
	for _, a := range all {
		r := osm[a.OS]
		if r == nil {
			r = &osRow{OS: a.OS}
			osm[a.OS] = r
			vc[a.OS] = map[string]int{}
		}
		r.Devices++
		if a.EstateState == "active" {
			r.Active++
			vc[a.OS][a.AgentVersion]++
			if len(a.Advisories) > 0 {
				r.Vuln++
			}
		}
	}
	osRows := []osRow{}
	verRows := []verRow{}
	for _, o := range allOS() {
		r := osm[o]
		if r == nil {
			continue
		}
		list := []string{}
		for v := range vc[o] {
			list = append(list, v)
		}
		sortVersionsDesc(list)
		r.Versions = len(list)
		best := -1
		for _, v := range list {
			if vc[o][v] > best {
				best, r.Top = vc[o][v], v
			}
			adv := ZCCAdvisoriesFor(o, v)
			if adv == nil {
				adv = []string{}
			}
			verRows = append(verRows, verRow{o, v, vc[o][v], adv})
		}
		osRows = append(osRows, *r)
	}
	// filters for the device list
	state := q["state"]
	if state == "" {
		state = "active"
	}
	term := strings.ToLower(strings.TrimSpace(q["q"]))
	rows := make([]AnnotatedDevice, 0, len(all))
	for _, a := range all {
		if state != "all" && a.EstateState != state {
			continue
		}
		if q["os"] != "" && a.OS != q["os"] {
			continue
		}
		if q["policy"] != "" && a.Policy != q["policy"] {
			continue
		}
		if q["dupes"] == "1" && a.Merged < 2 {
			continue
		}
		if q["vuln"] == "1" && len(a.Advisories) == 0 {
			continue
		}
		if q["advisory"] != "" && !slices.Contains(a.Advisories, q["advisory"]) {
			continue
		}
		if q["release"] != "" && a.OSInfo.Label != q["release"] {
			continue
		}
		if q["support"] != "" && a.OSInfo.Status != q["support"] {
			continue
		}
		if q["version"] != "" && a.AgentVersion != q["version"] {
			continue
		}
		if term != "" && !(strings.Contains(strings.ToLower(a.Hostname), term) || strings.Contains(strings.ToLower(strings.Join(a.Users, " ")), term) ||
			strings.Contains(strings.ToLower(a.AgentVersion), term) || strings.Contains(strings.ToLower(a.UDID), term) ||
			strings.Contains(strings.ToLower(a.OSVersion), term)) {
			continue
		}
		rows = append(rows, a)
	}
	sortDevices(rows, q["sort"], q["dir"] != "asc")
	var asOf *int64
	if snap != nil {
		asOf = i64p(snap.TakenAt)
	}
	sum := map[string]any{"as_of": asOf, "records": raw, "physical": len(all), "merged": merged,
		"by_state": byState, "vulnerable_active": vuln, "by_os": osRows, "versions": verRows, "stale_days": t.cfg.Effective().StaleDays}
	return rows, sum
}

// sortDevices sorts in place by one column. Every device list uses it, so a column sorts the
// same way on every tab.
func sortDevices(rows []AnnotatedDevice, key string, desc bool) {
	if key == "" {
		key = "last_seen"
	}
	val := func(p *int64) int64 {
		if p == nil {
			return 0
		}
		return *p
	}
	str := func(d *AnnotatedDevice) string {
		switch key {
		case "hostname":
			return strings.ToLower(d.Hostname)
		case "user":
			return strings.ToLower(d.User)
		case "os":
			return d.OS
		case "policy":
			return d.Policy
		case "status":
			return d.Status
		case "os_label":
			return d.OSInfo.Label
		case "os_support":
			return d.OSInfo.Status
		case "estate_state":
			return d.EstateState
		case "reg_state":
			return d.RegState
		}
		return strings.ToLower(d.Hostname)
	}
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := &rows[i], &rows[j]
		var c int
		switch key {
		case "agent_version":
			c = cmpKeys(vkey(a.AgentVersion), vkey(b.AgentVersion))
		case "last_seen":
			c = cmp.Compare(val(a.LastSeen), val(b.LastSeen))
		case "version_changed_at":
			c = cmp.Compare(val(a.VersionChangedAt), val(b.VersionChangedAt))
		case "merged_records":
			c = a.Merged - b.Merged
		case "zcc_advisories":
			c = len(a.Advisories) - len(b.Advisories)
		default:
			c = strings.Compare(str(a), str(b))
		}
		if desc {
			return c > 0
		}
		return c < 0
	})
}

// ---------------------------------------------------------------- OS report

type osReleaseRow struct {
	Family  string `json:"family"`
	Label   string `json:"label"`
	Release string `json:"release"`
	Edition string `json:"edition"`
	Builds  string `json:"builds"`
	Devices int    `json:"devices"`
	Status  string `json:"status"`
	Until   string `json:"until"`
	Note    string `json:"note"`
	Source  string `json:"source"`
}

var supportRank = map[string]int{"end_of_support": 0, "ending_soon": 1, "preview": 2, "unknown": 3, "supported": 4}

// OSReport groups active devices by OS release and support status, and counts the devices
// affected by each Client Connector advisory.
func (t *Tracker) OSReport(osF, policyF string) map[string]any {
	c := t.campaign()
	all, _, snap := t.estate(c)
	type key struct{ label, edition, status, until string }
	rows := map[key]*osReleaseRow{}
	builds := map[key]map[string]bool{}
	byStatus := map[string]int{"supported": 0, "ending_soon": 0, "end_of_support": 0, "preview": 0, "unknown": 0}
	famCount := map[string]int{}
	advCount := map[string]int{}
	advVers := map[string]map[string]int{}
	active := 0
	for _, a := range all {
		if a.EstateState != "active" || (osF != "" && a.OS != osF) || (policyF != "" && a.Policy != policyF) {
			continue
		}
		active++
		o := a.OSInfo
		k := key{o.Label, o.Edition, o.Status, o.Until}
		r := rows[k]
		if r == nil {
			r = &osReleaseRow{Family: o.Family, Label: o.Label, Release: o.Release, Edition: o.Edition, Status: o.Status,
				Until: o.Until, Note: o.Note, Source: o.Source}
			rows[k] = r
			builds[k] = map[string]bool{}
		}
		r.Devices++
		if o.Build != "" {
			builds[k][o.Build] = true
		}
		byStatus[o.Status]++
		famCount[o.Family]++
		for _, id := range a.Advisories {
			advCount[id]++
			if advVers[id] == nil {
				advVers[id] = map[string]int{}
			}
			advVers[id][a.OS+" "+a.AgentVersion]++
		}
	}
	out := []osReleaseRow{}
	for k, r := range rows {
		bl := []string{}
		for b := range builds[k] {
			bl = append(bl, b)
		}
		sort.Strings(bl)
		r.Builds = strings.Join(bl, ", ")
		out = append(out, *r)
	}
	famOrder := func(f string) int {
		for i, p := range []string{"Windows 11", "Windows 10", "Windows Server", "Windows", "macOS", "iOS", "Android", "Ubuntu", "Linux"} {
			if strings.HasPrefix(f, p) {
				return i
			}
		}
		return 99
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if famOrder(a.Family) != famOrder(b.Family) {
			return famOrder(a.Family) < famOrder(b.Family)
		}
		if a.Family != b.Family {
			return a.Family < b.Family
		}
		if a.Release != b.Release {
			return a.Release > b.Release
		}
		return a.Edition < b.Edition
	})
	advs := []advisoryCount{}
	for _, a := range zccAdvisories {
		advs = append(advs, advisoryCount{a, advCount[a.ID], advVers[a.ID]})
	}
	var asOf *int64
	if snap != nil {
		asOf = i64p(snap.TakenAt)
	}
	return map[string]any{"as_of": asOf, "active": active, "releases": out, "by_status": byStatus, "families": famCount,
		"advisories": advs, "lifecycle_as_of": lifecycleAsOf}
}

// ---------------------------------------------------------------- device detail

// DeviceDetail returns one physical device (looked up by any of its UDIDs) with its status,
// the reason for it, merge details and version history.
func (t *Tracker) DeviceDetail(udid string) (map[string]any, bool) {
	c := t.campaign()
	cfg := t.cfg.Effective()
	all, _, snap := t.estate(c)
	var found *AnnotatedDevice
	for i := range all {
		if all[i].UDID == udid || slices.Contains(all[i].OtherUDIDs, udid) {
			found = &all[i]
			break
		}
	}
	if found == nil {
		return nil, false
	}
	asOf := nowTS()
	if snap != nil {
		asOf = snap.TakenAt
	}
	days := func(ts *int64) string {
		if ts == nil {
			return "an unknown time"
		}
		d := float64(asOf-*ts) / 86400
		switch {
		case d < 1:
			return "less than a day"
		case d < 2:
			return "1 day"
		}
		return fmt.Sprintf("%.0f days", d)
	}
	tg := ""
	if found.Target != nil {
		tg = *found.Target
	}
	var reason string
	switch {
	case found.EstateState == "not_registered":
		reason = fmt.Sprintf("Left out of the rollout numbers: its registration state is %s.", found.RegState)
	case found.EstateState == "stale":
		reason = fmt.Sprintf("Left out as stale: last seen %s ago, beyond the %d-day cutoff.", days(found.LastSeen), cfg.StaleDays)
	case found.AgentVersion == "Unknown":
		reason = "The API returned no Client Connector version for this device. It may not have finished enrolling."
	default:
		dayN := float64(asOf-c.SetAt(found.OS)) / 86400
		switch found.Status {
		case "on_target":
			reason = fmt.Sprintf("Running %s, which meets the %s target of %s.", found.AgentVersion, found.OS, tg)
		case "pending":
			reason = fmt.Sprintf("Running %s, below the target of %s. Still inside the %g-day grace period (day %.1f since the target was set).", found.AgentVersion, tg, cfg.GraceDays, dayN)
		case "laggard_online":
			reason = fmt.Sprintf("Running %s, below the target of %s, and it checked in %s ago. It is online but has not updated: check the App Store update policy for the %s app profile and the device's Client Connector update logs.", found.AgentVersion, tg, days(found.LastSeen), found.Policy)
		case "laggard_offline":
			reason = fmt.Sprintf("Running %s, below the target of %s, and last seen %s ago. It will probably update when it reconnects.", found.AgentVersion, tg, days(found.LastSeen))
		case "no_target":
			reason = fmt.Sprintf("No target version is set for %s, so this device isn't tracked for an update.", found.OS)
		}
	}
	advs := []ZCCAdvisory{}
	for _, a := range zccAdvisories {
		if slices.Contains(found.Advisories, a.ID) {
			advs = append(advs, a)
		}
	}
	e := t.extras.get()
	return map[string]any{"device": *found, "reason": reason, "history": t.store.History(found.UDID), "as_of": asOf,
		"advisories": advs, "posture": postureRow(found, &e)}, true
}

type advisoryCount struct {
	ZCCAdvisory
	Devices  int            `json:"devices"`
	Versions map[string]int `json:"versions"`
}
