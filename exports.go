package main

// CSV downloads. Every dashboard has one. The summary dashboards (Overview, Needs attention,
// Versions) produce one file with titled sections in the order they appear on screen, so a help
// desk can open it in a spreadsheet and see the same numbers as the page. The list dashboards
// produce one row per device or event.

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"log"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

var supportLabels = map[string]string{"supported": "Supported", "ending_soon": "Support ends within 90 days",
	"end_of_support": "End of support", "preview": "Preview build", "unknown": "Not reported / unknown"}

// csvDoc builds one CSV file in memory. It starts with a byte-order mark so Excel reads it as UTF-8.
type csvDoc struct {
	buf bytes.Buffer
	w   *csv.Writer
	err error
}

func newCSV() *csvDoc {
	d := &csvDoc{}
	d.buf.WriteString("\xEF\xBB\xBF")
	d.w = csv.NewWriter(&d.buf)
	return d
}

// newTitledCSV starts a file with a title, the download time, the pull it came from and the filters.
func newTitledCSV(title string, q map[string]string, asOf *int64) *csvDoc {
	d := newCSV()
	d.fixed(title)
	d.fixed("Downloaded (UTC)", time.Now().UTC().Format("2006-01-02 15:04"))
	if asOf != nil {
		d.fixed("Data from the pull at (UTC)", fmtUTC(asOf))
	}
	f := []string{}
	if q["os"] != "" {
		f = append(f, "OS: "+q["os"])
	}
	if q["policy"] != "" {
		f = append(f, "App profile: "+q["policy"])
	}
	if len(f) > 0 {
		d.row("Filters", strings.Join(f, "; "))
	}
	return d
}

// countsNote says what the numbers in a summary file count.
func (d *csvDoc) countsNote() { d.fixed("Counts", "Physical devices, duplicate records merged") }

func (d *csvDoc) write(rec []string) {
	if err := d.w.Write(rec); err != nil && d.err == nil {
		d.err = err
	}
}

// fixed writes a row of text that this program wrote itself: titles and column headers.
func (d *csvDoc) fixed(v ...string) { d.write(v) }

// row writes a row of data. Every cell is made safe to open in a spreadsheet.
func (d *csvDoc) row(v ...string) {
	for i := range v {
		v[i] = csvSafe(v[i])
	}
	d.write(v)
}

// section starts a titled block: a blank row, the title, then the column headers.
func (d *csvDoc) section(title string, header ...string) {
	d.write(nil)
	d.fixed("## " + title)
	d.fixed(header...)
}

func (d *csvDoc) bytes() []byte {
	d.w.Flush()
	if err := d.w.Error(); err != nil && d.err == nil {
		d.err = err
	}
	if d.err != nil {
		log.Printf("CSV export: %v", d.err)
	}
	return d.buf.Bytes()
}

// csvSafe stops a cell being run as a formula. Spreadsheets treat a cell that starts with
// =, +, - or @ (or with a tab or carriage return before one) as a formula; a leading
// apostrophe makes it plain text.
func csvSafe(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

func fmtUTC(p *int64) string {
	if p == nil {
		return ""
	}
	return time.Unix(*p, 0).UTC().Format("2006-01-02 15:04")
}

func itoa(n int) string { return strconv.Itoa(n) }

func pctStr(a, b int) string {
	if b == 0 {
		return ""
	}
	return strconv.FormatFloat(round1(100*float64(a)/float64(b)), 'f', 1, 64)
}

func optStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func optF(p *float64) string {
	if p == nil {
		return ""
	}
	return strconv.FormatFloat(*p, 'f', 1, 64)
}

func toInt(v any) int {
	switch t := v.(type) {
	case int:
		return t
	case float64:
		return int(t)
	}
	return 0
}

// cvesFor lists the CVE numbers of the advisories with the given IDs.
func cvesFor(ids []string) []string {
	out := []string{}
	for _, a := range zccAdvisories {
		if slices.Contains(ids, a.ID) {
			out = append(out, strings.Join(a.CVEs, " "))
		}
	}
	return out
}

// ---------------------------------------------------------------- overview

// OverviewCSV is the Overview dashboard as a file.
func (t *Tracker) OverviewCSV(q map[string]string) []byte {
	s := t.Summary(q["os"], q["policy"])
	asOf, _ := s["as_of"].(*int64)
	d := newTitledCSV("ZTP Client Connector Command Center: Overview", q, asOf)
	d.countsNote()
	k := s["kpi"].(map[string]any)
	c, _ := s["campaign"].(*Campaign)

	d.section("Updating to", "OS", "Target version", "Target set (UTC)")
	if c != nil {
		for _, o := range osOrder {
			if tg, ok := c.Targets[o]; ok {
				at := c.SetAt(o)
				d.row(o, tg, fmtUTC(&at))
			}
		}
	}
	d.section("Summary", "Measure", "Value", "What it means")
	pct, _ := k["pct"].(*float64)
	med, _ := k["median_hours_to_update"].(*float64)
	d.row("Updated (%)", optF(pct), "Share of tracked devices at or above the version their OS is updating to")
	d.row("Active devices", itoa(toInt(k["active"])), fmt.Sprintf("Registered and seen within %v days", s["stale_days"]))
	d.row("Tracked devices", itoa(toInt(k["tracked"])), "Active devices whose OS has a target version")
	d.row("Updated", itoa(toInt(k["on_target"])), "At or above the target")
	d.row("Updating (grace period)", itoa(toInt(k["pending"])), fmt.Sprintf("Below the target, inside the %v-day grace period", s["grace_days"]))
	d.row("Behind - online", itoa(toInt(k["laggard_online"])), "Below the target after the grace period, seen in the last 2 days")
	d.row("Behind - offline", itoa(toInt(k["laggard_offline"])), "Below the target after the grace period, not seen for 2+ days")
	d.row("Not tracked", itoa(toInt(k["no_target"])), "No target version set for the OS")
	d.row("Median time to update (hours)", optF(med), "For devices that moved to the target after it was set")
	if ex, ok := k["excluded"].(Excluded); ok {
		d.row("Left out: stale", itoa(ex.Stale), "Registered but not seen within the active window")
		d.row("Left out: removal pending", itoa(ex.RemovalPending), "Removed by an admin, waiting for the device to check in")
		d.row("Left out: unregistered or other", itoa(ex.Unregistered+ex.Quarantined+ex.Removed+ex.Other), "Not registered")
	}
	d.section("By OS", "OS", "Target version", "Active devices", "Updated", "Updated (%)", "Updating (grace period)", "Behind", "Most common version", "Versions installed")
	for _, r := range s["by_os"].([]map[string]any) {
		tg, _ := r["target"].(*string)
		p, _ := r["pct"].(*float64)
		d.row(r["os"].(string), optStr(tg), itoa(toInt(r["active"])), itoa(toInt(r["on_target"])), optF(p),
			itoa(toInt(r["pending"])), itoa(toInt(r["laggards"])), fmt.Sprint(r["top_version"]), itoa(toInt(r["versions"])))
	}
	d.section("Progress over time", "Pull time (UTC)", "Updated", "Updating (grace period)", "Behind", "Tracked", "Updated (%)")
	tr := t.Trend(q["os"], q["policy"])
	if ss, ok := tr["status_series"].([]statusPoint); ok {
		for _, p := range ss {
			at := p.T
			d.row(fmtUTC(&at), itoa(p.On), itoa(p.Pending), itoa(p.Laggard), itoa(p.Total), pctStr(p.On, p.Total))
		}
	}
	return d.bytes()
}

// ---------------------------------------------------------------- needs attention

// AttentionCSV is the Needs attention dashboard as a file.
func (t *Tracker) AttentionCSV(q map[string]string) []byte {
	var asOf *int64
	if snap := t.store.LastSnapshot(true); snap != nil {
		asOf = i64p(snap.TakenAt)
	}
	d := newTitledCSV("ZTP Client Connector Command Center: Needs attention", q, asOf)
	d.countsNote()
	a := t.Attention(q["os"], q["policy"])
	labels := map[string]string{"laggard_online": "Behind - online", "laggard_offline": "Behind - offline",
		"unknown_version": "Version not reported", "no_target": "Not tracked"}
	what := map[string]string{
		"laggard_online":  "Checking in but not updating. Check the App Store update policy for the app profile and the device.",
		"laggard_offline": "Not seen for 2+ days. Likely to update when it reconnects.",
		"unknown_version": "The API returned no Client Connector version. Often an unfinished enrollment.",
		"no_target":       "No target version is set for this OS.",
	}
	tot := a["totals"].(map[string]int)
	d.section("Totals", "Problem", "Devices", "What it means")
	for _, kd := range []string{"laggard_online", "laggard_offline", "unknown_version", "no_target"} {
		d.row(labels[kd], itoa(tot[kd]), what[kd])
	}
	d.section("All groups (largest first)", "Problem", "App profile", "OS", "Devices", "Most common versions", "Most recently seen (UTC)", "Longest ago seen (UTC)")
	for _, g := range a["groups"].([]*attentionGroup) {
		vs := []string{}
		for _, v := range g.TopVersions {
			vs = append(vs, fmt.Sprintf("%s (%d)", v.Version, v.N))
		}
		d.row(labels[g.Kind], g.Policy, g.OS, itoa(g.N), strings.Join(vs, "; "), fmtUTC(g.NewestSeen), fmtUTC(g.OldestSeen))
	}
	return d.bytes()
}

// ---------------------------------------------------------------- versions

// VersionsCSV is the Versions dashboard as a file.
func (t *Tracker) VersionsCSV(q map[string]string) []byte {
	c := t.campaign()
	devs, _, snap := t.Annotated(c, q["os"], q["policy"])
	var asOf *int64
	if snap != nil {
		asOf = i64p(snap.TakenAt)
	}
	d := newTitledCSV("ZTP Client Connector Command Center: Versions", q, asOf)
	d.countsNote()

	type vk struct{ os, v string }
	cnt := map[vk]int{}
	tot := map[string]int{}
	for _, a := range devs {
		cnt[vk{a.OS, a.AgentVersion}]++
		tot[a.OS]++
	}
	keys := make([]vk, 0, len(cnt))
	for k := range cnt {
		keys = append(keys, k)
	}
	rank := map[string]int{}
	for i, o := range allOS() {
		rank[o] = i
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].os != keys[j].os {
			return rank[keys[i].os] < rank[keys[j].os]
		}
		if c := cmpKeys(vkey(keys[i].v), vkey(keys[j].v)); c != 0 {
			return c > 0
		}
		return keys[i].v > keys[j].v
	})
	d.section("Client Connector versions by OS (active devices)", "OS", "Version", "Devices", "Share of OS (%)", "Target version", "At or above target", "Known advisories")
	for _, k := range keys {
		tg, at := "", ""
		if c != nil {
			if x, ok := c.Targets[k.os]; ok {
				tg, at = x, "No"
				if meets(k.v, x, c.MatchMode) {
					at = "Yes"
				}
			}
		}
		d.row(k.os, k.v, itoa(cnt[k]), pctStr(cnt[k], tot[k.os]), tg, at, strings.Join(cvesFor(ZCCAdvisoriesFor(k.os, k.v)), "; "))
	}
	s := t.Summary(q["os"], q["policy"])
	d.section("Update status by app profile", "App profile", "Active devices", "Updated", "Updating (grace period)", "Behind - online", "Behind - offline", "Not tracked", "Updated (%)")
	for _, r := range s["by_policy"].([]map[string]any) {
		tracked := toInt(r["active"]) - toInt(r["no_target"])
		d.row(r["policy"].(string), itoa(toInt(r["active"])), itoa(toInt(r["on_target"])), itoa(toInt(r["pending"])),
			itoa(toInt(r["laggard_online"])), itoa(toInt(r["laggard_offline"])), itoa(toInt(r["no_target"])), pctStr(toInt(r["on_target"]), tracked))
	}
	d.section("Version mix at every pull (5 most common versions per OS; the rest as Other)", "Pull time (UTC)", "OS", "Version", "Devices", "Share of OS (%)")
	for _, o := range osOrder {
		if q["os"] != "" && q["os"] != o {
			continue
		}
		vt := t.VersionTrend(o, q["policy"])
		pts, _ := vt["points"].([]versionPoint)
		for _, p := range pts {
			at := p.T
			vs := make([]string, 0, len(p.Counts))
			for v := range p.Counts {
				vs = append(vs, v)
			}
			sortVersionsDesc(vs)
			for _, v := range vs {
				d.row(fmtUTC(&at), o, v, itoa(p.Counts[v]), pctStr(p.Counts[v], p.Total))
			}
		}
	}
	return d.bytes()
}

// ---------------------------------------------------------------- device lists

// estateCSV writes one row per physical device. Devices and Estate both use it.
func estateCSV(rows []AnnotatedDevice) []byte {
	d := newCSV()
	d.fixed("Hostname", "User", "All users on device", "OS", "OS release", "OS edition", "OS build", "OS support", "OS supported until",
		"App profile", "Current version", "Target version", "Status", "ZCC advisories", "Estate state", "Last seen (UTC)",
		"Version changed (UTC)", "Previous version", "Registration state", "Records merged", "Merged UDIDs", "UDID")
	for i := range rows {
		r := &rows[i]
		d.row(r.Hostname, r.User, strings.Join(r.Users, "; "), r.OS, r.OSInfo.Label, r.OSInfo.Edition, r.OSInfo.Build,
			supportLabels[r.OSInfo.Status], r.OSInfo.Until, r.Policy, r.AgentVersion, optStr(r.Target), statusLabels[r.Status],
			strings.Join(cvesFor(r.Advisories), " "), r.EstateState, fmtUTC(r.LastSeen), fmtUTC(r.VersionChangedAt),
			optStr(r.PrevVersion), r.RegState, itoa(r.Merged), strings.Join(r.OtherUDIDs, "; "), r.UDID)
	}
	return d.bytes()
}

// RawCSV writes every record from the latest pull exactly as the API returned it, not merged.
func (t *Tracker) RawCSV() []byte {
	rows, _ := t.store.CurrentDevices()
	d := newCSV()
	d.fixed("Hostname", "User", "OS", "OS version", "App profile", "Current version", "Registration state", "Last seen (UTC)", "Hardware fingerprint", "UDID")
	for i := range rows {
		r := &rows[i]
		d.row(r.Hostname, r.User, r.OS, r.OSVersion, r.Policy, r.AgentVersion, r.RegState, fmtUTC(r.LastSeen), r.HardwareFP, r.UDID)
	}
	return d.bytes()
}

// OSReportCSV is the OS report as a file: releases first, then advisories.
func (t *Tracker) OSReportCSV(q map[string]string) []byte {
	rep := t.OSReport(q["os"], q["policy"])
	d := newCSV()
	d.fixed("OS family", "Release", "Edition", "Builds seen", "Active devices", "Support status", "Supported until", "Note", "Source")
	for _, r := range rep["releases"].([]osReleaseRow) {
		d.row(r.Family, r.Label, r.Edition, r.Builds, itoa(r.Devices), supportLabels[r.Status], r.Until, r.Note, r.Source)
	}
	d.write(nil)
	d.fixed("Client Connector advisory", "CVEs", "Severity", "Affected active devices", "Fixed in", "Source")
	for _, a := range rep["advisories"].([]advisoryCount) {
		d.row(a.Title, strings.Join(a.CVEs, " "), a.Severity, itoa(a.Devices), a.Fix, a.Source)
	}
	return d.bytes()
}

// PostureCSV is the Posture device list as a file.
func (t *Tracker) PostureCSV(q map[string]string) []byte {
	rep := t.PostureReport(q, true)
	d := newCSV()
	d.fixed("Hostname", "User", "OS", "OS release", "App profile", "Required posture profile",
		"Baseline result", "OS supported", "ZCC advisory-free", "ZCC current", "Why", "ZCC version", "Target version",
		"ZIA service", "ZPA service", "ZDX service", "ZDX module version", "Last seen (UTC)", "UDID")
	for _, r := range rep["rows"].([]PostureRow) {
		d.row(r.Hostname, r.User, r.OS, r.OSLabel, r.Policy, r.Posture, outcomeLabels[r.Outcome],
			checkLabels[r.OSCheck], checkLabels[r.ZCCCheck], checkLabels[r.CurCheck], strings.Join(r.Reasons, "; "),
			r.Version, r.Target, orDefault(r.ZIA, "Unknown"), orDefault(r.ZPA, "Unknown"), orDefault(r.ZDX, "Unknown"),
			orDefault(r.ZDXModule, "Not installed"), fmtUTC(r.LastSeen), r.UDID)
	}
	return d.bytes()
}

// DisablesCSV is the Who disabled event list as a file.
func (t *Tracker) DisablesCSV(q map[string]string) []byte {
	rep := t.DisableReport(q, true)
	d := newCSV()
	d.fixed("Disabled at (UTC)", "User", "Hostname", "OS", "App profile", "Service", "Reason", "Reason theme", "UDID")
	for _, r := range rep["rows"].([]DisableRow) {
		at := ""
		if r.At > 0 {
			at = fmtUTC(&r.At)
		}
		d.row(at, r.User, r.Hostname, r.OS, r.Policy, r.Service, r.Reason, themeLabels[r.Theme], r.UDID)
	}
	return d.bytes()
}

// CleanupCSV is the list of cleanup candidates as a file.
func (t *Tracker) CleanupCSV(q map[string]string) []byte {
	rows, info := t.CleanupCandidates(q)
	d := newTitledCSV("ZTP Client Connector Command Center: Cleanup candidates", q, nil)
	d.fixed("Counts", "Device records, not merged: each record is removed on its own")
	d.fixed("Rule", fmt.Sprintf("Registered, last seen more than %v days before the last pull", info["days"]))
	d.section("Devices to soft remove", "Hostname", "User", "OS", "OS version", "App profile", "Client Connector version", "Last seen (UTC)", "Days since seen", "Note", "UDID")
	for _, c := range rows {
		d.row(c.Hostname, c.User, c.OS, c.OSVersion, c.Policy, c.Version, fmtUTC(c.LastSeen), itoa(c.DaysQuiet), c.Note, c.UDID)
	}
	return d.bytes()
}

// CleanupLogCSV is the record of one soft-remove run. It reports false when there is no run at that time.
func (t *Tracker) CleanupLogCSV(at int64) ([]byte, bool) {
	r, ok := t.RemovalLog(at)
	if !ok {
		return nil, false
	}
	d := newTitledCSV("ZTP Client Connector Command Center: Soft remove log", nil, nil)
	d.fixed("Run at (UTC)", fmtUTC(&r.At))
	d.fixed("Requested", itoa(r.Requested))
	d.fixed("Removed (reported by the API)", itoa(r.Removed))
	if r.Demo {
		d.fixed("Demo", "Demo mode: nothing was sent to a tenant")
	}
	for _, e := range r.Errors {
		d.row("Error", e)
	}
	d.section("Devices selected in this run", "Hostname", "User", "OS", "App profile", "Client Connector version", "Last seen (UTC)", "Days since seen", "UDID")
	for _, c := range r.Devices {
		d.row(c.Hostname, c.User, c.OS, c.Policy, c.Version, fmtUTC(c.LastSeen), itoa(c.DaysQuiet), c.UDID)
	}
	return d.bytes(), true
}
