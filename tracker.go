package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var statusLabels = map[string]string{
	"on_target": "Updated", "pending": "Updating (grace period)", "laggard_online": "Behind – online",
	"laggard_offline": "Behind – offline", "no_target": "Not tracked",
}
var statusKeys = []string{"on_target", "pending", "laggard_online", "laggard_offline", "no_target"}

// Tracker ties the stores, the API client and the reports together. One Tracker owns one data folder.
type Tracker struct {
	ctx      context.Context // ends when the program is shutting down; background pulls stop with it
	seeding  bool
	demo     bool
	dataDir  string
	cfg      *ConfigStore
	store    *Store
	demoSrc  *DemoSource
	pullMu   sync.Mutex
	removeMu sync.Mutex
	pulling  atomic.Bool
	progMu   sync.Mutex
	progress PullProgress
	nextPull atomic.Int64
	wake     chan struct{}
	extras   *enrichStore

	// The annotated estate is the same for every report until a pull, a target or a counting
	// rule changes, so it is worked out once and reused. estMu also makes concurrent requests
	// wait for one computation instead of each starting their own.
	// The API client is kept between pulls so its sign-in is reused until it expires.
	clientMu  sync.Mutex
	client    *OneAPIClient
	clientFor Config // the connection settings the client was built from

	estMu   sync.Mutex
	estKey  string
	estAll  []AnnotatedDevice
	estRaw  int
	estSnap *Snapshot
}

// profileRefreshGap is how often app profiles are read again. They change rarely, and reading
// them on every pull would use up the API's hourly call allowance on large tenants.
const profileRefreshGap = 12 * 3600

// NewTracker opens the data folder (or builds the synthetic tenant in demo mode).
// ctx should end when the program shuts down.
func NewTracker(ctx context.Context, dataDir string, demo bool) (*Tracker, error) {
	st, err := NewStore(dataDir, !demo)
	if err != nil {
		return nil, err
	}
	t := &Tracker{ctx: ctx, demo: demo, dataDir: dataDir, store: st, wake: make(chan struct{}, 1),
		cfg: NewConfigStore(filepath.Join(dataDir, "config.json"), !demo), extras: newEnrichStore(dataDir, !demo)}
	if demo {
		t.demoSrc = NewDemoSource(2400, 11)
		t.seedDemo()
		return t, nil
	}
	// With the password in the environment the program unlocks itself, for unattended pulls.
	if pw := os.Getenv(passwordEnv); pw != "" && t.cfg.vault.Exists() {
		if err := t.cfg.vault.Unlock(pw); err != nil {
			log.Printf("%s did not unlock the saved client secret: %v", passwordEnv, err)
		} else if err := t.cfg.Protect(); err != nil {
			log.Printf("config: %v", err)
		}
	}
	return t, nil
}

// PullProgress is what the UI shows while a pull runs. The API reports no total, so Expected is
// the previous pull's record count (0 on the first pull, when the bar can only show a running count).
type PullProgress struct {
	Phase     string `json:"phase"` // auth, fetch, process
	Message   string `json:"message"`
	Fetched   int    `json:"fetched"`
	Pages     int    `json:"pages"`
	Expected  int    `json:"expected"`
	StartedAt int64  `json:"started_at"`
}

func (t *Tracker) setProgress(f func(p *PullProgress)) {
	t.progMu.Lock()
	f(&t.progress)
	t.progMu.Unlock()
}
func (t *Tracker) getProgress() PullProgress {
	t.progMu.Lock()
	defer t.progMu.Unlock()
	return t.progress
}

// apiClient returns a client for cfg. While the settings are unchanged it hands back the same
// client, so a pull every 15 minutes signs in once an hour, not four times.
func (t *Tracker) apiClient(cfg Config) (*OneAPIClient, error) {
	t.clientMu.Lock()
	defer t.clientMu.Unlock()
	// Only the connection settings matter: saving a schedule or a counting rule keeps the sign-in.
	conn := Config{VanityDomain: cfg.VanityDomain, ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret, Cloud: cfg.Cloud,
		TokenURL: cfg.TokenURL, APIBase: cfg.APIBase, CABundle: cfg.CABundle, PageSize: cfg.PageSize}
	if t.client != nil && t.clientFor == conn {
		return t.client, nil
	}
	c, err := NewOneAPIClient(cfg)
	if err != nil {
		return nil, err
	}
	t.client, t.clientFor = c, conn
	return c, nil
}

// waitIdle returns once no pull or soft remove is running. Call it after cancelling the
// context, so the program does not exit in the middle of saving.
func (t *Tracker) waitIdle() {
	t.pullMu.Lock()
	t.removeMu.Lock()
	t.removeMu.Unlock() //nolint:staticcheck // taking both locks is the point
	t.pullMu.Unlock()
}

// Wake makes the scheduler re-read the settings now instead of at its next tick.
func (t *Tracker) Wake() {
	select {
	case t.wake <- struct{}{}:
	default:
	}
}

func (t *Tracker) seedDemo() {
	t.seeding = true
	defer func() { t.seeding = false }()
	src := t.demoSrc
	stale := t.cfg.Effective().StaleDays
	end := nowTS()
	for ts := src.historyStart; ts < end-3600; ts += 6 * 3600 {
		t.store.Ingest(src.Fetch(ts), ts, stale, "demo", 1200)
	}
	t.store.SaveCampaign(Campaign{Name: "Q4 ZCC upgrade (demo)", StartedAt: src.campaignStart,
		Targets: demoTargets, MatchMode: "at_or_above", Notes: "Synthetic data generated by --demo."})
	t.Pull(t.ctx)
	at := nowTS()
	t.pullExtras(t.ctx, nil, src.Fetch(at), at)
}

// Pull downloads the device list and saves a snapshot. Only one pull runs at a time.
func (t *Tracker) Pull(ctx context.Context) IngestResult {
	if !t.pullMu.TryLock() {
		return IngestResult{OK: false, Error: "A pull is already running."}
	}
	defer t.pullMu.Unlock()
	t.pulling.Store(true)
	expected := 0
	if l := t.store.LastSnapshot(true); l != nil {
		expected = l.TotalRaw
	}
	t.setProgress(func(p *PullProgress) {
		*p = PullProgress{Phase: "auth", Message: "Signing in to OneAPI", Expected: expected, StartedAt: nowTS()}
	})
	defer func() { t.pulling.Store(false); t.setProgress(func(p *PullProgress) { *p = PullProgress{} }) }()
	t0 := time.Now()
	asOf := nowTS()
	cfg := t.cfg.Effective()
	source := "oneapi"
	var raw []map[string]any
	var err error
	var client *OneAPIClient
	if t.demo {
		source = "demo"
		raw = t.demoSrc.Fetch(asOf)
		if !t.seeding { // pace the demo like a real paged pull so the progress bar can be seen
			for n := 500; ; n += 500 {
				if n > len(raw) {
					n = len(raw)
				}
				page := (n + 499) / 500
				t.setProgress(func(p *PullProgress) {
					p.Phase, p.Fetched, p.Pages, p.Message = "fetch", n, page, "Downloading devices"
				})
				if sleepCtx(ctx, 250*time.Millisecond) != nil || n == len(raw) {
					break
				}
			}
		}
	} else if t.cfg.Locked() {
		err = &APIError{msg: errVaultLocked.Error() + " For unattended pulls, set " + passwordEnv + "."}
	} else if !cfg.Configured() {
		err = &APIError{msg: "API credentials are not configured. Open Settings."}
	} else {
		if client, err = t.apiClient(cfg); err == nil {
			raw, err = client.FetchDevices(ctx, 0, 2000, func(n, page int) {
				t.setProgress(func(p *PullProgress) {
					p.Phase, p.Fetched, p.Pages, p.Message = "fetch", n, page, "Downloading devices"
				})
			})
		}
	}
	dur := time.Since(t0).Milliseconds()
	if err != nil {
		log.Printf("Pull failed: %v", err)
		t.store.RecordFailure(asOf, err.Error(), source, dur)
		return IngestResult{OK: false, Error: err.Error()}
	}
	t.setProgress(func(p *PullProgress) {
		p.Phase, p.Fetched, p.Message = "process", len(raw), "Merging duplicates and saving"
	})
	res := t.store.Ingest(raw, asOf, cfg.StaleDays, source, dur)
	if !t.seeding {
		t.setProgress(func(p *PullProgress) {
			p.Phase, p.Message = "extras", "Reading app profiles and service status"
		})
		t.pullExtras(ctx, client, raw, asOf)
	}
	log.Printf("Pull ok: %d devices, %d active, %d version changes", res.Total, res.Active, res.VersionChanges)
	return res
}

// pullExtras reads app profiles, service status and disable reasons. Failures are recorded, never fatal.
// The two CSV downloads are rate limited by Zscaler (3 a day), so they run at most every 12 hours.
func (t *Tracker) pullExtras(ctx context.Context, c *OneAPIClient, raw []map[string]any, asOf int64) {
	if t.demo {
		d := demoEnrichment(raw, asOf)
		t.extras.update(func(e *Enrichment) {
			calls, req, rem := e.Calls, e.Requested, e.Removals
			*e = d
			e.Calls, e.Requested, e.Removals = calls, req, rem
		})
		return
	}
	if c == nil {
		return
	}
	if cur := t.extras.get(); cur.ProfilesAt == 0 || cur.ProfilesErr != "" || asOf-cur.ProfilesAt >= profileRefreshGap {
		p, err := c.FetchAppProfiles(ctx)
		if err == nil && len(p) == 0 {
			err = &APIError{msg: "The app profiles call returned no app profiles."}
		}
		if err != nil {
			log.Printf("App profiles not read: %v", err)
		}
		t.extras.update(func(e *Enrichment) {
			e.At = asOf
			if err != nil {
				e.ProfilesErr = err.Error()
				return
			}
			e.Profiles, e.ProfilesAt, e.ProfilesErr = p, asOf, ""
		})
	}
	// The two exports are best effort: a failure is recorded for the tab that shows it.
	_ = t.refreshServiceStatus(ctx, c, asOf, true)
	_ = t.refreshDisables(ctx, c, asOf, true)
}

func (t *Tracker) refreshServiceStatus(ctx context.Context, c *OneAPIClient, asOf int64, auto bool) error {
	if !t.extras.takeDownload("service_status", asOf, auto) {
		return &APIError{msg: "Service status was downloaded recently. Zscaler allows 3 downloads a day."}
	}
	m, n, cols, err := c.FetchServiceStatus(ctx)
	if err != nil {
		log.Printf("Service status not read: %v", err)
	}
	t.extras.update(func(e *Enrichment) {
		e.ServicesCols = cols
		if err != nil {
			e.ServicesErr = err.Error()
			return
		}
		e.Services, e.ServicesRows, e.ServicesAt, e.ServicesErr = m, n, asOf, ""
	})
	return err
}

func (t *Tracker) refreshDisables(ctx context.Context, c *OneAPIClient, asOf int64, auto bool) error {
	if !t.extras.takeDownload("disable_reasons", asOf, auto) {
		return &APIError{msg: "Disable reasons were downloaded recently. Zscaler allows 3 downloads a day."}
	}
	from := asOf - disableWindowDays*86400
	ev, cols, err := c.FetchDisableReasons(ctx, from, asOf)
	if err != nil {
		log.Printf("Disable reasons not read: %v", err)
	}
	t.extras.update(func(e *Enrichment) {
		e.DisablesCols, e.DisablesRows = cols, len(ev)
		if err != nil {
			e.DisablesErr = err.Error()
			return
		}
		e.Disables = mergeDisables(e.Disables, ev, asOf)
		e.DisablesAt, e.DisablesErr = asOf, ""
		if e.DisablesFrom == 0 || from < e.DisablesFrom {
			e.DisablesFrom = from
		}
	})
	return err
}

// RefreshDownloads is the manual "refresh now" for the two rate-limited CSV downloads.
func (t *Tracker) RefreshDownloads(ctx context.Context, which string) map[string]any {
	asOf := nowTS()
	if t.demo {
		return map[string]any{"ok": true, "demo": true}
	}
	cfg := t.cfg.Effective()
	if t.cfg.Locked() {
		return map[string]any{"ok": false, "error": errVaultLocked.Error()}
	}
	if !cfg.Configured() {
		return map[string]any{"ok": false, "error": "API credentials are not configured. Open Settings."}
	}
	c, err := t.apiClient(cfg)
	if err == nil {
		if which == "service_status" {
			err = t.refreshServiceStatus(ctx, c, asOf, false)
		} else {
			err = t.refreshDisables(ctx, c, asOf, false)
		}
	}
	if err != nil {
		return map[string]any{"ok": false, "error": err.Error()}
	}
	return map[string]any{"ok": true}
}

// PullAsync starts a pull in the background and returns at once.
func (t *Tracker) PullAsync() map[string]any {
	if t.pulling.Load() {
		return map[string]any{"ok": false, "error": "A pull is already running."}
	}
	go t.Pull(t.ctx)
	return map[string]any{"ok": true, "started": true}
}

// SchedulerLoop runs scheduled pulls until ctx ends.
func (t *Tracker) SchedulerLoop(ctx context.Context) {
	for ctx.Err() == nil {
		cfg := t.cfg.Effective()
		iv := cfg.IntervalMinutes
		if iv <= 0 || (!t.demo && !cfg.Configured()) {
			t.nextPull.Store(0)
			t.sleep(ctx, 60*time.Second)
			continue
		}
		var lastT int64
		if l := t.store.LastSnapshot(false); l != nil {
			lastT = l.TakenAt
		}
		due := lastT + int64(iv)*60
		t.nextPull.Store(due)
		wait := due - nowTS()
		if wait <= 0 {
			t.Pull(ctx)
			continue
		}
		t.sleep(ctx, time.Duration(min(wait, 60))*time.Second)
	}
}

func (t *Tracker) sleep(ctx context.Context, d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-t.wake:
	case <-timer.C:
	}
}

// ---------------------------------------------------------------- analysis

// campaign returns the active campaign (the targets in force), or nil when none has been set.
func (t *Tracker) campaign() *Campaign {
	camps := t.store.Campaigns()
	for i := range camps {
		if !camps[i].Archived {
			return &camps[i]
		}
	}
	if len(camps) > 0 {
		return &camps[0]
	}
	return nil
}

// AnnotatedDevice is one physical device with everything the reports need worked out:
// OS support, update status, advisories and what was merged into it.
type AnnotatedDevice struct {
	Device
	OSInfo
	Status                string   `json:"status"`
	Target                *string  `json:"target"`
	UpdatedDuringCampaign bool     `json:"updated_during_campaign"`
	Advisories            []string `json:"zcc_advisories"`
	Merged                int      `json:"merged_records"`
	Users                 []string `json:"users"`
	OtherUDIDs            []string `json:"other_udids"`
	EstateState           string   `json:"estate_state"` // active, stale, not_registered
}

// Excluded counts the physical devices left out of every percentage, by reason.
type Excluded struct {
	Stale          int `json:"stale"`
	RemovalPending int `json:"removal_pending"`
	Unregistered   int `json:"unregistered"`
	Quarantined    int `json:"quarantined"`
	Removed        int `json:"removed"`
	Other          int `json:"other"`
}

// Total is the number of devices left out.
func (e Excluded) Total() int {
	return e.Stale + e.RemovalPending + e.Unregistered + e.Quarantined + e.Removed + e.Other
}

func (t *Tracker) deviceStatus(d *Device, c *Campaign, now int64, grace float64) string {
	if c == nil {
		return "no_target"
	}
	tgt, ok := c.Targets[d.OS]
	if !ok || tgt == "" {
		return "no_target"
	}
	if meets(d.AgentVersion, tgt, c.MatchMode) {
		return "on_target"
	}
	if float64(now-c.SetAt(d.OS)) < grace*86400 {
		return "pending"
	}
	if d.LastSeen != nil && now-*d.LastSeen > onlineDays*86400 {
		return "laggard_offline"
	}
	return "laggard_online"
}

// estateKey names everything the annotated estate depends on.
func estateKey(snap *Snapshot, cfg Config, c *Campaign) string {
	var b strings.Builder
	if snap != nil {
		fmt.Fprintf(&b, "%d", snap.ID)
	}
	fmt.Fprintf(&b, "|%d|%g", cfg.StaleDays, cfg.GraceDays)
	if c != nil {
		fmt.Fprintf(&b, "|%d|%s|%d", c.ID, c.MatchMode, c.StartedAt)
		for _, o := range osOrder {
			fmt.Fprintf(&b, "|%s@%d", c.Targets[o], c.TargetSetAt[o])
		}
	}
	return b.String()
}

// estate returns every physical device (deduped) from the latest pull, fully annotated,
// plus the number of raw records and the snapshot they came from. The slice is shared
// between callers: read it, copy what you keep, never change it.
func (t *Tracker) estate(c *Campaign) ([]AnnotatedDevice, int, *Snapshot) {
	cfg := t.cfg.Effective()
	t.estMu.Lock()
	defer t.estMu.Unlock()
	if key := estateKey(t.store.LastSnapshot(true), cfg, c); t.estAll != nil && key == t.estKey {
		return t.estAll, t.estRaw, t.estSnap
	}
	rows, snap := t.store.CurrentDevices()
	asOf := nowTS()
	if snap != nil {
		asOf = snap.TakenAt
	}
	now := time.Unix(asOf, 0)
	reps, info := Dedupe(rows)
	osCache := map[string]OSInfo{}
	out := make([]AnnotatedDevice, 0, len(reps))
	for i := range reps {
		d := reps[i]
		key := d.OS + "\x00" + d.OSVersion
		oi, ok := osCache[key]
		if !ok {
			oi = ParseOS(d.OS, d.OSVersion, now)
			osCache[key] = oi
		}
		di := info[d.UDID]
		a := AnnotatedDevice{Device: d, OSInfo: oi, Advisories: ZCCAdvisoriesFor(d.OS, d.AgentVersion),
			Merged: di.Merged, Users: di.Users, OtherUDIDs: di.OtherUDIDs}
		if a.Advisories == nil {
			a.Advisories = []string{}
		}
		if a.Users == nil {
			a.Users = []string{}
		}
		if a.OtherUDIDs == nil {
			a.OtherUDIDs = []string{}
		}
		switch {
		case !isRegistered(d.RegState):
			a.EstateState = "not_registered"
		case d.LastSeen != nil && asOf-*d.LastSeen > int64(cfg.StaleDays)*86400:
			a.EstateState = "stale"
		default:
			a.EstateState = "active"
		}
		a.Status = t.deviceStatus(&d, c, asOf, cfg.GraceDays)
		if c != nil {
			if tg, ok := c.Targets[d.OS]; ok {
				a.Target = strp(tg)
			}
			a.UpdatedDuringCampaign = d.VersionChangedAt != nil && *d.VersionChangedAt >= c.SetAt(d.OS) && a.Status == "on_target"
		}
		out = append(out, a)
	}
	t.estKey, t.estAll, t.estRaw, t.estSnap = estateKey(snap, cfg, c), out, len(rows), snap
	return out, len(rows), snap
}

// Annotated returns the active physical devices, plus counts of the ones left out.
func (t *Tracker) Annotated(c *Campaign, osF, policyF string) ([]AnnotatedDevice, Excluded, *Snapshot) {
	all, _, snap := t.estate(c)
	var ex Excluded
	out := make([]AnnotatedDevice, 0, len(all))
	for _, a := range all {
		if osF != "" && a.OS != osF {
			continue
		}
		if policyF != "" && a.Policy != policyF {
			continue
		}
		switch a.EstateState {
		case "not_registered":
			switch strings.ToLower(strings.TrimSpace(a.RegState)) {
			case "removal pending", "remove pending": // the API says "Remove pending"; the portal, "Removal Pending"
				ex.RemovalPending++
			case "unregistered":
				ex.Unregistered++
			case "quarantined":
				ex.Quarantined++
			case "removed":
				ex.Removed++
			default:
				ex.Other++
			}
			continue
		case "stale":
			ex.Stale++
			continue
		}
		out = append(out, a)
	}
	return out, ex, snap
}

func allOS() []string { return append(append([]string{}, osOrder...), "Other") }

// Summary builds the Overview numbers: totals by status, by OS and by app profile.
func (t *Tracker) Summary(osF, policyF string) map[string]any {
	c := t.campaign()
	devs, ex, snap := t.Annotated(c, osF, policyF)
	cfg := t.cfg.Effective()
	k := map[string]int{}
	for _, s := range statusKeys {
		k[s] = 0
	}
	for _, d := range devs {
		k[d.Status]++
	}
	tracked := len(devs) - k["no_target"]
	byOS := []map[string]any{}
	for _, o := range allOS() {
		vc := map[string]int{}
		var on, pend, lag, n int
		for _, d := range devs {
			if d.OS != o {
				continue
			}
			n++
			vc[d.AgentVersion]++
			switch {
			case d.Status == "on_target":
				on++
			case d.Status == "pending":
				pend++
			case strings.HasPrefix(d.Status, "laggard"):
				lag++
			}
		}
		if n == 0 {
			continue
		}
		top, topN := "", -1
		for v, cnt := range vc {
			if cnt > topN || (cnt == topN && v > top) {
				top, topN = v, cnt
			}
		}
		var tgt *string
		var pct *float64
		if c != nil {
			if tg, ok := c.Targets[o]; ok {
				tgt = strp(tg)
				pct = f64p(round1(100 * float64(on) / float64(n)))
			}
		}
		byOS = append(byOS, map[string]any{"os": o, "target": tgt, "active": n, "on_target": on, "pct": pct,
			"pending": pend, "laggards": lag, "top_version": top, "versions": len(vc)})
	}
	pols := map[string]map[string]int{}
	for _, d := range devs {
		p := pols[d.Policy]
		if p == nil {
			p = map[string]int{}
			pols[d.Policy] = p
		}
		p[d.Status]++
	}
	byPolicy := []map[string]any{}
	for name, v := range pols {
		row := map[string]any{"policy": name}
		total := 0
		for _, s := range statusKeys {
			row[s] = v[s]
			total += v[s]
		}
		row["active"] = total
		byPolicy = append(byPolicy, row)
	}
	sort.SliceStable(byPolicy, func(i, j int) bool {
		ai, aj := byPolicy[i]["active"].(int), byPolicy[j]["active"].(int)
		if ai != aj {
			return ai > aj
		}
		return byPolicy[i]["policy"].(string) < byPolicy[j]["policy"].(string)
	})
	var hours []float64
	for _, d := range devs {
		if d.UpdatedDuringCampaign {
			hours = append(hours, float64(*d.VersionChangedAt-c.SetAt(d.OS))/3600)
		}
	}
	var median *float64
	if len(hours) > 0 {
		sort.Float64s(hours)
		m := hours[len(hours)/2]
		if len(hours)%2 == 0 {
			m = (hours[len(hours)/2-1] + hours[len(hours)/2]) / 2
		}
		median = f64p(round1(m))
	}
	var pct, day *float64
	if tracked > 0 {
		pct = f64p(round1(100 * float64(k["on_target"]) / float64(tracked)))
	}
	var asOf *int64
	if snap != nil {
		asOf = i64p(snap.TakenAt)
		if c != nil {
			day = f64p(round1(float64(snap.TakenAt-c.StartedAt) / 86400))
		}
	}
	kpi := map[string]any{"active": len(devs), "tracked": tracked, "pct": pct,
		"laggards": k["laggard_online"] + k["laggard_offline"], "excluded": ex, "excluded_total": ex.Total(),
		"median_hours_to_update": median, "updated_during_campaign": len(hours)}
	for s, n := range k {
		kpi[s] = n
	}
	return map[string]any{"campaign": c, "as_of": asOf, "day_of_rollout": day, "kpi": kpi,
		"by_os": byOS, "by_policy": byPolicy, "stale_days": cfg.StaleDays, "grace_days": cfg.GraceDays}
}

type trendPoint struct {
	T     int64   `json:"t"`
	On    int     `json:"on"`
	Total int     `json:"total"`
	Pct   float64 `json:"pct"`
}

// Trend builds the progress-over-time series from the saved snapshots.
func (t *Tracker) Trend(osF, policyF string) map[string]any {
	c := t.campaign()
	if c == nil {
		return map[string]any{"campaign": nil, "series": []any{}}
	}
	cfg := t.cfg.Effective()
	stale, grace := cfg.StaleDays, cfg.GraceDays
	snaps := downsample(t.store.SnapshotsSince(c.StartedAt-2*86400), 400)
	var oses []string
	for _, o := range osOrder {
		if _, ok := c.Targets[o]; ok && (osF == "" || o == osF) {
			oses = append(oses, o)
		}
	}
	type vk struct{ v, o string }
	cache := map[vk]bool{}
	series := map[string][]trendPoint{}
	statusSeries := []statusPoint{}
	for _, s := range snaps {
		on, tot := map[string]int{}, map[string]int{}
		sp := statusPoint{T: s.TakenAt}
		for _, r := range s.Counts {
			tg, ok := c.Targets[r.OS]
			if !ok || (osF != "" && r.OS != osF) {
				continue
			}
			if policyF != "" && r.Policy != policyF {
				continue
			}
			if !isRegistered(r.Reg) || (r.Bucket != bucketUnknown && r.Bucket > stale) {
				continue
			}
			tot[r.OS] += r.N
			key := vk{r.Version, r.OS}
			m, hit := cache[key]
			if !hit {
				m = meets(r.Version, tg, c.MatchMode)
				cache[key] = m
			}
			sp.Total += r.N
			switch {
			case m:
				on[r.OS] += r.N
				sp.On += r.N
			case float64(s.TakenAt-c.SetAt(r.OS)) < grace*86400:
				sp.Pending += r.N
			default:
				sp.Laggard += r.N
			}
		}
		if sp.Total > 0 {
			statusSeries = append(statusSeries, sp)
		}
		ta, oa := 0, 0
		for _, o := range oses {
			if tot[o] > 0 {
				series[o] = append(series[o], trendPoint{s.TakenAt, on[o], tot[o], round2(100 * float64(on[o]) / float64(tot[o]))})
			}
			ta += tot[o]
			oa += on[o]
		}
		if ta > 0 {
			series["All"] = append(series["All"], trendPoint{s.TakenAt, oa, ta, round2(100 * float64(oa) / float64(ta))})
		}
	}
	out := []map[string]any{}
	for _, o := range append(oses, "All") {
		if len(series[o]) > 0 {
			out = append(out, map[string]any{"os": o, "points": series[o]})
		}
	}
	return map[string]any{"campaign": c, "series": out, "status_series": statusSeries}
}

type statusPoint struct {
	T       int64 `json:"t"`
	On      int   `json:"on_target"`
	Pending int   `json:"pending"`
	Laggard int   `json:"laggard"`
	Total   int   `json:"total"`
}

func downsample(snaps []*Snapshot, max int) []*Snapshot {
	if len(snaps) <= max {
		return snaps
	}
	idx := map[int]bool{len(snaps) - 1: true}
	step := float64(len(snaps)) / float64(max)
	for i := 0; i < max; i++ {
		idx[int(float64(i)*step)] = true
	}
	keep := make([]*Snapshot, 0, max+1)
	for i, sn := range snaps {
		if idx[i] {
			keep = append(keep, sn)
		}
	}
	return keep
}

// versionPoint is the version mix of one OS at one pull.
type versionPoint struct {
	T      int64          `json:"t"`
	Total  int            `json:"total"`
	Counts map[string]int `json:"counts"`
}

// VersionTrend gives the version mix of one OS's active devices at every pull.
func (t *Tracker) VersionTrend(osF, policyF string) map[string]any {
	c := t.campaign()
	osName := osF
	if osName == "" {
		osName = "Windows"
		if c != nil {
			for _, o := range osOrder {
				if _, ok := c.Targets[o]; ok {
					osName = o
					break
				}
			}
		}
	}
	since := nowTS() - 30*86400
	if c != nil {
		since = c.StartedAt - 2*86400
	}
	stale := t.cfg.Effective().StaleDays
	snaps := downsample(t.store.SnapshotsSince(since), 300)
	pts := make([]versionPoint, 0, len(snaps))
	for _, s := range snaps {
		p := versionPoint{T: s.TakenAt, Counts: map[string]int{}}
		for _, r := range s.Counts {
			if r.OS != osName || (policyF != "" && r.Policy != policyF) || !isRegistered(r.Reg) ||
				(r.Bucket != bucketUnknown && r.Bucket > stale) {
				continue
			}
			p.Counts[r.Version] += r.N
			p.Total += r.N
		}
		if p.Total > 0 {
			pts = append(pts, p)
		}
	}
	var target *string
	if c != nil {
		if tg, ok := c.Targets[osName]; ok {
			target = strp(tg)
		}
	}
	// keep the 5 versions most common across the window; fold the rest into Other
	sum := map[string]int{}
	for _, p := range pts {
		for v, n := range p.Counts {
			sum[v] += n
		}
	}
	keys := make([]string, 0, len(sum))
	for v := range sum {
		keys = append(keys, v)
	}
	sort.Slice(keys, func(i, j int) bool { // ties by name, so the same five are kept on every call
		if sum[keys[i]] != sum[keys[j]] {
			return sum[keys[i]] > sum[keys[j]]
		}
		return keys[i] > keys[j]
	})
	keep := map[string]bool{}
	for i, v := range keys {
		if i < 5 {
			keep[v] = true
		}
	}
	other := false
	for i := range pts {
		folded := map[string]int{}
		for v, n := range pts[i].Counts {
			if keep[v] {
				folded[v] += n
			} else {
				folded["Other"] += n
				other = true
			}
		}
		pts[i].Counts = folded
	}
	kept := []string{}
	for v := range keep {
		kept = append(kept, v)
	}
	sortVersionsDesc(kept)
	vers := []distVersion{}
	for _, v := range kept {
		vers = append(vers, distVersion{Version: v, OnTarget: target != nil && meets(v, *target, c.MatchMode)})
	}
	if other {
		vers = append(vers, distVersion{Version: "Other", Folded: true})
	}
	return map[string]any{"campaign": c, "os": osName, "target": target, "versions": vers, "points": pts}
}

type attentionGroup struct {
	Kind        string        `json:"kind"`
	Policy      string        `json:"policy"`
	OS          string        `json:"os"`
	N           int           `json:"n"`
	TopVersions []distVersion `json:"top_versions"`
	OldestSeen  *int64        `json:"oldest_seen"`
	NewestSeen  *int64        `json:"newest_seen"`
}

var attentionRank = map[string]int{"laggard_online": 0, "laggard_offline": 1, "unknown_version": 2, "no_target": 3}

// Attention groups the devices that need action by kind, app profile and OS.
func (t *Tracker) Attention(osF, policyF string) map[string]any {
	c := t.campaign()
	devs, _, _ := t.Annotated(c, osF, policyF)
	type key struct{ kind, policy, os string }
	groups := map[key]*attentionGroup{}
	vers := map[key]map[string]int{}
	totals := map[string]int{"laggard_online": 0, "laggard_offline": 0, "unknown_version": 0, "no_target": 0}
	for _, d := range devs {
		kind := ""
		switch {
		case d.AgentVersion == "Unknown":
			kind = "unknown_version"
		case d.Status == "laggard_online", d.Status == "laggard_offline", d.Status == "no_target":
			kind = d.Status
		default:
			continue
		}
		totals[kind]++
		k := key{kind, d.Policy, d.OS}
		g := groups[k]
		if g == nil {
			g = &attentionGroup{Kind: kind, Policy: d.Policy, OS: d.OS}
			groups[k] = g
			vers[k] = map[string]int{}
		}
		g.N++
		vers[k][d.AgentVersion]++
		if d.LastSeen != nil {
			if g.OldestSeen == nil || *d.LastSeen < *g.OldestSeen {
				g.OldestSeen = i64p(*d.LastSeen)
			}
			if g.NewestSeen == nil || *d.LastSeen > *g.NewestSeen {
				g.NewestSeen = i64p(*d.LastSeen)
			}
		}
	}
	out := make([]*attentionGroup, 0, len(groups))
	for k, g := range groups {
		vs := make([]string, 0, len(vers[k]))
		for v := range vers[k] {
			vs = append(vs, v)
		}
		sort.Slice(vs, func(i, j int) bool {
			if vers[k][vs[i]] != vers[k][vs[j]] {
				return vers[k][vs[i]] > vers[k][vs[j]]
			}
			return vs[i] > vs[j]
		})
		for i, v := range vs {
			if i == 3 {
				break
			}
			g.TopVersions = append(g.TopVersions, distVersion{Version: v, N: vers[k][v]})
		}
		out = append(out, g)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if attentionRank[out[i].Kind] != attentionRank[out[j].Kind] {
			return attentionRank[out[i].Kind] < attentionRank[out[j].Kind]
		}
		if out[i].N != out[j].N {
			return out[i].N > out[j].N
		}
		return out[i].Policy+out[i].OS < out[j].Policy+out[j].OS
	})
	return map[string]any{"campaign": c, "groups": out, "totals": totals}
}

type distVersion struct {
	Version  string `json:"version"`
	N        int    `json:"n"`
	OnTarget bool   `json:"on_target"`
	Folded   bool   `json:"folded,omitempty"`
}

// Distribution gives the version mix per OS for the bar chart, with older versions folded together.
func (t *Tracker) Distribution(policyF string) map[string]any {
	c := t.campaign()
	devs, _, _ := t.Annotated(c, "", policyF)
	out := []map[string]any{}
	for _, o := range allOS() {
		vc := map[string]int{}
		n := 0
		for _, d := range devs {
			if d.OS == o {
				vc[d.AgentVersion]++
				n++
			}
		}
		if n == 0 {
			continue
		}
		keys := make([]string, 0, len(vc))
		for v := range vc {
			keys = append(keys, v)
		}
		sortVersionsDesc(keys)
		var tgt *string
		if c != nil {
			if tg, ok := c.Targets[o]; ok {
				tgt = strp(tg)
			}
		}
		var on, below []distVersion
		for _, v := range keys {
			dv := distVersion{Version: v, N: vc[v], OnTarget: tgt != nil && meets(v, *tgt, c.MatchMode)}
			if dv.OnTarget {
				on = append(on, dv)
			} else {
				below = append(below, dv)
			}
		}
		if len(below) > 5 {
			rest := below[4:]
			sum := 0
			for _, r := range rest {
				sum += r.N
			}
			below = append(below[:4:4], distVersion{Version: fmt.Sprintf("Older (%d versions)", len(rest)), N: sum, Folded: true})
		}
		vers := append(append([]distVersion{}, on...), below...)
		out = append(out, map[string]any{"os": o, "target": tgt, "total": n, "versions": vers})
	}
	return map[string]any{"campaign": c, "by_os": out}
}

// DeviceList returns the active devices that match the status and search filters, sorted.
// q: os, policy, status, q (search), sort, dir.
func (t *Tracker) DeviceList(q map[string]string) ([]AnnotatedDevice, *Campaign, *Snapshot) {
	c := t.campaign()
	devs, _, snap := t.Annotated(c, q["os"], q["policy"])
	st := q["status"]
	term := strings.ToLower(strings.TrimSpace(q["q"]))
	filtered := devs[:0]
	for _, d := range devs {
		if st == "laggard" && !strings.HasPrefix(d.Status, "laggard") {
			continue
		}
		if st != "" && st != "laggard" && d.Status != st {
			continue
		}
		if term != "" && !(strings.Contains(strings.ToLower(d.Hostname), term) || strings.Contains(strings.ToLower(d.User), term) ||
			strings.Contains(strings.ToLower(d.AgentVersion), term) || strings.Contains(strings.ToLower(d.UDID), term)) {
			continue
		}
		filtered = append(filtered, d)
	}
	sortDevices(filtered, q["sort"], q["dir"] != "asc")
	return filtered, c, snap
}
