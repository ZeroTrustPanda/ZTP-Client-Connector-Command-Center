package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// How long history is kept. Recent pulls keep full detail; older ones are thinned to the last
// successful pull of each day, which is all the trend charts can show at that range.
const (
	fullDetailDays     = 35  // every pull is kept this long
	historyKeepDays    = 400 // snapshots and version changes older than this are dropped
	goneDeviceKeepDays = 90  // a device missing from every pull for this long is forgotten
)

// Store keeps everything in memory and persists to JSON files in the data folder:
//
//	snapshots.jsonl        one line per pull (with compact per-group counts)
//	devices.json           latest state of every device
//	campaigns.json         rollout campaigns
//	version_changes.jsonl  audit trail of version changes seen between pulls
//
// Demo mode keeps everything in memory only.
type Store struct {
	mu        sync.RWMutex
	dir       string
	persist   bool
	snaps     []*Snapshot
	devices   map[string]*Device
	campaigns []*Campaign
	changes   map[string][]VersionChange
	nextSnap  int64
	nextCamp  int64
}

// IngestResult is the outcome of one pull, as returned to the UI and printed by --pull-once.
type IngestResult struct {
	OK             bool   `json:"ok"`
	SnapshotID     int64  `json:"snapshot_id,omitempty"`
	Total          int    `json:"total,omitempty"`
	Physical       int    `json:"physical,omitempty"`
	Active         int    `json:"active,omitempty"`
	VersionChanges int    `json:"version_changes,omitempty"`
	Error          string `json:"error,omitempty"`
}

// NewStore opens the data folder and loads what earlier runs saved. A file that cannot be
// read is set aside with a ".corrupt" name and logged, never silently overwritten.
func NewStore(dir string, persist bool) (*Store, error) {
	s := &Store{dir: dir, persist: persist, devices: map[string]*Device{}, changes: map[string][]VersionChange{}, nextSnap: 1, nextCamp: 1}
	if !persist {
		return s, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	now := nowTS()
	s.loadSnapshots(now)
	s.loadJSON("devices.json", func(b []byte) error {
		var arr []*Device
		if err := json.Unmarshal(b, &arr); err != nil {
			return err
		}
		for _, d := range arr {
			if d != nil {
				s.devices[d.UDID] = d
			}
		}
		return nil
	})
	s.loadChanges(now)
	s.loadJSON("campaigns.json", func(b []byte) error { return json.Unmarshal(b, &s.campaigns) })
	for _, c := range s.campaigns {
		if c.ID >= s.nextCamp {
			s.nextCamp = c.ID + 1
		}
	}
	return s, nil
}

// loadJSON reads one whole-file JSON document, setting the file aside if it does not parse.
func (s *Store) loadJSON(name string, parse func([]byte) error) {
	path := filepath.Join(s.dir, name)
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	if err := parse(b); err != nil {
		quarantine(path, err)
	}
}

// quarantine renames an unreadable data file so the app can start clean without destroying it.
func quarantine(path string, cause error) {
	bad := fmt.Sprintf("%s.corrupt-%d", path, time.Now().Unix())
	if err := os.Rename(path, bad); err != nil {
		log.Printf("WARNING: %s is unreadable (%v) and could not be set aside: %v", path, cause, err)
		return
	}
	log.Printf("WARNING: %s was unreadable (%v). It was renamed to %s and a new file will be started.", path, cause, filepath.Base(bad))
}

// loadSnapshots reads snapshots.jsonl, thins history older than fullDetailDays to one
// snapshot a day, drops anything older than historyKeepDays, and rewrites the file if that
// removed anything.
func (s *Store) loadSnapshots(now int64) {
	path := filepath.Join(s.dir, "snapshots.jsonl")
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	interned := map[string]string{}
	intern := func(v string) string {
		if x, ok := interned[v]; ok {
			return x
		}
		interned[v] = v
		return v
	}
	var all []*Snapshot
	bad := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<28)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var sn Snapshot
		if err := json.Unmarshal(line, &sn); err != nil {
			bad++
			continue
		}
		for i := range sn.Counts { // the same few names repeat in every snapshot
			r := &sn.Counts[i]
			r.OS, r.Policy, r.Version, r.Reg = intern(r.OS), intern(r.Policy), intern(r.Version), intern(r.Reg)
		}
		all = append(all, &sn)
		if sn.ID >= s.nextSnap {
			s.nextSnap = sn.ID + 1
		}
	}
	if err := sc.Err(); err != nil {
		log.Printf("WARNING: stopped reading snapshots.jsonl early: %v", err)
	}
	if bad > 0 {
		log.Printf("Skipped %d unreadable snapshot lines", bad)
	}
	s.snaps = thinSnapshots(all, now)
	if len(s.snaps) < len(all) {
		log.Printf("History: kept %d of %d snapshots (one a day beyond %d days, none beyond %d days)", len(s.snaps), len(all), fullDetailDays, historyKeepDays)
		s.rewriteLines("snapshots.jsonl", len(s.snaps), func(i int) any { return s.snaps[i] })
	}
}

// thinSnapshots keeps every snapshot from the last fullDetailDays, the last successful
// snapshot of each earlier UTC day, and nothing older than historyKeepDays.
func thinSnapshots(all []*Snapshot, now int64) []*Snapshot {
	full, oldest := now-fullDetailDays*86400, now-historyKeepDays*86400
	lastOfDay := map[int64]int{}
	for i, sn := range all {
		if sn.OK && sn.TakenAt < full && sn.TakenAt >= oldest {
			lastOfDay[sn.TakenAt/86400] = i
		}
	}
	keep := make([]*Snapshot, 0, len(all))
	for i, sn := range all {
		if j, ok := lastOfDay[sn.TakenAt/86400]; sn.TakenAt >= full || (ok && j == i && sn.TakenAt < full) {
			keep = append(keep, sn)
		}
	}
	return keep
}

// loadChanges reads version_changes.jsonl and drops entries older than historyKeepDays.
func (s *Store) loadChanges(now int64) {
	f, err := os.Open(filepath.Join(s.dir, "version_changes.jsonl"))
	if err != nil {
		return
	}
	defer f.Close()
	var kept []VersionChange
	total := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	for sc.Scan() {
		var vc VersionChange
		if json.Unmarshal(sc.Bytes(), &vc) != nil || vc.UDID == "" {
			continue
		}
		total++
		if vc.At >= now-historyKeepDays*86400 {
			kept = append(kept, vc)
			s.changes[vc.UDID] = append(s.changes[vc.UDID], vc)
		}
	}
	if len(kept) < total {
		s.rewriteLines("version_changes.jsonl", len(kept), func(i int) any { return kept[i] })
	}
}

// rewriteLines replaces a .jsonl file with n records.
func (s *Store) rewriteLines(name string, n int, item func(int) any) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for i := range n {
		if err := enc.Encode(item(i)); err != nil {
			log.Printf("rewrite %s: %v", name, err)
			return
		}
	}
	if err := writeAtomic(filepath.Join(s.dir, name), buf.Bytes()); err != nil {
		log.Printf("rewrite %s: %v", name, err)
	}
}

// writeAtomic writes a file so a crash leaves either the old content or the new, never half.
func writeAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (s *Store) appendLine(name string, v any) {
	if !s.persist {
		return
	}
	b, err := json.Marshal(v)
	if err != nil {
		log.Printf("write %s: %v", name, err)
		return
	}
	f, err := os.OpenFile(filepath.Join(s.dir, name), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		log.Printf("write %s: %v", name, err)
		return
	}
	_, err = f.Write(append(b, '\n'))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		log.Printf("write %s: %v", name, err)
	}
}

func (s *Store) saveJSONLocked(name string, v any, indent bool) {
	if !s.persist {
		return
	}
	var b []byte
	var err error
	if indent {
		b, err = json.MarshalIndent(v, "", "  ")
	} else {
		b, err = json.Marshal(v)
	}
	if err == nil {
		err = writeAtomic(filepath.Join(s.dir, name), b)
	}
	if err != nil {
		log.Printf("save %s: %v", name, err)
	}
}

func (s *Store) saveDevicesLocked() {
	if !s.persist {
		return
	}
	arr := make([]*Device, 0, len(s.devices))
	for _, d := range s.devices {
		arr = append(arr, d)
	}
	s.saveJSONLocked("devices.json", arr, false)
}

func (s *Store) saveCampaignsLocked() { s.saveJSONLocked("campaigns.json", s.campaigns, true) }

// Ingest records one successful pull: a snapshot of counts, the latest state of every device,
// and any version changes since the previous pull.
func (s *Store) Ingest(raw []map[string]any, asOf int64, staleDays int, source string, durMs int64) IngestResult {
	devs := make([]Device, 0, len(raw))
	for _, r := range raw {
		devs = append(devs, normalize(r))
	}
	// history counts physical devices, so duplicates don't skew progress
	physical, _ := Dedupe(devs)
	counts := map[CountRow]int{}
	active := 0
	for _, d := range physical {
		b := ageBucket(d.LastSeen, asOf)
		counts[CountRow{OS: d.OS, Policy: d.Policy, Version: d.AgentVersion, Reg: d.RegState, Bucket: b}]++
		if isRegistered(d.RegState) && (b == bucketUnknown || b <= staleDays) {
			active++
		}
	}
	rows := make([]CountRow, 0, len(counts))
	for k, n := range counts {
		k.N = n
		rows = append(rows, k)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	sn := &Snapshot{ID: s.nextSnap, TakenAt: asOf, OK: true, TotalRaw: len(devs), Physical: len(physical), Active: active,
		DurationMs: durMs, Source: source, Counts: rows}
	s.nextSnap++
	s.snaps = append(s.snaps, sn)
	s.appendLine("snapshots.jsonl", sn)

	changes := 0
	var chLines []VersionChange
	inPull := make(map[string]bool, len(devs))
	for i := range devs {
		d := devs[i]
		if inPull[d.UDID] { // the same UDID twice in one pull: keep the first
			continue
		}
		inPull[d.UDID] = true
		old, exists := s.devices[d.UDID]
		if exists {
			if old.AgentVersion != d.AgentVersion {
				changes++
				chLines = append(chLines, VersionChange{d.UDID, old.AgentVersion, d.AgentVersion, asOf})
				d.PrevVersion = strp(old.AgentVersion)
				d.VersionChangedAt = i64p(asOf)
			} else {
				d.PrevVersion = old.PrevVersion
				d.VersionChangedAt = old.VersionChangedAt
			}
			d.FirstSeen = old.FirstSeen
		} else {
			d.FirstSeen = asOf
		}
		d.LastSnapshotID = sn.ID
		dd := d
		s.devices[d.UDID] = &dd
	}
	for _, c := range chLines {
		s.appendLine("version_changes.jsonl", c)
		s.changes[c.UDID] = append(s.changes[c.UDID], c)
	}
	s.forgetGoneDevicesLocked(asOf)
	s.saveDevicesLocked()
	return IngestResult{OK: true, SnapshotID: sn.ID, Total: len(devs), Physical: len(physical), Active: active, VersionChanges: changes}
}

// forgetGoneDevicesLocked drops devices that no pull has returned for goneDeviceKeepDays.
func (s *Store) forgetGoneDevicesLocked(asOf int64) {
	cut := asOf - goneDeviceKeepDays*86400
	var oldestKept int64
	for _, sn := range s.snaps {
		if sn.TakenAt >= cut {
			oldestKept = sn.ID
			break
		}
	}
	for id, d := range s.devices {
		if d.LastSnapshotID < oldestKept {
			delete(s.devices, id)
			delete(s.changes, id)
		}
	}
}

// RecordFailure saves a snapshot for a pull that failed, so the UI can show when and why.
func (s *Store) RecordFailure(asOf int64, errMsg, source string, durMs int64) {
	if len(errMsg) > 1000 {
		errMsg = errMsg[:1000]
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sn := &Snapshot{ID: s.nextSnap, TakenAt: asOf, OK: false, Error: errMsg, DurationMs: durMs, Source: source}
	s.nextSnap++
	s.snaps = append(s.snaps, sn)
	s.appendLine("snapshots.jsonl", sn)
}

// LastSnapshot returns the newest snapshot, or the newest successful one. Snapshots are not
// changed after they are stored, so the pointer is safe to read.
func (s *Store) LastSnapshot(okOnly bool) *Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i := len(s.snaps) - 1; i >= 0; i-- {
		if !okOnly || s.snaps[i].OK {
			return s.snaps[i]
		}
	}
	return nil
}

// SnapshotCount is the number of successful pulls on record.
func (s *Store) SnapshotCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := 0
	for _, sn := range s.snaps {
		if sn.OK {
			n++
		}
	}
	return n
}

// CurrentDevices returns copies of the devices seen in the latest successful pull.
func (s *Store) CurrentDevices() ([]Device, *Snapshot) {
	last := s.LastSnapshot(true)
	if last == nil {
		return nil, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Device, 0, len(s.devices))
	for _, d := range s.devices {
		if d.LastSnapshotID == last.ID {
			out = append(out, *d)
		}
	}
	return out, last
}

// SnapshotsSince returns the successful snapshots taken at or after since, oldest first.
func (s *Store) SnapshotsSince(since int64) []*Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []*Snapshot
	for _, sn := range s.snaps {
		if sn.OK && sn.TakenAt >= since {
			out = append(out, sn)
		}
	}
	return out
}

// Campaigns returns independent copies of the campaigns, newest first.
func (s *Store) Campaigns() []Campaign {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Campaign, 0, len(s.campaigns))
	for _, c := range s.campaigns {
		out = append(out, c.clone())
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].StartedAt > out[j].StartedAt })
	return out
}

// SaveCampaign adds a campaign, or replaces the one with the same ID. Demo mode uses it to
// start a rollout in the past; the UI sets targets one OS at a time through SetTarget.
func (s *Store) SaveCampaign(c Campaign) (int64, error) {
	targets := map[string]string{}
	for k, v := range c.Targets {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if !slices.Contains(osOrder, k) {
			return 0, fmt.Errorf("unknown OS: %s", k)
		}
		if len(vkey(v)) == 0 {
			return 0, fmt.Errorf("%s target '%s' is not a version number", k, v)
		}
		targets[k] = v
	}
	if len(targets) == 0 {
		return 0, fmt.Errorf("set a target version for at least one OS")
	}
	c.Targets = targets
	c.Name = strings.TrimSpace(c.Name)
	if c.Name == "" {
		c.Name = "Rollout"
	}
	if c.StartedAt <= 0 {
		c.StartedAt = nowTS()
	}
	if c.MatchMode != "exact" {
		c.MatchMode = "at_or_above"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.ID > 0 {
		for _, ex := range s.campaigns {
			if ex.ID == c.ID {
				c.CreatedAt = ex.CreatedAt
				*ex = c
				s.saveCampaignsLocked()
				return c.ID, nil
			}
		}
		return 0, fmt.Errorf("campaign %d not found", c.ID)
	}
	c.ID = s.nextCamp
	s.nextCamp++
	c.CreatedAt = nowTS()
	cc := c
	s.campaigns = append(s.campaigns, &cc)
	s.saveCampaignsLocked()
	return c.ID, nil
}

// VersionChange is one version change seen between two pulls.
type VersionChange struct {
	UDID string `json:"udid"`
	From string `json:"from_version"`
	To   string `json:"to_version"`
	At   int64  `json:"observed_at"`
}

// History returns a device's version changes, newest first.
func (s *Store) History(udid string) []VersionChange {
	s.mu.RLock()
	defer s.mu.RUnlock()
	h := s.changes[udid]
	out := make([]VersionChange, len(h))
	for i := range h {
		out[len(h)-1-i] = h[i]
	}
	return out
}

// SetTarget sets (or clears, with an empty version) the version one OS is updating to.
// The rollout clock for that OS restarts only when its target changes.
func (s *Store) SetTarget(os, version string) (Campaign, error) {
	version = strings.TrimSpace(version)
	if !slices.Contains(osOrder, os) {
		return Campaign{}, fmt.Errorf("unknown OS: %s", os)
	}
	if version != "" && len(vkey(version)) == 0 {
		return Campaign{}, fmt.Errorf("'%s' is not a version number", version)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var c *Campaign
	for _, x := range s.campaigns {
		if !x.Archived {
			c = x
			break
		}
	}
	now := nowTS()
	if c == nil {
		c = &Campaign{ID: s.nextCamp, Name: "Target versions", StartedAt: now, Targets: map[string]string{},
			MatchMode: "at_or_above", CreatedAt: now}
		s.nextCamp++
		s.campaigns = append(s.campaigns, c)
	}
	if c.Targets == nil {
		c.Targets = map[string]string{}
	}
	if c.TargetSetAt == nil {
		c.TargetSetAt = map[string]int64{}
		for o := range c.Targets {
			c.TargetSetAt[o] = c.StartedAt
		}
	}
	if version == "" {
		delete(c.Targets, os)
		delete(c.TargetSetAt, os)
	} else if c.Targets[os] != version {
		c.Targets[os] = version
		c.TargetSetAt[os] = now
	}
	// the campaign starts at its earliest target
	first := int64(0)
	for _, t := range c.TargetSetAt {
		if first == 0 || t < first {
			first = t
		}
	}
	if first > 0 {
		c.StartedAt = first
	}
	s.saveCampaignsLocked()
	return c.clone(), nil
}
