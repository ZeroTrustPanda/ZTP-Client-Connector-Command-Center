package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var osByType = map[int]string{1: "iOS", 2: "Android", 3: "Windows", 4: "macOS", 5: "Linux"}
var osOrder = []string{"Windows", "macOS", "iOS", "Android", "Linux"}

// Last-seen age buckets (days). Snapshots store counts per bucket so the stale
// cutoff can be changed later and history recalculated.
var ageEdges = []int{1, 3, 7, 14, 30, 60, 90}

const (
	bucketUnknown = -1
	bucketOver    = 9999
	onlineDays    = 2
)

var staleChoices = []int{3, 7, 14, 30, 60, 90}

func nowTS() int64 { return time.Now().Unix() }

func i64p(v int64) *int64      { return &v }
func strp(s string) *string    { return &s }
func f64p(v float64) *float64  { return &v }
func round1(x float64) float64 { return math.Round(x*10) / 10 }
func round2(x float64) float64 { return math.Round(x*100) / 100 }

// ---------------------------------------------------------------- versions

var reDigits = regexp.MustCompile(`\d+`)

// vkeyCache maps a version string to its numbers. A tenant has a few dozen distinct versions
// and they are compared millions of times, so each is parsed once. Stored slices are never modified.
var vkeyCache sync.Map

// vkey turns a version string into its numbers: "4.10.0.477 (64-bit)" gives [4 10 0 477].
func vkey(v string) []int {
	if k, ok := vkeyCache.Load(v); ok {
		return k.([]int)
	}
	m := reDigits.FindAllString(cleanVersion(v), 6)
	out := make([]int, 0, len(m))
	for _, s := range m {
		n, _ := strconv.Atoi(s)
		out = append(out, n)
	}
	vkeyCache.Store(v, out)
	return out
}

// cmpVersions compares two versions number by number. Missing numbers count as zero,
// so 4.2 equals 4.2.0.
func cmpVersions(a, b string) int {
	x, y := vkey(a), vkey(b)
	for i := range max(len(x), len(y)) {
		var p, q int
		if i < len(x) {
			p = x[i]
		}
		if i < len(y) {
			q = y[i]
		}
		if p != q {
			if p < q {
				return -1
			}
			return 1
		}
	}
	return 0
}

// cmpKeys orders version keys for sorting; a shorter prefix sorts first.
func cmpKeys(a, b []int) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(a) < len(b):
		return -1
	case len(a) > len(b):
		return 1
	}
	return 0
}

// meets reports whether the current version satisfies the target: at or above it, or equal
// to it when mode is "exact".
func meets(current, target, mode string) bool {
	if len(vkey(current)) == 0 || len(vkey(target)) == 0 {
		return false
	}
	c := cmpVersions(current, target)
	if mode == "exact" {
		return c == 0
	}
	return c >= 0
}

// ---------------------------------------------------------------- timestamps

var (
	reNumeric = regexp.MustCompile(`^\d+(\.\d+)?$`)
	reTZWord  = regexp.MustCompile(`\b(UTC|GMT|EST|EDT|CST|CDT|MST|MDT|PST|PDT|BST|CET|CEST|IST|JST|AEST|AEDT)\b`)
	reSpaces  = regexp.MustCompile(`\s+`)
)

// zoneOffsetMin gives minutes east of UTC for the zone abbreviations parseTS understands.
// Abbreviations are ambiguous worldwide; these are the usual readings. A timestamp with no
// zone, or one not listed here, is read as UTC.
var zoneOffsetMin = map[string]int{
	"UTC": 0, "GMT": 0, "EST": -300, "EDT": -240, "CST": -360, "CDT": -300, "MST": -420, "MDT": -360,
	"PST": -480, "PDT": -420, "BST": 60, "CET": 60, "CEST": 120, "IST": 330, "JST": 540, "AEST": 600, "AEDT": 660,
}

var tsLayouts = []string{
	time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05Z07:00", "2006-01-02 15:04:05.999999999Z07:00",
	"2006-01-02 15:04:05", "2006-01-02T15:04:05", "2006-01-02 15:04:05.999999999",
	"2006-01-02T15:04:05.999999999", "1/2/2006 15:04:05", "1/2/2006 3:04:05 PM", "1/2/2006 15:04",
	"02-Jan-2006 15:04:05", "Jan 2, 2006 3:04:05 PM", "Jan 2, 2006 15:04:05",
	"Mon Jan 2 15:04:05 2006", "2006-01-02",
}

// parseTS turns the many timestamp shapes the API returns into epoch seconds (UTC).
func parseTS(v any) *int64 {
	var x float64
	switch t := v.(type) {
	case nil:
		return nil
	case float64:
		x = t
	case json.Number:
		f, err := t.Float64()
		if err != nil {
			return nil
		}
		x = f
	case int64:
		x = float64(t)
	case int:
		x = float64(t)
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return nil
		}
		if reNumeric.MatchString(s) {
			f, _ := strconv.ParseFloat(s, 64)
			x = f
		} else {
			offset := int64(zoneOffsetMin[reTZWord.FindString(s)]) * 60
			s2 := reTZWord.ReplaceAllString(s, " ")
			s2 = strings.TrimSpace(reSpaces.ReplaceAllString(s2, " "))
			for _, cand := range []string{s2, strings.TrimSpace(strings.TrimSuffix(s2, "Z"))} {
				for _, l := range tsLayouts {
					if d, err := time.Parse(l, cand); err == nil {
						return i64p(d.Unix() - offset)
					}
				}
			}
			return nil
		}
	default:
		return nil
	}
	if x <= 0 {
		return nil
	}
	if x > 1e11 {
		x /= 1000
	}
	return i64p(int64(x))
}

func guessOS(osVersion string) string {
	s := strings.ToLower(osVersion)
	switch {
	case strings.Contains(s, "windows"):
		return "Windows"
	case strings.Contains(s, "android"):
		return "Android"
	case strings.Contains(s, "ios"), strings.Contains(s, "iphone"), strings.Contains(s, "ipad"):
		return "iOS"
	case strings.Contains(s, "mac"), strings.Contains(s, "darwin"):
		return "macOS"
	}
	for _, k := range []string{"linux", "ubuntu", "red hat", "rhel", "fedora", "debian", "centos"} {
		if strings.Contains(s, k) {
			return "Linux"
		}
	}
	return "Other"
}

func ageBucket(lastSeen *int64, asOf int64) int {
	if lastSeen == nil {
		return bucketUnknown
	}
	age := math.Max(0, float64(asOf-*lastSeen)/86400.0)
	for _, e := range ageEdges {
		if age <= float64(e) {
			return e
		}
	}
	return bucketOver
}

func isRegistered(s string) bool { return strings.EqualFold(strings.TrimSpace(s), "registered") }

// ---------------------------------------------------------------- devices

// Device is one device record from getDevices, plus what Command Center has seen of it across pulls.
type Device struct {
	UDID             string  `json:"udid"`
	User             string  `json:"user"`
	Hostname         string  `json:"hostname"`
	OS               string  `json:"os"`
	OSVersion        string  `json:"os_version"`
	AgentVersion     string  `json:"agent_version"`
	PrevVersion      *string `json:"prev_version"`
	Policy           string  `json:"policy"`
	RegState         string  `json:"reg_state"`
	LastSeen         *int64  `json:"last_seen"`
	RegisteredAt     *int64  `json:"registered_at"`
	Manufacturer     string  `json:"manufacturer"`
	Owner            string  `json:"owner"`
	HardwareFP       string  `json:"hardware_fingerprint,omitempty"`
	UpmVersion       string  `json:"upm_version,omitempty"` // ZDX (UPM) module version; empty = ZDX not installed
	FirstSeen        int64   `json:"first_seen"`
	VersionChangedAt *int64  `json:"version_changed_at"`
	LastSnapshotID   int64   `json:"last_snapshot_id"`
}

func getStr(m map[string]any, k string) string {
	switch t := m[k].(type) {
	case string:
		return strings.TrimSpace(t)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case json.Number:
		return t.String()
	case nil:
		return ""
	default:
		return strings.TrimSpace(fmt.Sprint(t))
	}
}

func getInt(m map[string]any, k string) (int, bool) {
	switch t := m[k].(type) {
	case float64:
		return int(t), true
	case json.Number:
		n, err := t.Int64()
		return int(n), err == nil
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(t))
		return n, err == nil
	}
	return 0, false
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func normalize(d map[string]any) Device {
	osName := ""
	if t, ok := getInt(d, "type"); ok {
		osName = osByType[t]
	}
	if osName == "" {
		osName = guessOS(getStr(d, "osVersion"))
	}
	host, user, udid := getStr(d, "machineHostname"), getStr(d, "user"), getStr(d, "udid")
	if udid == "" {
		h := sha256.Sum256([]byte(host + "|" + user + "|" + osName))
		udid = "nohash-" + hex.EncodeToString(h[:])[:16]
	}
	ls := parseTS(d["last_seen_time"])
	if ls == nil {
		ls = parseTS(d["keepAliveTime"])
	}
	if ls == nil {
		ls = parseTS(d["config_download_time"])
	}
	return Device{
		UDID: udid, User: user, Hostname: host, OS: osName,
		OSVersion:    getStr(d, "osVersion"),
		AgentVersion: orDefault(getStr(d, "agentVersion"), "Unknown"),
		Policy:       orDefault(getStr(d, "policyName"), "(no app profile)"),
		RegState:     orDefault(getStr(d, "registrationState"), "Unknown"),
		LastSeen:     ls, RegisteredAt: parseTS(d["registration_time"]),
		Manufacturer: getStr(d, "manufacturer"), Owner: getStr(d, "owner"),
		HardwareFP: getStr(d, "hardwareFingerprint"), UpmVersion: getStr(d, "upmVersion"),
	}
}

// ---------------------------------------------------------------- campaigns & snapshots

// Campaign holds the version each OS is updating to and when each target was chosen.
// There is one active campaign; the name is kept from earlier versions that had several.
type Campaign struct {
	TargetSetAt map[string]int64  `json:"target_set_at,omitempty"`
	ID          int64             `json:"id"`
	Name        string            `json:"name"`
	StartedAt   int64             `json:"started_at"`
	Targets     map[string]string `json:"targets"`
	MatchMode   string            `json:"match_mode"`
	Notes       string            `json:"notes"`
	CreatedAt   int64             `json:"created_at"`
	Archived    bool              `json:"archived"`
}

// CountRow is one line of a snapshot: how many physical devices shared an OS, app profile,
// version, registration state and last-seen bucket at that pull.
type CountRow struct {
	OS, Policy, Version, Reg string
	Bucket, N                int
}

// MarshalJSON writes the row as a compact six-element array.
func (c CountRow) MarshalJSON() ([]byte, error) {
	return json.Marshal([]any{c.OS, c.Policy, c.Version, c.Reg, c.Bucket, c.N})
}

// UnmarshalJSON reads the six-element array written by MarshalJSON.
func (c *CountRow) UnmarshalJSON(b []byte) error {
	var a []any
	if err := json.Unmarshal(b, &a); err != nil || len(a) != 6 {
		return fmt.Errorf("bad count row")
	}
	c.OS, _ = a[0].(string)
	c.Policy, _ = a[1].(string)
	c.Version, _ = a[2].(string)
	c.Reg, _ = a[3].(string)
	f4, _ := a[4].(float64)
	f5, _ := a[5].(float64)
	c.Bucket, c.N = int(f4), int(f5)
	return nil
}

// Snapshot is the record of one pull: when it ran, whether it worked, and the device counts.
type Snapshot struct {
	ID         int64      `json:"id"`
	TakenAt    int64      `json:"taken_at"`
	OK         bool       `json:"ok"`
	TotalRaw   int        `json:"total_raw"`
	Physical   int        `json:"physical"`
	Active     int        `json:"active"`
	Error      string     `json:"error,omitempty"`
	DurationMs int64      `json:"duration_ms"`
	Source     string     `json:"source"`
	Counts     []CountRow `json:"counts,omitempty"`
}

// meta returns a copy without the per-snapshot counts (for status responses).
func (s *Snapshot) meta() *Snapshot {
	if s == nil {
		return nil
	}
	c := *s
	c.Counts = nil
	return &c
}

// clone returns a copy that shares no maps with c, so it can be read without the store's lock.
func (c *Campaign) clone() Campaign {
	out := *c
	out.Targets = maps.Clone(c.Targets)
	out.TargetSetAt = maps.Clone(c.TargetSetAt)
	return out
}

// SetAt is when the target for an OS was last chosen: the start of that OS's rollout.
func (c *Campaign) SetAt(os string) int64 {
	if c == nil {
		return 0
	}
	if t, ok := c.TargetSetAt[os]; ok && t > 0 {
		return t
	}
	return c.StartedAt
}
