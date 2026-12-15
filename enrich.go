package main

// Extras read on each pull, next to the device list. Both are best effort: a tenant whose API
// client can't read them still gets every other report, and the Posture tab says what is missing.
//
//   - App profiles (/application-profiles): which Internet & SaaS (ZIA) posture profile each
//     app profile requires. Devices are matched to it through their app profile name and OS.
//   - Service status (/downloadServiceStatus): a CSV with ZIA, ZPA and ZDX On / Off / Error per
//     device. The column names are not documented, so they are found by header text.
//
// The public API does not return posture pass or fail per device, so the Posture tab shows the
// posture profile each device must pass and a baseline this tool works out itself.

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"log"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const (
	appProfilesPath   = "/zcc/papi/public/v1/application-profiles"
	serviceStatusPath = "/zcc/papi/public/v1/downloadServiceStatus"
)

// AppProfile is one Client Connector app profile and the posture profile attached to it.
type AppProfile struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	OS          string `json:"os"`
	PostureID   string `json:"posture_id"`
	PostureName string `json:"posture_name"`
}

// SvcStatus is the state of each service on one device: "On", "Off", "Error" or "" (not reported).
type SvcStatus struct {
	ZIA string `json:"zia"`
	ZPA string `json:"zpa"`
	ZDX string `json:"zdx"`
}

// Enrichment is everything kept in extras.json: app profiles, service status, disable events,
// the export call log and the record of soft removes.
type Enrichment struct {
	At           int64                `json:"at"`
	Profiles     []AppProfile         `json:"profiles"`
	ProfilesErr  string               `json:"profiles_error,omitempty"`
	ProfilesAt   int64                `json:"profiles_at"`
	Services     map[string]SvcStatus `json:"services"` // key: lower(udid) or "h:"+lower(host|user)
	ServicesErr  string               `json:"services_error,omitempty"`
	ServicesAt   int64                `json:"services_at"`
	ServicesRows int                  `json:"services_rows"`
	ServicesCols []string             `json:"services_columns,omitempty"`

	Disables     []DisableEvent     `json:"disables"`
	DisablesErr  string             `json:"disables_error,omitempty"`
	DisablesAt   int64              `json:"disables_at"`
	DisablesFrom int64              `json:"disables_from"` // earliest window start covered
	DisablesCols []string           `json:"disables_columns,omitempty"`
	DisablesRows int                `json:"disables_rows,omitempty"` // events read from the last download, before filtering
	Calls        map[string][]int64 `json:"calls"`                   // download endpoint -> call times (rate limit: 3 a day)
	Requested    map[string]int64   `json:"removal_requested"`       // udid -> when a soft remove was sent
	Removals     []RemovalRecord    `json:"removals"`
}

type enrichStore struct {
	mu   sync.RWMutex
	path string
	e    Enrichment
}

func newEnrichStore(dir string, persist bool) *enrichStore {
	es := &enrichStore{}
	if !persist {
		return es
	}
	es.path = filepath.Join(dir, "extras.json")
	b, err := os.ReadFile(es.path)
	if err != nil {
		return es
	}
	if err := json.Unmarshal(b, &es.e); err != nil {
		quarantine(es.path, err)
		es.e = Enrichment{}
	}
	return es
}

// The CSV download endpoints allow 3 calls a day per organization. Scheduled pulls use at most
// two a day for each (every 12 hours), so one is always left for a manual refresh.
const (
	downloadsPerDay = 3
	autoDownloadGap = 12 * 3600
)

// downloadBudget says how many calls to an endpoint are left in the last 24 hours, and when the next frees up.
func (e *Enrichment) downloadBudget(ep string, now int64) (left int, nextFree int64, last int64) {
	n := 0
	for _, t := range e.Calls[ep] {
		if now-t < 86400 {
			n++
			if nextFree == 0 || t+86400 < nextFree {
				nextFree = t + 86400
			}
		}
		if t > last {
			last = t
		}
	}
	return downloadsPerDay - n, nextFree, last
}

// takeDownload records a call if one is allowed. auto=true also enforces the 12-hour gap.
func (es *enrichStore) takeDownload(ep string, now int64, auto bool) bool {
	ok := false
	es.update(func(e *Enrichment) {
		left, _, last := e.downloadBudget(ep, now)
		if left <= 0 || (auto && last > 0 && now-last < autoDownloadGap) {
			return
		}
		if e.Calls == nil {
			e.Calls = map[string][]int64{}
		}
		keep := []int64{}
		for _, t := range e.Calls[ep] {
			if now-t < 86400 {
				keep = append(keep, t)
			}
		}
		e.Calls[ep] = append(keep, now)
		ok = true
	})
	return ok
}

// get returns a copy that is safe to read without the lock. Calls and Requested are changed
// in place by update, so they are copied; every other map and slice is replaced whole, never
// modified, so sharing it is safe.
func (es *enrichStore) get() Enrichment {
	es.mu.RLock()
	defer es.mu.RUnlock()
	e := es.e
	e.Calls = make(map[string][]int64, len(es.e.Calls))
	for k, v := range es.e.Calls {
		e.Calls[k] = append([]int64(nil), v...)
	}
	e.Requested = maps.Clone(es.e.Requested)
	e.Removals = append([]RemovalRecord(nil), es.e.Removals...)
	return e
}

// update changes the stored extras and saves them.
func (es *enrichStore) update(f func(e *Enrichment)) {
	es.mu.Lock()
	defer es.mu.Unlock()
	f(&es.e)
	if es.path == "" {
		return
	}
	b, err := json.Marshal(es.e)
	if err == nil {
		err = writeAtomic(es.path, b)
	}
	if err != nil {
		log.Printf("Could not save extras: %v", err)
	}
}

// ---------------------------------------------------------------- app profiles

// postureOf finds the attached ZIA posture profile in an app profile object, whatever shape it has.
func postureOf(m map[string]any) (id, name string) {
	id = getStr(m, "ziaPostureConfigId")
	for _, k := range []string{"ziaPostureProfileName", "ziaPostureName", "postureProfileName", "postureName"} {
		if s := getStr(m, k); s != "" {
			name = s
		}
	}
	for k, v := range m {
		lk := strings.ToLower(k)
		if !strings.Contains(lk, "posture") {
			continue
		}
		var sub map[string]any
		switch t := v.(type) {
		case map[string]any:
			sub = t
		case []any:
			if len(t) > 0 {
				sub, _ = t[0].(map[string]any)
			}
		}
		if sub == nil {
			continue
		}
		if name == "" {
			name = getStr(sub, "name")
		}
		if id == "" {
			id = orDefault(getStr(sub, "ziaPostureConfigId"), getStr(sub, "id"))
		}
	}
	if id == "0" {
		id = ""
	}
	return id, name
}

// FetchAppProfiles reads the app profiles of every OS type, with the posture profile each attaches.
func (o *OneAPIClient) FetchAppProfiles(ctx context.Context) ([]AppProfile, error) {
	_, api := o.c.Endpoints()
	var out []AppProfile
	var firstErr error
	okCalls := 0
	for dt := 1; dt <= 5; dt++ {
		seen := map[string]bool{}
		for page := 1; page <= 20; page++ {
			v, err := o.getJSON(ctx, fmt.Sprintf("%s%s?page=%d&pageSize=200&deviceType=%d", api, appProfilesPath, page, dt))
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				break
			}
			okCalls++
			items := listItems(v, "policies", "list", "data", "items", "profiles", "content")
			added := 0
			for _, it := range items {
				m, ok := it.(map[string]any)
				if !ok || m["udid"] != nil { // not an app profile
					continue
				}
				p := AppProfile{ID: getStr(m, "id"), Name: orDefault(getStr(m, "name"), getStr(m, "policyName")), OS: osByType[dt]}
				if t, ok := getInt(m, "deviceType"); ok && osByType[t] != "" {
					p.OS = osByType[t]
				}
				if p.Name == "" || seen[p.ID+"|"+p.Name] {
					continue
				}
				seen[p.ID+"|"+p.Name] = true
				p.PostureID, p.PostureName = postureOf(m)
				if p.PostureName == "" && p.PostureID != "" {
					p.PostureName = "Posture profile " + p.PostureID
				}
				out = append(out, p)
				added++
			}
			if added == 0 || len(items) < 200 {
				break
			}
		}
	}
	if okCalls == 0 && firstErr != nil {
		return nil, firstErr
	}
	return out, nil
}

// ---------------------------------------------------------------- service status

// svcValue maps a service-status cell to "On", "Off" or "Error". Anything else, including
// text this tool does not recognise, is "" (not reported), so only those three values ever
// reach the reports and the page.
func svcValue(s string) string {
	l := strings.ToLower(strings.TrimSpace(s))
	switch {
	case l == "":
		return ""
	case strings.Contains(l, "error"), strings.Contains(l, "fail"):
		return "Error"
	case l == "on", l == "true", l == "1", l == "enabled", l == "connected", l == "up", l == "active", strings.HasPrefix(l, "on "):
		return "On"
	case l == "off", l == "false", l == "0", l == "disabled", l == "disconnected", l == "down", l == "inactive", strings.HasPrefix(l, "off"):
		return "Off"
	}
	return ""
}

func svcKeyHost(host, user string) string {
	return "h:" + strings.ToLower(strings.TrimSpace(host)+"|"+strings.TrimSpace(user))
}

// ParseServiceStatus reads the service status CSV. It returns the map, the row count and the headers.
func ParseServiceStatus(b []byte) (map[string]SvcStatus, int, []string, error) {
	b = bytes.TrimPrefix(b, []byte("\xEF\xBB\xBF"))
	r := csv.NewReader(bytes.NewReader(b))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	hdr, err := r.Read()
	if err != nil {
		return nil, 0, nil, &APIError{msg: "Service status download was empty or not a CSV."}
	}
	col := func(match func(string) bool) int {
		for i, h := range hdr {
			if match(strings.ToLower(strings.TrimSpace(h))) {
				return i
			}
		}
		return -1
	}
	svc := func(name string) int {
		return col(func(h string) bool {
			return strings.Contains(h, name) && !strings.Contains(h, "version") && !strings.Contains(h, "time") &&
				!strings.Contains(h, "reason") && !strings.Contains(h, "date")
		})
	}
	cU := col(func(h string) bool { return h == "udid" || strings.Contains(h, "udid") || h == "unique device id" })
	cH := col(func(h string) bool { return strings.Contains(h, "hostname") || h == "host name" || h == "device name" })
	cN := col(func(h string) bool { return h == "user" || h == "user name" || h == "username" || h == "user id" })
	cZIA, cZPA, cZDX := svc("zia"), svc("zpa"), svc("zdx")
	if cZIA < 0 {
		cZIA = svc("internet")
	}
	if cZPA < 0 {
		cZPA = svc("private")
	}
	if cZDX < 0 {
		cZDX = svc("digital experience")
	}
	if cU < 0 && cH < 0 {
		return nil, 0, hdr, &APIError{msg: "Service status CSV has no UDID or hostname column."}
	}
	if cZIA < 0 && cZPA < 0 && cZDX < 0 {
		return nil, 0, hdr, &APIError{msg: "Service status CSV has no ZIA, ZPA or ZDX column."}
	}
	at := func(rec []string, i int) string {
		if i < 0 || i >= len(rec) {
			return ""
		}
		return rec[i]
	}
	out := map[string]SvcStatus{}
	n := 0
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			continue
		}
		s := SvcStatus{ZIA: svcValue(at(rec, cZIA)), ZPA: svcValue(at(rec, cZPA)), ZDX: svcValue(at(rec, cZDX))}
		n++
		if u := strings.ToLower(strings.TrimSpace(at(rec, cU))); u != "" {
			out[u] = s
		}
		if h := at(rec, cH); h != "" {
			out[svcKeyHost(h, at(rec, cN))] = s
		}
	}
	return out, n, hdr, nil
}

// FetchServiceStatus downloads and parses the service status export. It is never retried,
// because the endpoint allows only three calls a day.
func (o *OneAPIClient) FetchServiceStatus(ctx context.Context) (map[string]SvcStatus, int, []string, error) {
	_, api := o.c.Endpoints()
	b, err := o.getRaw(ctx, api+serviceStatusPath, "text/csv, application/octet-stream, */*", 0, nil)
	if err != nil {
		return nil, 0, nil, err
	}
	return ParseServiceStatus(b)
}

// ---------------------------------------------------------------- lookups

func (e *Enrichment) profileFor(os, policy string) (AppProfile, bool) {
	for _, p := range e.Profiles {
		if p.OS == os && strings.EqualFold(p.Name, policy) {
			return p, true
		}
	}
	for _, p := range e.Profiles { // OS missing or mismatched in the response
		if strings.EqualFold(p.Name, policy) {
			return p, true
		}
	}
	return AppProfile{}, false
}

func (e *Enrichment) servicesFor(d *Device) (SvcStatus, bool) {
	if e.Services == nil {
		return SvcStatus{}, false
	}
	if s, ok := e.Services[strings.ToLower(d.UDID)]; ok {
		return s, true
	}
	s, ok := e.Services[svcKeyHost(d.Hostname, d.User)]
	return s, ok
}

// ---------------------------------------------------------------- demo

var demoPosture = map[string]string{
	"Clinical Workstations": "Clinical device baseline", "Corporate Laptops": "Managed corporate device",
	"Executives": "Managed corporate device", "Shared Kiosks": "Kiosk lockdown",
}

func demoEnrichment(raw []map[string]any, at int64) Enrichment {
	e := Enrichment{At: at, Services: map[string]SvcStatus{}}
	seen := map[string]bool{}
	id := 100
	for _, m := range raw {
		d := normalize(m)
		k := d.OS + "|" + d.Policy
		if !seen[k] {
			seen[k] = true
			id++
			p := AppProfile{ID: fmt.Sprint(id), Name: d.Policy, OS: d.OS}
			if n, ok := demoPosture[d.Policy]; ok {
				p.PostureID, p.PostureName = fmt.Sprint(900+len(n)), n
			}
			e.Profiles = append(e.Profiles, p)
		}
		h := fnv.New32a()
		h.Write([]byte(d.UDID))
		x := h.Sum32() % 1000
		s := SvcStatus{ZIA: "On", ZPA: "On", ZDX: ""}
		switch {
		case x < 25:
			s.ZIA = "Error"
		case x < 55:
			s.ZIA = "Off"
		}
		if d.Policy == "Contractors" {
			s.ZPA = "Off"
		} else if x%37 == 0 {
			s.ZPA = "Error"
		}
		if d.UpmVersion != "" {
			s.ZDX = "On"
			if x%29 == 0 {
				s.ZDX = "Error"
			} else if x%23 == 0 {
				s.ZDX = "Off"
			}
		}
		if x%97 == 3 { // a few devices missing from the export
			continue
		}
		e.Services[strings.ToLower(d.UDID)] = s
		e.ServicesRows++
	}
	e.ProfilesAt, e.ServicesAt = at, at
	e.Disables, e.DisablesAt, e.DisablesFrom = demoDisables(raw, at), at, at-60*86400
	return e
}
