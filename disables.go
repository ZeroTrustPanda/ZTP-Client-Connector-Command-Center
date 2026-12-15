package main

// "Who disabled": the Client Connector Disable Reasons export (/downloadDisableReasons), a CSV of
// the times users turned off ZIA, ZPA or ZDX and the reason they typed. The columns aren't
// documented, so they're found by header text, for both the long shape (one row per event with a
// service column) and the wide shape (one row per device with per-service reason and time columns).
// Events are kept across pulls (deduped) for up to disableKeepDays, so history grows past one window.

import (
	"bytes"
	"context"
	"encoding/csv"
	"fmt"
	"hash/fnv"
	"io"
	"math/rand"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	disableReasonsPath = "/zcc/papi/public/v1/downloadDisableReasons"
	disableWindowDays  = 30
	disableKeepDays    = 180
)

// DisableEvent is one time a user turned a service off, with the reason they typed.
type DisableEvent struct {
	At       int64  `json:"at"`
	User     string `json:"user"`
	Hostname string `json:"hostname"`
	UDID     string `json:"udid"`
	OS       string `json:"os"`
	Service  string `json:"service"` // ZIA, ZPA, ZDX, Unknown
	Reason   string `json:"reason"`
}

func (d DisableEvent) key() string {
	return strings.ToLower(fmt.Sprintf("%d|%s|%s|%s|%s", d.At, d.UDID, d.Hostname, d.User, d.Service))
}

func mergeDisables(old, add []DisableEvent, now int64) []DisableEvent {
	seen := map[string]bool{}
	out := make([]DisableEvent, 0, len(old)+len(add))
	for _, l := range [][]DisableEvent{add, old} {
		for _, d := range l {
			if d.At > 0 && now-d.At > disableKeepDays*86400 {
				continue
			}
			k := d.key()
			if seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, d)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At > out[j].At })
	return out
}

func serviceFromText(h string) string {
	h = strings.ToLower(h)
	switch {
	case strings.Contains(h, "zia"), strings.Contains(h, "internet"):
		return "ZIA"
	case strings.Contains(h, "zpa"), strings.Contains(h, "private"):
		return "ZPA"
	case strings.Contains(h, "zdx"), strings.Contains(h, "digital"), strings.Contains(h, "upm"):
		return "ZDX"
	}
	return ""
}

var (
	reWS  = regexp.MustCompile(`\s+`)
	reNum = regexp.MustCompile(`\d+$`)
)

// ParseDisableReasons reads the export into events. It returns the events and the CSV headers.
func ParseDisableReasons(b []byte) ([]DisableEvent, []string, error) {
	b = bytes.TrimPrefix(b, []byte("\xEF\xBB\xBF"))
	r := csv.NewReader(bytes.NewReader(b))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	hdr, err := r.Read()
	if err != nil {
		return nil, nil, &APIError{msg: "Disable reasons download was empty or not a CSV."}
	}
	low := make([]string, len(hdr))
	for i, h := range hdr {
		low[i] = strings.ToLower(strings.TrimSpace(h))
	}
	find := func(match func(string) bool) int {
		for i, h := range low {
			if match(h) {
				return i
			}
		}
		return -1
	}
	cU := find(func(h string) bool { return strings.Contains(h, "udid") || h == "unique device id" })
	cH := find(func(h string) bool { return strings.Contains(h, "hostname") || h == "host name" || h == "device name" })
	cN := find(func(h string) bool {
		return h == "user" || h == "user name" || h == "username" || h == "user id" || h == "login name" || h == "email"
	})
	cOS := find(func(h string) bool {
		return h == "os" || h == "platform" || h == "device type" || h == "os type" || h == "operating system"
	})
	cSvc := find(func(h string) bool {
		return h == "service" || h == "service name" || h == "product" || h == "disabled service"
	})
	isTime := func(h string) bool {
		return strings.Contains(h, "time") || strings.Contains(h, "date") || strings.Contains(h, "timestamp") || h == "when"
	}
	type pair struct {
		reason, when int
		svc          string
	}
	var pairs []pair
	genericTime := -1
	for i, h := range low {
		if isTime(h) && serviceFromText(h) == "" && (strings.Contains(h, "disable") || genericTime < 0) &&
			!strings.Contains(h, "last seen") && !strings.Contains(h, "registration") {
			genericTime = i
		}
	}
	for i, h := range low {
		if !strings.Contains(h, "reason") {
			continue
		}
		p := pair{reason: i, when: -1, svc: serviceFromText(h)}
		num := reNum.FindString(h)
		for j, h2 := range low {
			if j != i && isTime(h2) && serviceFromText(h2) == p.svc && reNum.FindString(h2) == num {
				p.when = j
				break
			}
		}
		if p.when < 0 {
			p.when = genericTime
		}
		pairs = append(pairs, p)
	}
	if len(pairs) == 0 {
		return nil, hdr, &APIError{msg: "Disable reasons CSV has no reason column."}
	}
	at := func(rec []string, i int) string {
		if i < 0 || i >= len(rec) {
			return ""
		}
		return strings.TrimSpace(rec[i])
	}
	var out []DisableEvent
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			continue
		}
		for _, p := range pairs {
			reason := reWS.ReplaceAllString(at(rec, p.reason), " ")
			whenS := at(rec, p.when)
			if reason == "" && whenS == "" {
				continue
			}
			ev := DisableEvent{User: at(rec, cN), Hostname: at(rec, cH), UDID: at(rec, cU), Reason: reason}
			if ts := parseTS(whenS); ts != nil {
				ev.At = *ts
			}
			ev.Service = p.svc
			if ev.Service == "" {
				ev.Service = serviceFromText(at(rec, cSvc))
			}
			if ev.Service == "" {
				ev.Service = "Unknown"
			}
			if o := at(rec, cOS); o != "" {
				if n, err := strconv.Atoi(o); err == nil && osByType[n] != "" {
					ev.OS = osByType[n]
				} else {
					ev.OS = guessOS(o)
					if ev.OS == "Other" {
						ev.OS = o
					}
				}
			}
			out = append(out, ev)
		}
	}
	return out, hdr, nil
}

// FetchDisableReasons downloads and parses the disable reasons export for a time window.
// It is never retried, because the endpoint allows only three calls a day.
func (o *OneAPIClient) FetchDisableReasons(ctx context.Context, from, to int64) ([]DisableEvent, []string, error) {
	_, api := o.c.Endpoints()
	const f = "2006-01-02 15:04:05 GMT"
	q := url.Values{"startDate": {time.Unix(from, 0).UTC().Format(f)}, "endDate": {time.Unix(to, 0).UTC().Format(f)}}
	b, err := o.getRaw(ctx, api+disableReasonsPath+"?"+q.Encode(), "text/csv, application/octet-stream, */*", 0, map[string]string{"Time-Zone": "UTC"})
	if err != nil {
		return nil, nil, err
	}
	return ParseDisableReasons(b)
}

// ---------------------------------------------------------------- reason themes

type theme struct {
	Key, Label string
	Words      []string
}

// Ordered: the first theme whose word appears wins.
var reasonThemes = []theme{
	{"none", "No reason given", nil},
	{"it", "Asked by IT or troubleshooting", []string{"it asked", "per it", "helpdesk", "help desk", "support", "ticket", "troubleshoot", "testing", "test", "instructed", "admin"}},
	{"meetings", "Meetings and calls", []string{"teams", "zoom", "webex", "call", "meeting", "video", "audio", "voip", "softphone"}},
	{"network", "VPN, hotel or home network", []string{"vpn", "hotel", "airport", "wifi", "wi-fi", "captive", "hotspot", "home network", "router", "travel"}},
	{"local", "Printing and local devices", []string{"print", "scanner", "nas", "share drive", "mapped drive", "usb", "tv", "cast", "local"}},
	{"clinical", "Clinical or business app", []string{"epic", "cerner", "citrix", "emr", "ehr", "pacs", "pyxis", "lab", "pharmacy", "sap", "workday", "claims", "meditech", "athena"}},
	{"blocked", "Site or app blocked or not loading", []string{"block", "not load", "can't access", "cant access", "cannot access", "unable to access", "access denied", "not working", "doesn't work", "doesnt work", "won't load", "wont load", "wont open", "won't open", "error", "403", "certificate", "ssl", "portal"}},
	{"slow", "Slow or unstable connection", []string{"slow", "lag", "latency", "speed", "performance", "drop", "disconnect", "unstable", "buffer"}},
	{"other", "Other", nil},
}

var themeRx = func() map[string][]*regexp.Regexp {
	m := map[string][]*regexp.Regexp{}
	for _, t := range reasonThemes {
		for _, w := range t.Words {
			m[t.Key] = append(m[t.Key], regexp.MustCompile(`(?i)\b`+regexp.QuoteMeta(w)))
		}
	}
	return m
}()

var themeLabels = func() map[string]string {
	m := map[string]string{}
	for _, t := range reasonThemes {
		m[t.Key] = t.Label
	}
	return m
}()

func reasonTheme(reason string) string {
	r := strings.ToLower(strings.TrimSpace(reason))
	if r == "" || r == "-" || r == "n/a" || r == "na" || r == "none" || r == "null" {
		return "none"
	}
	for _, t := range reasonThemes {
		for _, rx := range themeRx[t.Key] {
			if rx.MatchString(r) {
				return t.Key
			}
		}
	}
	return "other"
}

// ---------------------------------------------------------------- report

// DisableRow is a disable event matched to its device, with the theme of its reason.
type DisableRow struct {
	DisableEvent
	Theme  string `json:"theme"`
	Policy string `json:"policy"`
	Known  bool   `json:"known_device"`
}

type disableUser struct {
	User      string         `json:"user"`
	Events    int            `json:"events"`
	Devices   int            `json:"devices"`
	Services  map[string]int `json:"services"`
	Last      int64          `json:"last"`
	TopReason string         `json:"top_reason"`
	TopTheme  string         `json:"top_theme"`
}

type countRow struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	N     int    `json:"n"`
	ZIA   int    `json:"zia"`
	ZPA   int    `json:"zpa"`
	ZDX   int    `json:"zdx"`
	Other int    `json:"other"`
}

func (c *countRow) add(svc string) {
	c.N++
	switch svc {
	case "ZIA":
		c.ZIA++
	case "ZPA":
		c.ZPA++
	case "ZDX":
		c.ZDX++
	default:
		c.Other++
	}
}

// DisableReport builds the Who disabled dashboard.
// q: days (7, 30, 90, 180), service, theme, user, os, policy, q (search), tz.
func (t *Tracker) DisableReport(q map[string]string, withRows bool) map[string]any {
	e := t.extras.get()
	days := 30
	fmt.Sscan(q["days"], &days)
	switch days {
	case 7, 30, 90, 180:
	default:
		days = 30
	}
	now := nowTS()
	if e.DisablesAt > 0 {
		now = e.DisablesAt
	}
	since := now - int64(days)*86400
	tzMin := 0
	fmt.Sscan(q["tz"], &tzMin) // minutes east of UTC, from the browser
	if tzMin < -14*60 || tzMin > 14*60 {
		tzMin = 0
	}
	loc := time.FixedZone("local", tzMin*60)

	// match events to physical devices for app profile and OS
	all, _, _ := t.estate(t.campaign())
	byUDID := map[string]*AnnotatedDevice{}
	byHost := map[string]*AnnotatedDevice{}
	for i := range all {
		a := &all[i]
		byUDID[strings.ToLower(a.UDID)] = a
		for _, u := range a.OtherUDIDs {
			byUDID[strings.ToLower(u)] = a
		}
		byHost[strings.ToLower(a.Hostname)] = a
	}
	var rows []DisableRow
	for _, d := range e.Disables {
		if d.At > 0 && d.At < since {
			continue
		}
		r := DisableRow{DisableEvent: d, Theme: reasonTheme(d.Reason)}
		dev := byUDID[strings.ToLower(d.UDID)]
		if dev == nil && d.Hostname != "" {
			dev = byHost[strings.ToLower(d.Hostname)]
		}
		if dev != nil {
			r.Known, r.Policy = true, dev.Policy
			if r.OS == "" {
				r.OS = dev.OS
			}
			if r.Hostname == "" {
				r.Hostname = dev.Hostname
			}
			if r.User == "" {
				r.User = dev.User
			}
			if r.UDID == "" {
				r.UDID = dev.UDID
			}
		}
		if r.Policy == "" {
			r.Policy = "(device not in the latest pull)"
		}
		if q["os"] != "" && r.OS != q["os"] {
			continue
		}
		if q["policy"] != "" && r.Policy != q["policy"] {
			continue
		}
		rows = append(rows, r)
	}

	// everything below the global filters
	tot := map[string]int{}
	users := map[string]*disableUser{}
	userDev := map[string]map[string]bool{}
	userReasons := map[string]map[string]int{}
	devs := map[string]bool{}
	themes := map[string]*countRow{}
	pols := map[string]*countRow{}
	svcTot := map[string]int{}
	dayIdx := map[string]*countRow{}
	hours := make([]int, 24)
	var filtered []DisableRow
	search := strings.ToLower(strings.TrimSpace(q["q"]))
	for _, r := range rows {
		match := (q["theme"] == "" || r.Theme == q["theme"]) && (q["user"] == "" || strings.EqualFold(r.User, q["user"]))
		if search != "" && match {
			match = strings.Contains(strings.ToLower(r.User+" "+r.Hostname+" "+r.Reason+" "+r.Policy), search)
		}
		if !match {
			continue
		}
		// The per-service totals follow every filter except the service filter itself,
		// so the service tiles can be used to switch between services.
		svcTot[r.Service]++
		if q["service"] != "" && r.Service != q["service"] {
			continue
		}
		filtered = append(filtered, r)
		tot["events"]++
		dk := orDefault(r.UDID, r.Hostname)
		devs[strings.ToLower(dk)] = true
		uk := orDefault(r.User, "(unknown user)")
		u := users[strings.ToLower(uk)]
		if u == nil {
			u = &disableUser{User: uk, Services: map[string]int{}}
			users[strings.ToLower(uk)] = u
			userDev[strings.ToLower(uk)] = map[string]bool{}
			userReasons[strings.ToLower(uk)] = map[string]int{}
		}
		u.Events++
		u.Services[r.Service]++
		userDev[strings.ToLower(uk)][strings.ToLower(dk)] = true
		userReasons[strings.ToLower(uk)][r.Reason]++
		if r.At > u.Last {
			u.Last = r.At
		}
		th := themes[r.Theme]
		if th == nil {
			th = &countRow{Key: r.Theme, Label: themeLabels[r.Theme]}
			themes[r.Theme] = th
		}
		th.add(r.Service)
		pc := pols[r.Policy]
		if pc == nil {
			pc = &countRow{Key: r.Policy, Label: r.Policy}
			pols[r.Policy] = pc
		}
		pc.add(r.Service)
		if r.At > 0 {
			day := time.Unix(r.At, 0).In(loc).Format("2006-01-02")
			dc := dayIdx[day]
			if dc == nil {
				dc = &countRow{Key: day}
				dayIdx[day] = dc
			}
			dc.add(r.Service)
			hours[time.Unix(r.At, 0).In(loc).Hour()]++
		}
		if r.Reason == "" {
			tot["no_reason"]++
		}
		if !r.Known {
			tot["unknown_device"]++
		}
	}
	ul := make([]*disableUser, 0, len(users))
	for k, u := range users {
		u.Devices = len(userDev[k])
		best, bn := "", 0
		for rs, n := range userReasons[k] {
			if n > bn || (n == bn && rs < best) {
				best, bn = rs, n
			}
		}
		u.TopReason, u.TopTheme = best, reasonTheme(best)
		if u.Events >= 3 {
			tot["repeat_users"]++
		}
		ul = append(ul, u)
	}
	sort.Slice(ul, func(i, j int) bool {
		if ul[i].Events != ul[j].Events {
			return ul[i].Events > ul[j].Events
		}
		return ul[i].Last > ul[j].Last
	})
	tot["users"], tot["devices"] = len(users), len(devs)
	sortRows := func(m map[string]*countRow) []*countRow {
		l := make([]*countRow, 0, len(m))
		for _, v := range m {
			l = append(l, v)
		}
		sort.Slice(l, func(i, j int) bool {
			if l[i].N != l[j].N {
				return l[i].N > l[j].N
			}
			return l[i].Key < l[j].Key
		})
		return l
	}
	// a continuous day axis for the chart
	dl := []*countRow{}
	st := time.Unix(since, 0).In(loc)
	start := time.Date(st.Year(), st.Month(), st.Day(), 0, 0, 0, 0, loc)
	for d := start; !d.After(time.Unix(now, 0).In(loc)); d = d.AddDate(0, 0, 1) {
		k := d.Format("2006-01-02")
		if c := dayIdx[k]; c != nil {
			dl = append(dl, c)
		} else {
			dl = append(dl, &countRow{Key: k})
		}
	}
	left, nextFree, _ := e.downloadBudget("disable_reasons", nowTS())
	out := map[string]any{
		"days": days, "since": since, "until": now, "totals": tot, "by_service": svcTot,
		"users": ul, "themes": sortRows(themes), "policies": sortRows(pols), "by_day": dl, "by_hour": hours,
		"source": map[string]any{
			"ok": e.DisablesErr == "" && e.DisablesAt > 0, "error": e.DisablesErr, "at": e.DisablesAt,
			"from": e.DisablesFrom, "columns": e.DisablesCols, "rows": e.DisablesRows, "stored": len(e.Disables),
			"downloads_left": left, "next_free": nextFree, "demo": t.demo,
		},
	}
	if len(ul) > 12 {
		out["users"] = ul[:12]
	}
	out["user_count"] = len(ul)
	if withRows {
		if filtered == nil {
			filtered = []DisableRow{}
		}
		out["rows"] = filtered
	}
	return out
}

// ---------------------------------------------------------------- demo

var demoReasons = []struct {
	w      float64
	reason string
}{
	{9, "Epic Hyperspace not loading"}, {7, "Teams call keeps dropping"}, {6, "Hotel wifi login page wont open"},
	{6, "Internet is slow"}, {5, "Can't print to home printer"}, {5, ""}, {4, "IT asked me to turn it off for troubleshooting"},
	{4, "site blocked - need it for work"}, {3, "Citrix session disconnects"}, {3, "Zoom audio choppy"},
	{3, "VPN for vendor portal"}, {2, "PACS images slow to load"}, {2, "testing"}, {2, "Pyxis station sync error"},
	{2, "Airport wifi"}, {2, "Banking site won't load"}, {1, "Casting to TV"}, {1, "personal"}, {1, "Workday not loading"},
	{1, "certificate error on claims portal"},
}

func demoDisables(raw []map[string]any, at int64) []DisableEvent {
	r := rand.New(rand.NewSource(7))
	tw := 0.0
	for _, x := range demoReasons {
		tw += x.w
	}
	pickReason := func() string {
		v := r.Float64() * tw
		for _, x := range demoReasons {
			if v -= x.w; v <= 0 {
				return x.reason
			}
		}
		return ""
	}
	var out []DisableEvent
	for _, m := range raw {
		d := normalize(m)
		if !isRegistered(d.RegState) {
			continue
		}
		h := fnv.New32a()
		h.Write([]byte(d.UDID))
		x := h.Sum32() % 1000
		n := 0
		switch {
		case x < 8: // a few repeat offenders
			n = 6 + int(x%7)
		case x < 60:
			n = 1 + int(x%3)
		case x < 110 && d.Policy == "Contractors":
			n = 2
		}
		fav := pickReason()
		for k := 0; k < n; k++ {
			ago := int64(r.ExpFloat64() * 9 * 86400)
			if ago > 60*86400 {
				ago = int64(r.Intn(60)) * 86400
			}
			ts := at - ago
			// working hours, US Eastern-ish
			tm := time.Unix(ts, 0).UTC()
			ts = time.Date(tm.Year(), tm.Month(), tm.Day(), 12+r.Intn(10), r.Intn(60), r.Intn(60), 0, time.UTC).Unix()
			if ts > at {
				ts -= 86400
			}
			svc := "ZIA"
			switch v := r.Float64(); {
			case v < 0.24:
				svc = "ZPA"
			case v < 0.30 && d.UpmVersion != "":
				svc = "ZDX"
			}
			reason := fav
			if r.Float64() < 0.4 {
				reason = pickReason()
			}
			out = append(out, DisableEvent{At: ts, User: d.User, Hostname: d.Hostname, UDID: d.UDID, OS: d.OS, Service: svc, Reason: reason})
		}
	}
	return mergeDisables(nil, out, at)
}
