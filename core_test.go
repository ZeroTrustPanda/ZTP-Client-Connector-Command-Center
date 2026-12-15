package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestVersions(t *testing.T) {
	if got := vkey("4.10.0.477 (64-bit)"); fmt.Sprint(got) != "[4 10 0 477]" {
		t.Fatalf("vkey = %v", got)
	}
	cases := []struct {
		cur, target, mode string
		want              bool
	}{
		{"4.10.0.1", "4.7.0.140", "", true}, // numbers, not text: 10 is above 7
		{"4.2", "4.2.0", "", true},          // missing numbers count as zero
		{"4.2.0.1 (64-bit)", "4.2.0.1", "exact", true},
		{"4.2.0.1", "4.2.0.2", "", false},
		{"Unknown", "4.2", "", false},
		{"5.0.2 (3)", "5.0.2 (3)", "", true},
	}
	for _, c := range cases {
		if got := meets(c.cur, c.target, c.mode); got != c.want {
			t.Errorf("meets(%q, %q, %q) = %v, want %v", c.cur, c.target, c.mode, got, c.want)
		}
	}
	vs := []string{"4.7.0.61", "4.10.0.477", "4.9.0.412"}
	sortVersionsDesc(vs)
	if strings.Join(vs, " ") != "4.10.0.477 4.9.0.412 4.7.0.61" {
		t.Errorf("sortVersionsDesc = %v", vs)
	}
}

func TestParseTS(t *testing.T) {
	utc := parseTS("2026-12-10 14:02:11 GMT")
	est := parseTS("2026-12-10 14:02:11 EST")
	if utc == nil || est == nil || *est-*utc != 5*3600 {
		t.Fatalf("EST should be five hours after the same clock time in GMT: %v %v", utc, est)
	}
	for _, v := range []any{"2026-12-10T14:02:11Z", "2026-12-10 14:02:11", float64(*utc), json.Number(fmt.Sprint(*utc * 1000)), "02-Dec-2026 14:02:11"} {
		if parseTS(v) == nil {
			t.Errorf("parseTS(%v) = nil", v)
		}
	}
	if parseTS("") != nil || parseTS("soon") != nil || parseTS(float64(0)) != nil {
		t.Error("empty, unreadable and zero times should be nil")
	}
}

func TestParseOS(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	cases := []struct{ os, ver, label, status, until string }{
		{"Windows", "Microsoft Windows 11 Pro (26H1) (10.0.28000);64 bit;arm64", "Windows 11 26H1", "supported", "2028-03-14"},
		{"Windows", "Microsoft Windows 11 Enterprise (25H2) (10.0.26200);64 bit;amd64", "Windows 11 25H2", "supported", "2028-10-10"},
		{"Windows", "Microsoft Windows 11 Pro Insider Preview (10.0.26340)", "Windows 11 Insider Preview", "preview", ""},
		{"Windows", "Microsoft Windows 10 Enterprise (22H2) (10.0.19045)", "Windows 10 22H2", "end_of_support", "2025-10-14"},
		{"Windows", "Microsoft Windows 10 Enterprise LTSC (21H2) (10.0.19044)", "Windows 10 LTSC 2021", "ending_soon", "2027-01-12"},
		{"Windows", "Microsoft Windows 10 IoT Enterprise LTSC (21H2) (10.0.19044)", "Windows 10 LTSC 2021", "supported", "2032-01-13"},
		{"Windows", "Microsoft Windows 11 Enterprise LTSC (24H2) (10.0.26100)", "Windows 11 LTSC 2024", "supported", "2029-10-09"},
		{"Windows", "Microsoft Windows Server 2022 Datacenter (21H2) (10.0.20348)", "Windows Server 2022", "supported", "2031-10-14"},
		{"macOS", "Version 27.2.1 (Build 26B131) ;arm", "macOS 27", "supported", ""},
		{"macOS", "Version 10.15.7 (Build 19H2026) ;x86_64", "macOS 10.15", "end_of_support", ""},
		{"Android", "Android-13;arm64-v8a", "Android 13", "end_of_support", ""},
		{"Linux", "Ubuntu 24.04.3 LTS;x86_64", "Ubuntu 24.04", "supported", "2029-04-30"},
	}
	for _, c := range cases {
		o := ParseOS(c.os, c.ver, now)
		if o.Label != c.label || o.Status != c.status || o.Until != c.until {
			t.Errorf("%s: got %q %s until %q, want %q %s until %q", c.ver, o.Label, o.Status, o.Until, c.label, c.status, c.until)
		}
	}
	if s := dateStatus("2026-12-15", now); s == "end_of_support" {
		t.Error("a release is still supported on its last day")
	}
	if s := dateStatus("2026-12-14", now); s != "end_of_support" {
		t.Errorf("the day after the end date = %s", s)
	}
}

func TestAdvisories(t *testing.T) {
	has := func(os, v, id string) bool {
		for _, a := range ZCCAdvisoriesFor(os, v) {
			if a == id {
				return true
			}
		}
		return false
	}
	cases := []struct {
		os, v, id string
		want      bool
	}{
		{"Windows", "4.8.0.231 (64-bit)", "zcc-2026-06", true},
		{"Windows", "4.8.0.232 (64-bit)", "zcc-2026-06", false},
		{"Windows", "4.10.0.477", "zcc-2026-06", false},   // a newer branch than any fix
		{"Windows", "4.5.0.325", "zcc-2026-06", true},     // older than every fixed branch
		{"Windows", "4.5.0.325", "zcc-2025-54983", false}, // only the listed branches are affected
		{"Windows", "4.6.0.215", "zcc-2025-54983", true},
		{"iOS", "4.5.0 (12)", "zcc-2026-06", true},
		{"iOS", "4.5.1", "zcc-2026-06", false},
		{"Windows", "Unknown", "zcc-2026-06", false},
	}
	for _, c := range cases {
		if got := has(c.os, c.v, c.id); got != c.want {
			t.Errorf("%s %s %s = %v, want %v", c.os, c.v, c.id, got, c.want)
		}
	}
}

func TestDedupe(t *testing.T) {
	now := nowTS()
	at := func(daysAgo int64) *int64 { v := now - daysAgo*86400; return &v }
	dev := func(udid, host, user string, seen *int64) Device {
		return Device{UDID: udid, Hostname: host, User: user, OS: "Windows", RegState: "Registered", LastSeen: seen}
	}
	t.Run("shared kiosk: same hardware, several users", func(t *testing.T) {
		reps, info := Dedupe([]Device{dev("HWAAAAAAAA:1", "KIOSK-1", "a", at(0)), dev("HWAAAAAAAA:2", "KIOSK-1", "b", at(1)), dev("HWAAAAAAAA:3", "KIOSK-1", "c", at(2))})
		if len(reps) != 1 || info[reps[0].UDID].Merged != 3 || len(info[reps[0].UDID].Users) != 3 || reps[0].UDID != "HWAAAAAAAA:1" {
			t.Fatalf("got %d devices, %+v", len(reps), info)
		}
	})
	t.Run("rebuilt machine: new hardware, old record gone quiet", func(t *testing.T) {
		reps, _ := Dedupe([]Device{dev("HWAAAAAAAA:1", "LAPTOP-7", "a", at(0)), dev("HWBBBBBBBB:1", "LAPTOP-7", "a", at(20))})
		if len(reps) != 1 || reps[0].UDID != "HWAAAAAAAA:1" {
			t.Fatalf("want one device kept as the newer record, got %+v", reps)
		}
	})
	t.Run("two machines in use with the same name and user stay two", func(t *testing.T) {
		reps, _ := Dedupe([]Device{dev("HWAAAAAAAA:1", "Johns-MacBook-Pro", "john", at(0)), dev("HWBBBBBBBB:1", "Johns-MacBook-Pro", "john", at(1))})
		if len(reps) != 2 {
			t.Fatalf("want 2 devices, got %d", len(reps))
		}
	})
	t.Run("a hardware ID on many hostnames is a template, not a device", func(t *testing.T) {
		var ds []Device
		for i := range 5 {
			ds = append(ds, dev(fmt.Sprintf("HWTEMPLATE:%d", i), fmt.Sprintf("VDI-%d", i), fmt.Sprintf("u%d", i), at(0)))
		}
		if reps, _ := Dedupe(ds); len(reps) != 5 {
			t.Fatalf("want 5 devices, got %d", len(reps))
		}
	})
}

func TestCSVSafe(t *testing.T) {
	for in, want := range map[string]string{"=1+1": "'=1+1", "+1": "'+1", "-1": "'-1", "@x": "'@x", "\t=1": "'\t=1", "\r=1": "'\r=1", "host": "host", "": ""} {
		if got := csvSafe(in); got != want {
			t.Errorf("csvSafe(%q) = %q, want %q", in, got, want)
		}
	}
	d := newCSV()
	d.fixed("Name")
	d.row("=HYPERLINK(1)")
	if !strings.Contains(string(d.bytes()), "'=HYPERLINK") {
		t.Error("row() must escape formulas")
	}
}

func TestConfigValidate(t *testing.T) {
	bad := []Config{
		{VanityDomain: "evil.example#"}, {VanityDomain: "evil.example?x="}, {VanityDomain: "a@evil.example:8443"},
		{VanityDomain: "acme", Cloud: "x.evil.example/"}, {TokenURL: "http://example.org/token"}, {TokenURL: "ftp://x"},
		{APIBase: "https://user:pw@example.org"}, {TokenURL: "not a url"},
	}
	for _, c := range bad {
		if c.Validate() == nil {
			t.Errorf("%+v should be refused", c)
		}
	}
	good := []Config{
		{VanityDomain: "acme"}, {VanityDomain: "https://Acme-Health.zslogin.net/"}, {VanityDomain: "acme", Cloud: "beta"},
		{TokenURL: "https://example.org/token", APIBase: "https://example.org"}, {TokenURL: "http://127.0.0.1:9/token"}, {},
	}
	for _, c := range good {
		if err := c.Validate(); err != nil {
			t.Errorf("%+v refused: %v", c, err)
		}
	}
	tok, api := Config{VanityDomain: "https://Acme.zslogin.net/x"}.Endpoints()
	if tok != "https://acme.zslogin.net/oauth2/v1/token" || api != "https://api.zsapi.net" {
		t.Errorf("Endpoints = %s %s", tok, api)
	}
	if tok, api = (Config{VanityDomain: "acme", Cloud: "govus"}).Endpoints(); !strings.Contains(tok, "zidentitygov.us") || api != "https://api.zscalergov.us" {
		t.Errorf("govus Endpoints = %s %s", tok, api)
	}
}

func TestServiceStatusValues(t *testing.T) {
	for in, want := range map[string]string{"ON": "On", "off": "Off", "Error": "Error", "": "", "n/a": "", `"><img src=x onload=alert(1)>`: "", "Captive Portal": ""} {
		if got := svcValue(in); got != want {
			t.Errorf("svcValue(%q) = %q, want %q", in, got, want)
		}
	}
	m, n, _, err := ParseServiceStatus([]byte("User,Device Hostname,UDID,ZIA Status,ZPA Status,ZDX Status\na,H1,U1,ON,OFF,<b>x</b>\n"))
	if err != nil || n != 1 || m["u1"] != (SvcStatus{ZIA: "On", ZPA: "Off"}) {
		t.Fatalf("%v %d %+v", err, n, m)
	}
}

func TestThinSnapshots(t *testing.T) {
	now := int64(1_800_000_000)
	var all []*Snapshot
	id := int64(0)
	for d := 450; d >= 0; d-- { // four pulls a day for 450 days, one of them failed
		for h := range 4 {
			id++
			all = append(all, &Snapshot{ID: id, TakenAt: now - int64(d)*86400 + int64(h)*3600, OK: h != 3})
		}
	}
	kept := thinSnapshots(all, now)
	var recent, daily, tooOld int
	for _, sn := range kept {
		switch age := (now - sn.TakenAt) / 86400; {
		case age > historyKeepDays:
			tooOld++
		case sn.TakenAt >= now-fullDetailDays*86400:
			recent++
		default:
			daily++
			if !sn.OK {
				t.Fatal("a failed pull was kept from thinned history")
			}
		}
	}
	if tooOld != 0 || recent < fullDetailDays*4 || daily < historyKeepDays-fullDetailDays-2 || daily > historyKeepDays-fullDetailDays+2 {
		t.Fatalf("recent=%d daily=%d tooOld=%d of %d", recent, daily, tooOld, len(all))
	}
}

func TestPageOf(t *testing.T) {
	rows := make([]int, 120)
	for _, c := range []struct {
		off, lim      string
		n, off2, lim2 int
	}{{"", "", 50, 0, 50}, {"100", "50", 20, 100, 50}, {"-5", "9999", 120, 0, 500}, {"500", "10", 0, 120, 10}} {
		p, o, l := pageOf(rows, map[string]string{"offset": c.off, "limit": c.lim})
		if len(p) != c.n || o != c.off2 || l != c.lim2 {
			t.Errorf("pageOf(%q, %q) = %d rows, offset %d, limit %d", c.off, c.lim, len(p), o, l)
		}
	}
}

// ---------------------------------------------------------------- tracker

func demoTracker(t testing.TB, n int) *Tracker {
	t.Helper()
	st, err := NewStore(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	tr := &Tracker{ctx: context.Background(), demo: true, dataDir: t.TempDir(), store: st, wake: make(chan struct{}, 1),
		cfg: NewConfigStore("unused", false), extras: newEnrichStore("", false)}
	tr.demoSrc = NewDemoSource(n, 11)
	at := nowTS()
	tr.store.Ingest(tr.demoSrc.Fetch(at-3600), at-3600, 30, "demo", 1)
	tr.store.Ingest(tr.demoSrc.Fetch(at), at, 30, "demo", 1)
	if _, err := tr.store.SaveCampaign(Campaign{Name: "x", StartedAt: tr.demoSrc.campaignStart, Targets: demoTargets, MatchMode: "at_or_above"}); err != nil {
		t.Fatal(err)
	}
	tr.pullExtras(context.Background(), nil, tr.demoSrc.Fetch(at), at)
	return tr
}

// The reports read campaigns and extras while other requests change them. Run with -race.
func TestConcurrentReadsAndWrites(t *testing.T) {
	tr := demoTracker(t, 300)
	stop := time.Now().Add(300 * time.Millisecond)
	var wg sync.WaitGroup
	run := func(f func(i int)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; time.Now().Before(stop); i++ {
				f(i)
			}
		}()
	}
	run(func(i int) { tr.store.SetTarget("Windows", fmt.Sprintf("5.0.0.%d", i)) })
	run(func(i int) { tr.extras.takeDownload("service_status", nowTS()+int64(i)*90000, false) })
	run(func(int) { tr.Summary("", "") })
	run(func(int) { tr.PostureReport(map[string]string{}, true) })
	run(func(int) { tr.CleanupCandidates(map[string]string{}) })
	run(func(int) { tr.DisableReport(map[string]string{}, true) })
	wg.Wait()
}

func TestEstateIsReusedUntilSomethingChanges(t *testing.T) {
	tr := demoTracker(t, 200)
	c := tr.campaign()
	a, _, _ := tr.estate(c)
	b, _, _ := tr.estate(tr.campaign())
	if &a[0] != &b[0] {
		t.Fatal("the estate was worked out twice with nothing changed")
	}
	if _, err := tr.store.SetTarget("Windows", "9.9.9.9"); err != nil {
		t.Fatal(err)
	}
	d, _, _ := tr.estate(tr.campaign())
	if &a[0] == &d[0] {
		t.Fatal("a target change must rebuild the estate")
	}
	for _, x := range d {
		if x.OS == "Windows" && x.Status == "on_target" {
			t.Fatal("no Windows device can meet 9.9.9.9")
		}
	}
}

func TestReportsAgree(t *testing.T) {
	tr := demoTracker(t, 600)
	sum := tr.Summary("", "")
	kpi := sum["kpi"].(map[string]any)
	active := kpi["active"].(int)
	devs, _, _ := tr.DeviceList(map[string]string{})
	po := tr.PostureReport(map[string]string{}, true)
	osr := tr.OSReport("", "")
	rows, est := tr.EstateList(map[string]string{"state": "active"})
	if len(devs) != active || po["totals"].(map[string]int)["devices"] != active || osr["active"].(int) != active || len(rows) != active {
		t.Fatalf("active devices disagree: summary %d, devices %d, posture %d, os %d, estate %d", active, len(devs),
			po["totals"].(map[string]int)["devices"], osr["active"].(int), len(rows))
	}
	if sn := tr.store.LastSnapshot(true); sn.Physical != est["physical"].(int) || sn.Active != active {
		t.Fatalf("the pull recorded %d devices, %d active; the reports show %d and %d", sn.Physical, sn.Active, est["physical"], active)
	}
	bs := est["by_state"].(map[string]int)
	if bs["active"]+bs["stale"]+bs["not_registered"] != est["physical"].(int) {
		t.Fatalf("estate states do not add up: %v of %v", bs, est["physical"])
	}
	n := 0
	for _, k := range statusKeys {
		n += kpi[k].(int)
	}
	if n != active {
		t.Fatalf("statuses add up to %d, active is %d", n, active)
	}
}

// ---------------------------------------------------------------- API client, pulls, soft remove

// fakeAPI is a minimal OneAPI for tests. It counts calls per endpoint.
type fakeAPI struct {
	mu     sync.Mutex
	calls  map[string]int
	failOS int
	srv    *httptest.Server
}

func newFakeAPI(t *testing.T, devices []map[string]any) *fakeAPI {
	f := &fakeAPI{calls: map[string]int{}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := filepath.Base(r.URL.Path)
		f.mu.Lock()
		f.calls[name]++
		failOS := f.failOS
		f.mu.Unlock()
		switch name {
		case "token":
			io.WriteString(w, `{"access_token":"t","expires_in":3600}`)
		case "getDevices":
			if r.URL.Query().Get("page") != "1" {
				io.WriteString(w, "[]")
				return
			}
			json.NewEncoder(w).Encode(devices)
		case "application-profiles":
			io.WriteString(w, `[{"id":1,"name":"Office","ziaPostureConfigId":7,"ziaPostureProfileName":"Managed"}]`)
		case "downloadServiceStatus":
			io.WriteString(w, "UDID,Hostname,User,ZIA Status,ZPA Status,ZDX Status\nW1,w1,a,ON,OFF,\n")
		case "downloadDisableReasons":
			io.WriteString(w, "User,Hostname,UDID,Service,Disable Reason,Disable Time\na,w1,W1,ZIA,testing,2026-12-10 14:02:11 GMT\n")
		case "removeDevices":
			var body struct {
				OSType int      `json:"osType"`
				UDIDs  []string `json:"udids"`
			}
			json.NewDecoder(r.Body).Decode(&body)
			if body.OSType == failOS {
				http.Error(w, "boom", http.StatusInternalServerError)
				return
			}
			fmt.Fprintf(w, `{"devicesRemoved":%d}`, len(body.UDIDs))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeAPI) count(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[name]
}

func liveTracker(t *testing.T, f *fakeAPI) *Tracker {
	t.Helper()
	tr, err := NewTracker(context.Background(), t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	if err := tr.cfg.Update(func(c *Config) {
		c.ClientID, c.ClientSecret, c.TokenURL, c.APIBase = "id", "secret", f.srv.URL+"/token", f.srv.URL
	}); err != nil {
		t.Fatal(err)
	}
	return tr
}

func staleDevices() []map[string]any {
	old := time.Now().AddDate(0, 0, -100).UTC().Format("2006-01-02 15:04:05")
	return []map[string]any{
		{"udid": "W1", "type": 3, "machineHostname": "w1", "user": "a", "registrationState": "Registered", "last_seen_time": old, "agentVersion": "4.8.0.100"},
		{"udid": "W2", "type": 3, "machineHostname": "w2", "user": "b", "registrationState": "Registered", "last_seen_time": old, "agentVersion": "4.8.0.100"},
		{"udid": "M1", "type": 4, "machineHostname": "m1", "user": "c", "registrationState": "Registered", "last_seen_time": old, "agentVersion": "4.8.0.100"},
	}
}

func TestPullAsksOnlyForWhatItNeeds(t *testing.T) {
	f := newFakeAPI(t, staleDevices())
	tr := liveTracker(t, f)
	if res := tr.Pull(context.Background()); !res.OK || res.Total != 3 {
		t.Fatalf("first pull: %+v", res)
	}
	want := map[string]int{"token": 1, "getDevices": 2, "application-profiles": 5, "downloadServiceStatus": 1, "downloadDisableReasons": 1}
	for k, n := range want {
		if f.count(k) != n {
			t.Errorf("first pull: %s called %d times, want %d", k, f.count(k), n)
		}
	}
	// Saving an unrelated setting must not throw away the sign-in.
	if err := tr.cfg.Update(func(c *Config) { c.IntervalMinutes = 240; c.SetupDone = true }); err != nil {
		t.Fatal(err)
	}
	if res := tr.Pull(context.Background()); !res.OK {
		t.Fatalf("second pull: %+v", res)
	}
	want = map[string]int{"token": 1, "getDevices": 4, "application-profiles": 5, "downloadServiceStatus": 1, "downloadDisableReasons": 1}
	for k, n := range want {
		if f.count(k) != n {
			t.Errorf("after two pulls: %s called %d times, want %d", k, f.count(k), n)
		}
	}
	// Two manual refreshes are allowed today; the fourth download is refused without a call.
	for i := range 3 {
		res := tr.RefreshDownloads(context.Background(), "disable_reasons")
		if ok := res["ok"].(bool); ok != (i < 2) {
			t.Errorf("manual refresh %d: ok=%v", i+1, ok)
		}
	}
	if f.count("downloadDisableReasons") != 3 {
		t.Errorf("disable reasons downloaded %d times, the limit is 3 a day", f.count("downloadDisableReasons"))
	}
}

func TestSoftRemove(t *testing.T) {
	f := newFakeAPI(t, staleDevices())
	tr := liveTracker(t, f)
	if res := tr.Pull(context.Background()); !res.OK {
		t.Fatalf("pull: %+v", res)
	}
	if res := tr.SoftRemove(context.Background(), []string{"W1", "NOT-A-CANDIDATE"}); res["ok"].(bool) || f.count("removeDevices") != 0 {
		t.Fatalf("a device that is not a candidate must stop the run before anything is sent: %v", res)
	}
	f.failOS = 4 // the macOS batch fails
	res := tr.SoftRemove(context.Background(), []string{"W1", "W2", "M1"})
	if res["ok"].(bool) || res["removed"].(int) != 2 || !strings.Contains(res["error"].(string), "2 of 3") {
		t.Fatalf("partial failure must be reported as a failure: %v", res)
	}
	cands, info := tr.CleanupCandidates(map[string]string{})
	if len(cands) != 1 || cands[0].UDID != "M1" || info["recently_requested"].(int) != 2 {
		t.Fatalf("only the failed device should remain a candidate: %+v %v", cands, info["recently_requested"])
	}
	f.failOS = 0
	if res := tr.SoftRemove(context.Background(), []string{"M1"}); !res["ok"].(bool) {
		t.Fatalf("retry: %v", res)
	}
	if cands, _ := tr.CleanupCandidates(map[string]string{}); len(cands) != 0 {
		t.Fatalf("nothing should be left: %+v", cands)
	}
	if hist := tr.extras.get().Removals; len(hist) != 2 || len(hist[0].Errors) != 1 || hist[1].Removed != 1 {
		t.Fatalf("history: %+v", hist)
	}
}

// ---------------------------------------------------------------- web server

func testServer(t *testing.T) (*server, *httptest.Server) {
	t.Helper()
	s := &server{t: demoTracker(t, 100), token: "tok", hosts: []string{"127.0.0.1", "localhost", "::1"}}
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)
	return s, ts
}

func do(t *testing.T, method, url, body string, hdr map[string]string) (int, string, http.Header) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		if k == "Host" {
			req.Host = v
		} else {
			req.Header.Set(k, v)
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

func TestServerGuards(t *testing.T) {
	_, ts := testServer(t)
	if code, _, _ := do(t, "GET", ts.URL+"/api/status", "", map[string]string{"Host": "evil.example"}); code != http.StatusForbidden {
		t.Errorf("a foreign Host header got %d", code)
	}
	if code, _, _ := do(t, "POST", ts.URL+"/api/pull", "{}", nil); code != http.StatusForbidden {
		t.Errorf("a POST with no token got %d", code)
	}
	if code, _, _ := do(t, "POST", ts.URL+"/api/pull", "{}", map[string]string{tokenHeader: "wrong"}); code != http.StatusForbidden {
		t.Errorf("a POST with the wrong token got %d", code)
	}
	if code, _, _ := do(t, "DELETE", ts.URL+"/api/status", "", nil); code != http.StatusMethodNotAllowed {
		t.Errorf("DELETE got %d", code)
	}
	code, body, hdr := do(t, "GET", ts.URL+"/", "", nil)
	csp := hdr.Get("Content-Security-Policy")
	if code != 200 || !strings.Contains(csp, "script-src 'nonce-") || strings.Contains(csp, "script-src 'self' 'unsafe-inline'") {
		t.Errorf("index: %d, policy %q", code, csp)
	}
	if strings.Contains(body, "__CSRF_TOKEN__") || strings.Contains(body, "__CSP_NONCE__") || !strings.Contains(body, `const CSRF = "tok"`) {
		t.Error("the page was served without its token and nonce filled in")
	}
	if strings.Contains(body, "fonts.googleapis.com") || strings.Contains(body, "/static/") {
		t.Error("the page must not load anything from outside the program")
	}
	_, body, _ = do(t, "GET", ts.URL+"/api/status", "", nil)
	if !strings.Contains(body, `"app":"`+appID+`"`) {
		t.Error("status must name the app, so a second copy can recognise it")
	}
}

func TestSettingsValidation(t *testing.T) {
	_, ts := testServer(t)
	post := func(body string) (int, string) {
		code, b, _ := do(t, "POST", ts.URL+"/api/settings", body, map[string]string{tokenHeader: "tok"})
		return code, b
	}
	for _, body := range []string{`{"interval_minutes":5}`, `{"stale_days":31}`, `{"grace_days":-1}`, `{"cleanup_days":44}`, `{"client_secret":"x"}`} {
		if code, b := post(body); code != http.StatusBadRequest {
			t.Errorf("%s got %d %s", body, code, b)
		}
	}
	if code, b := post(`{"interval_minutes":"240","stale_days":14,"grace_days":3.5,"cleanup_days":60,"tour_done":true}`); code != 200 {
		t.Errorf("valid settings got %d %s", code, b)
	}
	// Changing where the saved secret would be sent needs the secret again.
	cur := Config{ClientSecret: "s", VanityDomain: "acme"}
	next := cur
	next.TokenURL = "https://example.org/token"
	if !secretNeeded(cur, next, jsonBody{}) || secretNeeded(cur, next, jsonBody{"client_secret": "s"}) || secretNeeded(cur, cur, jsonBody{}) {
		t.Error("secretNeeded: a new sign-in host needs the secret typed again, and only then")
	}
}

func TestLock(t *testing.T) {
	dir := t.TempDir()
	me := instanceInfo{App: appID, PID: 1, Port: 0, Started: nowTS()}
	release, other, err := acquireLock(dir, me)
	if err != nil || other != nil {
		t.Fatalf("first claim: %v %v", other, err)
	}
	if _, other, err = acquireLock(dir, me); err != nil || other == nil {
		t.Fatalf("a second claim while a headless pull holds the folder must be refused: %v %v", other, err)
	}
	release()
	// A lock left by a process that was killed is replaced: nothing answers on its port.
	stale, _ := json.Marshal(instanceInfo{App: appID, PID: 1, Port: 1, Started: nowTS()})
	if err := os.WriteFile(filepath.Join(dir, lockName), stale, 0o600); err != nil {
		t.Fatal(err)
	}
	release, other, err = acquireLock(dir, me)
	if err != nil || other != nil {
		t.Fatalf("a stale lock should be replaced: %v %v", other, err)
	}
	release()
	if _, err := os.Stat(filepath.Join(dir, lockName)); !os.IsNotExist(err) {
		t.Error("release must remove the lock file")
	}
}

func TestCorruptFilesAreSetAside(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"devices.json", "campaigns.json", "extras.json", "config.json"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("{not json"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := NewTracker(context.Background(), dir, false); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"devices.json", "campaigns.json", "extras.json", "config.json"} {
		m, _ := filepath.Glob(filepath.Join(dir, name+".corrupt-*"))
		if len(m) != 1 {
			t.Errorf("%s should have been set aside, found %v", name, m)
		}
	}
}

func BenchmarkSummary100k(b *testing.B) {
	tr := demoTracker(b, 93000) // about 100,000 records once kiosk and rebuilt-machine duplicates are added
	tr.Summary("", "")
	b.ResetTimer()
	for b.Loop() {
		tr.Summary("", "")
	}
}

func BenchmarkDeviceListSortedByVersion100k(b *testing.B) {
	tr := demoTracker(b, 93000)
	tr.Summary("", "")
	b.ResetTimer()
	for b.Loop() {
		tr.DeviceList(map[string]string{"sort": "agent_version"})
	}
}

func BenchmarkEstateFirstBuild100k(b *testing.B) {
	tr := demoTracker(b, 93000)
	b.ResetTimer()
	for i := 0; b.Loop(); i++ {
		tr.store.SetTarget("Windows", fmt.Sprintf("5.0.0.%d", 1000+i)) // forces a rebuild
		tr.estate(tr.campaign())
	}
}

// The API returns records in no fixed order. The same records must always merge the same way,
// or the snapshot and the reports disagree about how many devices there are.
func TestDedupeDoesNotDependOnOrder(t *testing.T) {
	now := nowTS()
	at := func(daysAgo int64) *int64 { v := now - daysAgo*86400; return &v }
	var ds []Device
	for i := range 40 {
		host, user := fmt.Sprintf("PC-%d", i), fmt.Sprintf("u%d", i)
		// three records per machine name: in use, in use on other hardware, and long quiet
		ds = append(ds,
			Device{UDID: fmt.Sprintf("HWAAAAAA%04d:1", i), Hostname: host, User: user, RegState: "Registered", LastSeen: at(0)},
			Device{UDID: fmt.Sprintf("HWBBBBBB%04d:1", i), Hostname: host, User: user, RegState: "Registered", LastSeen: at(1)},
			Device{UDID: fmt.Sprintf("HWCCCCCC%04d:1", i), Hostname: host, User: user, RegState: "Registered", LastSeen: at(30)},
			Device{UDID: fmt.Sprintf("HWDDDDDD%04d:1", i), Hostname: host, User: user, RegState: "Remove pending", LastSeen: at(60)})
	}
	want := -1
	for round := range 20 {
		rand.Shuffle(len(ds), func(i, j int) { ds[i], ds[j] = ds[j], ds[i] })
		reps, _ := Dedupe(slices.Clone(ds))
		if want < 0 {
			want = len(reps)
		} else if len(reps) != want {
			t.Fatalf("round %d: %d devices, first round gave %d", round, len(reps), want)
		}
	}
	if want != 80 {
		t.Fatalf("each name has two machines in use; the quiet and removed records belong to one of them: got %d, want 80", want)
	}
}
