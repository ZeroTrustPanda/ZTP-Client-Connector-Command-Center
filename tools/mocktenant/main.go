// Mocktenant is a stand-in for the Zscaler OneAPI endpoints that ZTP Client Connector Command
// Center calls. It lets the real pull, export and soft-remove code run on a development
// machine with no tenant, and it counts every call so tests can check that the app asks for
// nothing it does not need.
//
//	go run ./tools/mocktenant --port 8799 --devices 1200
//
// Point the app at it with the two overrides in Settings → Advanced (or in config.json):
//
//	token_url: http://127.0.0.1:8799/oauth2/v1/token
//	api_base:  http://127.0.0.1:8799
//
// Any client ID works with the client secret "mock-secret". Every device is synthetic.
//
// Test controls: GET /_calls returns the call counts, POST /_reset clears them, and
// POST /_fail?os=4 makes removeDevices fail for that OS type (0 clears it).
package main

import (
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const downloadsPerDay = 3 // the real limit on each CSV export

type device struct {
	UDID, User, Host, OSVersion, HW, Version, Policy, State, UPM string
	Type                                                         int
	LastSeen, Registered                                         time.Time
}

type tenant struct {
	mu        sync.Mutex
	devices   []*device
	calls     map[string]int
	downloads map[string][]time.Time
	failOS    int
}

var osVersions = map[int]string{
	1: "Version 27.1.2 (Build 24B90)", 2: "Android-16;arm64-v8a",
	3: "Microsoft Windows 11 Enterprise (25H2) (10.0.26200);64 bit;amd64",
	4: "Version 27.2.1 (Build 26B131) ;arm", 5: "Ubuntu 24.04.3 LTS;x86_64",
}
var oldVersions = map[int]string{1: "4.5.0 (12)", 2: "4.1.0.88", 3: "4.9.0.412 (64-bit)", 4: "4.8.0.150", 5: "3.8.0.102"}
var newVersions = map[int]string{1: "5.0.2 (3)", 2: "4.2.0.174", 3: "5.0.0.1320 (64-bit)", 4: "5.0.0.1018", 5: "4.2.2.154"}
var policies = []string{"Head Office", "Branch Offices", "Contractors", "Shared Kiosks"}
var prefixes = map[int]string{1: "IPH", 2: "AND", 3: "WS", 4: "MAC", 5: "LNX"}

func newTenant(n int) *tenant {
	t := &tenant{calls: map[string]int{}, downloads: map[string][]time.Time{}}
	now := time.Now().UTC()
	types := []int{3, 3, 3, 3, 4, 4, 1, 2, 5, 3}
	for i := range n {
		ty := types[i%len(types)]
		d := &device{
			UDID: fmt.Sprintf("HW%08X:%08X", i, i*7919), User: fmt.Sprintf("user%04d@mock.example", i),
			Host: fmt.Sprintf("MOCK-%s-%04d", prefixes[ty], i), OSVersion: osVersions[ty], HW: fmt.Sprintf("HW%08X", i),
			Version: oldVersions[ty], Policy: policies[i%len(policies)], State: "Registered", Type: ty,
			LastSeen: now.Add(-time.Duration(i%36) * time.Hour), Registered: now.AddDate(0, -6, -(i % 90)),
		}
		if ty == 1 || ty == 2 { // mobile UDIDs have no hardware part
			d.UDID, d.HW = fmt.Sprintf("MOCK-%05d-%08x", i, i*7919), ""
		}
		switch {
		case i%3 != 0: // two thirds have updated
			d.Version = newVersions[ty]
		case i%21 == 0: // some have not checked in for months: cleanup candidates
			d.LastSeen = now.AddDate(0, 0, -(60 + i%90))
		}
		if ty == 3 || ty == 4 {
			if i%5 != 0 {
				d.UPM = "4.6.0.112"
			}
		}
		if i%97 == 0 {
			d.State = "Unregistered"
		}
		t.devices = append(t.devices, d)
		if i%40 == 3 && ty == 3 { // a second user on a shared machine: same hardware, new UDID
			k := *d
			k.UDID, k.User = fmt.Sprintf("%s:%08X", d.HW, i*31+1), fmt.Sprintf("kiosk%04d@mock.example", i)
			t.devices = append(t.devices, &k)
		}
	}
	return t
}

func (t *tenant) count(name string) {
	t.mu.Lock()
	t.calls[name]++
	t.mu.Unlock()
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("encode: %v", err)
	}
}

// authed wraps a handler with the bearer-token check and the call counter.
func (t *tenant) authed(name string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		t.count(name)
		if r.Header.Get("Authorization") != "Bearer mock-token" {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid token"})
			return
		}
		h(w, r)
	}
}

func (t *tenant) token(w http.ResponseWriter, r *http.Request) {
	t.count("token")
	if err := r.ParseForm(); err != nil || r.Form.Get("client_secret") != "mock-secret" || r.Form.Get("client_id") == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"access_token": "mock-token", "expires_in": 3600, "token_type": "Bearer"})
}

func (t *tenant) getDevices(w http.ResponseWriter, r *http.Request) {
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	size, _ := strconv.Atoi(r.URL.Query().Get("pageSize"))
	if page < 1 {
		page = 1
	}
	if size < 1 || size > 5000 {
		size = 50
	}
	const layout = "2006-01-02 15:04:05"
	t.mu.Lock()
	defer t.mu.Unlock()
	out := []map[string]any{}
	for i := (page - 1) * size; i < min(page*size, len(t.devices)); i++ {
		d := t.devices[i]
		out = append(out, map[string]any{
			"udid": d.UDID, "user": d.User, "machineHostname": d.Host, "type": d.Type, "osVersion": d.OSVersion,
			"hardwareFingerprint": d.HW, "agentVersion": d.Version, "policyName": d.Policy, "registrationState": d.State,
			"last_seen_time": d.LastSeen.Format(layout), "registration_time": d.Registered.Format(layout),
			"manufacturer": "Mock Inc.", "upmVersion": d.UPM,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (t *tenant) appProfiles(w http.ResponseWriter, r *http.Request) {
	dt, _ := strconv.Atoi(r.URL.Query().Get("deviceType"))
	out := []map[string]any{}
	if r.URL.Query().Get("page") == "1" || r.URL.Query().Get("page") == "" {
		for i, p := range policies {
			m := map[string]any{"id": dt*100 + i, "name": p, "deviceType": dt}
			if i < 2 {
				m["ziaPostureConfigId"], m["ziaPostureProfileName"] = 900+i, []string{"Managed device", "Branch baseline"}[i]
			}
			out = append(out, m)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// limited enforces the three-a-day limit the real exports have, so a test fails loudly if the
// app ever asks a fourth time.
func (t *tenant) limited(name string, w http.ResponseWriter) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	recent := t.downloads[name][:0]
	for _, at := range t.downloads[name] {
		if time.Since(at) < 24*time.Hour {
			recent = append(recent, at)
		}
	}
	if len(recent) >= downloadsPerDay {
		t.downloads[name] = recent
		t.calls[name+"_over_limit"]++
		w.Header().Set("Retry-After", "3600")
		http.Error(w, `{"message":"Rate limit exceeded"}`, http.StatusTooManyRequests)
		return true
	}
	t.downloads[name] = append(recent, time.Now())
	return false
}

func (t *tenant) serviceStatus(w http.ResponseWriter, _ *http.Request) {
	if t.limited("serviceStatus", w) {
		return
	}
	w.Header().Set("Content-Type", "text/csv")
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"User", "Device Hostname", "UDID", "ZIA Status", "ZPA Status", "ZDX Status"})
	t.mu.Lock()
	defer t.mu.Unlock()
	for i, d := range t.devices {
		zia, zpa, zdx := "ON", "ON", ""
		switch {
		case i%40 == 3:
			zia = "Error"
		case i%25 == 4:
			zia = "OFF"
		}
		if d.Policy == "Contractors" {
			zpa = "OFF"
		}
		if d.UPM != "" {
			zdx = "ON"
		}
		_ = cw.Write([]string{d.User, d.Host, d.UDID, zia, zpa, zdx})
	}
	cw.Flush()
}

func (t *tenant) disableReasons(w http.ResponseWriter, _ *http.Request) {
	if t.limited("disableReasons", w) {
		return
	}
	reasons := []string{"Teams call keeps dropping", "Hotel wifi login page", "", "IT asked me to turn it off", "Can't print to home printer", "Site blocked - need it for work"}
	w.Header().Set("Content-Type", "text/csv")
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"User", "Device Hostname", "UDID", "Platform", "Service", "Disable Reason", "Disable Time"})
	now := time.Now().UTC()
	t.mu.Lock()
	defer t.mu.Unlock()
	for i, d := range t.devices {
		if i%9 != 0 {
			continue
		}
		for k := range 1 + i%4 {
			at := now.Add(-time.Duration(i%600+k*29) * time.Hour)
			_ = cw.Write([]string{d.User, d.Host, d.UDID, strconv.Itoa(d.Type), []string{"ZIA", "ZPA", "ZIA", "ZDX"}[(i+k)%4],
				reasons[(i+k)%len(reasons)], at.Format("2006-01-02 15:04:05") + " GMT"})
		}
	}
	cw.Flush()
}

func (t *tenant) removeDevices(w http.ResponseWriter, r *http.Request) {
	var body struct {
		OSType int      `json:"osType"`
		UDIDs  []string `json:"udids"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"errorMsg": "bad body"})
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.calls["removeDevices_udids"] += len(body.UDIDs)
	if t.failOS != 0 && body.OSType == t.failOS {
		http.Error(w, `{"message":"simulated failure"}`, http.StatusInternalServerError)
		return
	}
	want := map[string]bool{}
	for _, u := range body.UDIDs {
		want[u] = true
	}
	n := 0
	for _, d := range t.devices {
		if want[d.UDID] && d.State == "Registered" {
			d.State = "Removal Pending"
			n++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"devicesRemoved": n})
}

func main() {
	port := flag.Int("port", 8799, "port to listen on (this computer only)")
	n := flag.Int("devices", 1200, "number of synthetic devices")
	flag.Parse()
	t := newTenant(*n)
	const base = "/zcc/papi/public/v1/"
	mux := http.NewServeMux()
	mux.HandleFunc("POST /oauth2/v1/token", t.token)
	mux.HandleFunc("GET "+base+"getDevices", t.authed("getDevices", t.getDevices))
	mux.HandleFunc("GET "+base+"application-profiles", t.authed("appProfiles", t.appProfiles))
	mux.HandleFunc("GET "+base+"downloadServiceStatus", t.authed("serviceStatus", t.serviceStatus))
	mux.HandleFunc("GET "+base+"downloadDisableReasons", t.authed("disableReasons", t.disableReasons))
	mux.HandleFunc("POST "+base+"removeDevices", t.authed("removeDevices", t.removeDevices))
	mux.HandleFunc("GET /_calls", func(w http.ResponseWriter, _ *http.Request) {
		t.mu.Lock()
		defer t.mu.Unlock()
		writeJSON(w, http.StatusOK, t.calls)
	})
	mux.HandleFunc("POST /_reset", func(w http.ResponseWriter, _ *http.Request) {
		t.mu.Lock()
		t.calls = map[string]int{}
		t.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
	mux.HandleFunc("POST /_fail", func(w http.ResponseWriter, r *http.Request) {
		v, _ := strconv.Atoi(r.URL.Query().Get("os"))
		t.mu.Lock()
		t.failOS = v
		t.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]int{"fail_os": v})
	})
	addr := "127.0.0.1:" + strconv.Itoa(*port)
	log.Printf("Mock tenant with %d device records on http://%s (client secret: mock-secret)", len(t.devices), addr)
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	if err := srv.ListenAndServe(); err != nil && !strings.Contains(err.Error(), "closed") {
		log.Fatal(err)
	}
}
