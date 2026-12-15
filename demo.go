package main

import (
	"fmt"
	"math"
	"math/rand"
	"time"
)

// DemoSource is a synthetic tenant with a rollout in progress. It produces records in the same
// shape as getDevices, so they go through the same parser, dedupe and reports. It includes shared
// kiosks (one machine, several users) and rebuilt VMs (same hostname + user, new hardware ID).
type demoDevice struct {
	udid, user, host, os, osv, hw, policy, base, reg string
	upd, offlineSince                                *int64
	registered, jitter                               int64
}

// DemoSource generates the synthetic tenant used by --demo.
type DemoSource struct {
	campaignStart, historyStart int64
	devices                     []demoDevice
}

var demoTargets = map[string]string{"Windows": "5.0.0.1320 (64-bit)", "macOS": "5.0.0.1018", "iOS": "5.0.2 (3)",
	"Android": "4.2.0.174", "Linux": "4.2.2.154"}

type wv struct {
	v string
	w float64
}

var demoOld = map[string][]wv{
	"Windows": {{"4.10.0.477 (64-bit)", 30}, {"4.9.0.412 (64-bit)", 35}, {"4.7.0.61 (64-bit)", 20}, {"4.5.0.325 (64-bit)", 10}, {"4.4.0.309 (64-bit)", 5}},
	"macOS":   {{"4.10.0.36", 50}, {"4.8.0.150", 30}, {"4.7.0.292", 20}},
	"iOS":     {{"4.5.0 (12)", 60}, {"4.6.1 (4)", 40}},
	"Android": {{"4.1.0.88", 60}, {"4.2.0.150", 40}},
	"Linux":   {{"3.8.0.102", 60}, {"4.2.1.64", 40}},
}
var demoOSV = map[string][]wv{
	"Windows": {
		{"Microsoft Windows 11 Enterprise (25H2) (10.0.26200);64 bit;amd64", 40},
		{"Microsoft Windows 11 Enterprise (24H2) (10.0.26100);64 bit;amd64", 18},
		{"Microsoft Windows 11 Pro (24H2) (10.0.26100);64 bit;amd64", 8},
		{"Microsoft Windows 11 Enterprise (23H2) (10.0.22631);64 bit;amd64", 5},
		{"Microsoft Windows 11 Enterprise (26H2) (10.0.26300);64 bit;amd64", 6},
		{"Microsoft Windows 10 Enterprise (22H2) (10.0.19045);64 bit;amd64", 12},
		{"Microsoft Windows Server 2022 Datacenter (21H2) (10.0.20348);64 bit;amd64", 3},
		{"Microsoft Windows 11 Pro;64 bit;amd64", 4},
		{"Microsoft Windows 11 Pro Insider Preview (26H2) (10.0.26340);64 bit;amd64", 1},
		{"Microsoft Windows 11 Pro (26H1) (10.0.28000);64 bit;arm64", 2},
		{"Microsoft Windows 10 IoT Enterprise LTSC (21H2) (10.0.19044);64 bit;amd64", 2},
	},
	"macOS":   {{"Version 27.2.1 (Build 26B131) ;arm", 45}, {"Version 26.7 (Build 25H40) ;arm", 35}, {"Version 15.7.3 (Build 24G419) ;x86_64", 13}, {"Version 14.8 (Build 23J21) ;x86_64", 7}},
	"iOS":     {{"Version 27.1.2 (Build 24B90)", 55}, {"Version 26.6.1 (Build 23G83)", 35}, {"Version 18.6.2 (Build 22G100)", 10}},
	"Android": {{"Android-16;arm64-v8a", 45}, {"Android-15;arm64-v8a", 30}, {"Android-14;arm64-v8a", 12}, {"Android-13;arm64-v8a", 9}, {"Android-12;arm64-v8a,armeabi-v7a", 4}},
	"Linux":   {{"Ubuntu 24.04.3 LTS;x86_64", 55}, {"Ubuntu 22.04.5 LTS;x86_64", 30}, {"Ubuntu 20.04.6 LTS;x86_64", 15}},
}
var demoOSMix = []wv{{"Windows", 62}, {"macOS", 22}, {"iOS", 8}, {"Android", 5}, {"Linux", 3}}
var demoPolicies = []wv{{"Clinical Workstations", 34}, {"Corporate Laptops", 38}, {"Executives", 6},
	{"Contractors", 12}, {"Shared Kiosks", 10}}
var demoOSType = map[string]int{"iOS": 1, "Android": 2, "Windows": 3, "macOS": 4, "Linux": 5}
var demoHost = map[string]string{"Windows": "WS", "macOS": "MAC", "iOS": "IPH", "Android": "AND", "Linux": "LNX"}

func pick(r *rand.Rand, items []wv) string {
	t := 0.0
	for _, i := range items {
		t += i.w
	}
	x := r.Float64() * t
	for _, i := range items {
		x -= i.w
		if x <= 0 {
			return i.v
		}
	}
	return items[len(items)-1].v
}

func uniform(r *rand.Rand, a, b float64) float64 { return a + r.Float64()*(b-a) }

// NewDemoSource builds n devices (plus kiosk and rebuilt-machine duplicates) from a fixed seed.
func NewDemoSource(n int, seed int64) *DemoSource {
	r := rand.New(rand.NewSource(seed))
	now := nowTS()
	s := now - int64(9.5*86400)
	d := &DemoSource{campaignStart: s, historyStart: s - 2*86400}
	day := func(f float64) int64 { return int64(f * 86400) }
	for i := 0; i < n; i++ {
		osName := pick(r, demoOSMix)
		policy := pick(r, demoPolicies)
		if osName != "Windows" && policy == "Shared Kiosks" {
			policy = "Corporate Laptops"
		}
		hw := fmt.Sprintf("HW%010X", r.Uint64()&0xffffffffff)
		dv := demoDevice{
			user: fmt.Sprintf("user%04d@demo-health.example", i), host: fmt.Sprintf("DEMO-%s-%04d", demoHost[osName], i),
			os: osName, osv: pick(r, demoOSV[osName]), hw: hw, policy: policy,
			base: pick(r, demoOld[osName]), reg: "Registered", jitter: int64(60 + r.Intn(5*3600)),
		}
		dv.udid = fmt.Sprintf("%s:%08X", hw, r.Uint32())
		if osName == "iOS" || osName == "Android" {
			dv.udid = fmt.Sprintf("DEMO-%05d-%08x", i, r.Uint32()) // mobile UDIDs have no hardware part
		}
		x := r.Float64()
		switch {
		case x < 0.06:
			dv.offlineSince = i64p(s - int64(35+r.Intn(105))*86400)
		case x < 0.08:
			dv.reg = "Removal Pending"
		case x < 0.09:
			dv.reg = "Unregistered"
		case x < 0.095:
			dv.reg = "Quarantined"
		}
		u := r.Float64()
		switch {
		case policy == "Executives":
			dv.upd = i64p(s + day(uniform(r, 0.1, 1.2)))
		case u < 0.62:
			dv.upd = i64p(s + day(math.Exp(0.35+0.65*r.NormFloat64())))
		case u < 0.80:
			dv.upd = i64p(s + day(uniform(r, 4, 16)))
		case u < 0.90:
			// stuck: online but never updates
		default:
			if dv.offlineSince == nil {
				dv.offlineSince = i64p(s + day(uniform(r, -1, 6)))
			}
		}
		if policy == "Shared Kiosks" && dv.upd != nil && r.Float64() < 0.5 {
			dv.upd = i64p(*dv.upd + day(uniform(r, 3, 8)))
		}
		dv.registered = s - int64(30+r.Intn(870))*86400
		if r.Float64() < 0.03 {
			dv.registered = s + day(uniform(r, 0, 9))
			dv.upd = i64p(dv.registered)
		}
		d.devices = append(d.devices, dv)

		// shared kiosk: more users on the same machine (same hardware, new UDID per user)
		if policy == "Shared Kiosks" && dv.reg == "Registered" && r.Float64() < 0.45 {
			for k := 1; k <= 1+r.Intn(3); k++ {
				extra := dv
				extra.user = fmt.Sprintf("kiosk%d.user%04d@demo-health.example", k, i)
				extra.udid = fmt.Sprintf("%s:%08X", hw, r.Uint32())
				extra.jitter = dv.jitter + int64(r.Intn(3*86400))
				d.devices = append(d.devices, extra)
			}
		}
		// rebuilt VM / reimaged laptop: an old record under the same hostname + user, new hardware ID
		if (osName == "Windows" || osName == "macOS") && dv.reg == "Registered" && r.Float64() < 0.04 {
			old := dv
			old.hw = fmt.Sprintf("HW%010X", r.Uint64()&0xffffffffff)
			old.udid = fmt.Sprintf("%s:%08X", old.hw, r.Uint32())
			old.upd = nil
			old.offlineSince = i64p(s + day(uniform(r, -6, 2)))
			old.registered = dv.registered - int64(200)*86400
			d.devices = append(d.devices, old)
		}
	}
	return d
}

// Fetch returns the tenant's device list as the API would have answered at the given time.
func (d *DemoSource) Fetch(at int64) []map[string]any {
	const layout = "2006-01-02 15:04:05"
	out := make([]map[string]any, 0, len(d.devices))
	for _, dv := range d.devices {
		if dv.registered > at {
			continue
		}
		ver := dv.base
		if dv.upd != nil && *dv.upd <= at {
			ver = demoTargets[dv.os]
		}
		seen := at - dv.jitter
		if dv.offlineSince != nil && *dv.offlineSince < seen {
			seen = *dv.offlineSince
			if dv.upd != nil && *dv.upd > seen {
				ver = dv.base
			}
		}
		out = append(out, map[string]any{
			"udid": dv.udid, "user": dv.user, "machineHostname": dv.host,
			"type": float64(demoOSType[dv.os]), "osVersion": dv.osv, "hardwareFingerprint": dv.hw,
			"agentVersion": ver, "policyName": dv.policy, "registrationState": dv.reg,
			"last_seen_time":    time.Unix(seen, 0).UTC().Format(layout),
			"registration_time": time.Unix(dv.registered, 0).UTC().Format(layout),
			"manufacturer":      "Demo Inc.", "upmVersion": demoUPM(dv),
		})
	}
	return out
}

// demoUPM gives most desktops the ZDX (UPM) module.
func demoUPM(dv demoDevice) string {
	if dv.os != "Windows" && dv.os != "macOS" {
		return ""
	}
	h := 0
	for _, c := range dv.udid {
		h = (h*31 + int(c)) % 1000
	}
	if h < 780 {
		if dv.os == "Windows" {
			return "4.6.0.112"
		}
		return "4.6.0.98"
	}
	return ""
}
