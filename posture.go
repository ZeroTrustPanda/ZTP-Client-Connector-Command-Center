package main

import (
	"slices"
	"sort"
	"strings"
)

// Posture report. The public API does not return posture pass/fail per device, so this shows:
//   1. the Internet & SaaS (ZIA) posture profile each device must pass, through its app profile;
//   2. a baseline this tool checks itself: OS still supported, no known ZCC advisory, ZCC current;
//   3. ZIA / ZPA / ZDX service status and ZDX coverage, when the service status export is readable.

const (
	noPosture      = "(no posture profile attached)"
	unknownPosture = "(app profiles not readable)"
)

// PostureRow is one device on the Posture tab: its required posture profile, the result of
// each baseline check and its service status.
type PostureRow struct {
	UDID      string   `json:"udid"`
	Hostname  string   `json:"hostname"`
	User      string   `json:"user"`
	OS        string   `json:"os"`
	OSLabel   string   `json:"os_label"`
	Policy    string   `json:"policy"`
	Posture   string   `json:"posture"`
	OSCheck   string   `json:"os_check"`  // pass, fail, unknown
	ZCCCheck  string   `json:"zcc_check"` // pass, fail
	CurCheck  string   `json:"cur_check"` // pass, fail, na
	Outcome   string   `json:"outcome"`   // meets, fails, unknown
	Reasons   []string `json:"reasons"`
	ZIA       string   `json:"zia"`
	ZPA       string   `json:"zpa"`
	ZDX       string   `json:"zdx"`
	ZDXModule string   `json:"zdx_module"`
	Version   string   `json:"agent_version"`
	Target    string   `json:"target"`
	LastSeen  *int64   `json:"last_seen"`
}

var outcomeLabels = map[string]string{"meets": "Meets baseline", "fails": "Fails baseline", "unknown": "Can't tell"}
var checkLabels = map[string]string{"pass": "Pass", "fail": "Fail", "unknown": "Unknown", "na": "Not checked"}

func postureRow(a *AnnotatedDevice, e *Enrichment) PostureRow {
	r := PostureRow{UDID: a.UDID, Hostname: a.Hostname, User: a.User, OS: a.OS, OSLabel: orDefault(a.Label, a.OSVersion),
		Policy: a.Policy, Version: a.AgentVersion, ZDXModule: a.UpmVersion, LastSeen: a.LastSeen, Reasons: []string{}}
	if a.Target != nil {
		r.Target = *a.Target
	}
	switch {
	case len(e.Profiles) == 0 && e.ProfilesErr != "":
		r.Posture = unknownPosture
	default:
		if p, ok := e.profileFor(a.OS, a.Policy); ok && p.PostureName != "" {
			r.Posture = p.PostureName
		} else {
			r.Posture = noPosture
		}
	}
	switch a.OSInfo.Status {
	case "supported", "ending_soon":
		r.OSCheck = "pass"
	case "end_of_support", "preview":
		r.OSCheck = "fail"
		why := " is past end of support"
		if a.OSInfo.Status == "preview" {
			why = " is a preview build"
		}
		r.Reasons = append(r.Reasons, orDefault(a.Label, "OS")+why)
	default:
		r.OSCheck = "unknown"
		r.Reasons = append(r.Reasons, "OS build not reported")
	}
	if len(a.Advisories) == 0 {
		r.ZCCCheck = "pass"
	} else {
		r.ZCCCheck = "fail"
		r.Reasons = append(r.Reasons, "ZCC "+a.AgentVersion+" has a known advisory")
	}
	switch a.Status {
	case "on_target", "pending":
		r.CurCheck = "pass"
	case "no_target":
		r.CurCheck = "na"
	default:
		r.CurCheck = "fail"
		r.Reasons = append(r.Reasons, "Behind the target version "+r.Target)
	}
	switch {
	case r.OSCheck == "fail" || r.ZCCCheck == "fail" || r.CurCheck == "fail":
		r.Outcome = "fails"
	case r.OSCheck == "unknown":
		r.Outcome = "unknown"
	default:
		r.Outcome = "meets"
	}
	if s, ok := e.servicesFor(&a.Device); ok {
		r.ZIA, r.ZPA, r.ZDX = s.ZIA, s.ZPA, s.ZDX
	}
	return r
}

type postureGroup struct {
	Posture     string   `json:"posture"`
	AppProfiles []string `json:"app_profiles"`
	Devices     int      `json:"devices"`
	Meets       int      `json:"meets"`
	Fails       int      `json:"fails"`
	Unknown     int      `json:"unknown"`
	OSFail      int      `json:"os_fail"`
	ZCCFail     int      `json:"zcc_fail"`
	CurFail     int      `json:"cur_fail"`
}

type zdxOSRow struct {
	OS        string `json:"os"`
	Devices   int    `json:"devices"`
	Installed int    `json:"installed"`
	On        int    `json:"on"`
	Off       int    `json:"off"`
	Error     int    `json:"error"`
}

// PostureReport covers active physical devices. q: os, policy, posture, outcome, check, service.
func (t *Tracker) PostureReport(q map[string]string, withRows bool) map[string]any {
	c := t.campaign()
	devs, _, snap := t.Annotated(c, q["os"], q["policy"])
	e := t.extras.get()
	all := make([]PostureRow, 0, len(devs))
	for i := range devs {
		all = append(all, postureRow(&devs[i], &e))
	}

	groups := map[string]*postureGroup{}
	gApps := map[string]map[string]bool{}
	tot := map[string]int{}
	svc := map[string]map[string]int{"zia": {}, "zpa": {}, "zdx": {}}
	zdxOS := map[string]*zdxOSRow{}
	for _, r := range all {
		g := groups[r.Posture]
		if g == nil {
			g = &postureGroup{Posture: r.Posture}
			groups[r.Posture] = g
			gApps[r.Posture] = map[string]bool{}
		}
		gApps[r.Posture][r.Policy] = true
		g.Devices++
		tot["devices"]++
		switch r.Outcome {
		case "meets":
			g.Meets++
		case "fails":
			g.Fails++
		default:
			g.Unknown++
		}
		tot[r.Outcome]++
		if r.OSCheck == "fail" {
			g.OSFail++
			tot["os_fail"]++
		} else if r.OSCheck == "unknown" {
			tot["os_unknown"]++
		}
		if r.ZCCCheck == "fail" {
			g.ZCCFail++
			tot["zcc_fail"]++
		}
		if r.CurCheck == "fail" {
			g.CurFail++
			tot["cur_fail"]++
		} else if r.CurCheck == "na" {
			tot["cur_na"]++
		}
		if r.Posture == noPosture {
			tot["no_posture"]++
		}
		svc["zia"][orDefault(r.ZIA, "Unknown")]++
		svc["zpa"][orDefault(r.ZPA, "Unknown")]++
		svc["zdx"][orDefault(r.ZDX, "Unknown")]++
		z := zdxOS[r.OS]
		if z == nil {
			z = &zdxOSRow{OS: r.OS}
			zdxOS[r.OS] = z
		}
		z.Devices++
		if r.ZDXModule != "" {
			z.Installed++
			tot["zdx_installed"]++
		}
		switch r.ZDX {
		case "On":
			z.On++
		case "Off":
			z.Off++
		case "Error":
			z.Error++
		}
	}
	gl := make([]*postureGroup, 0, len(groups))
	for k, g := range groups {
		for a := range gApps[k] {
			g.AppProfiles = append(g.AppProfiles, a)
		}
		slices.Sort(g.AppProfiles)
		gl = append(gl, g)
	}
	sort.Slice(gl, func(i, j int) bool {
		si, sj := strings.HasPrefix(gl[i].Posture, "("), strings.HasPrefix(gl[j].Posture, "(")
		if si != sj {
			return !si
		}
		if gl[i].Devices != gl[j].Devices {
			return gl[i].Devices > gl[j].Devices
		}
		return gl[i].Posture < gl[j].Posture
	})
	zl := []*zdxOSRow{}
	for _, o := range allOS() {
		if z := zdxOS[o]; z != nil {
			zl = append(zl, z)
		}
	}
	postureNames := map[string]bool{}
	for _, p := range e.Profiles {
		if p.PostureName != "" {
			postureNames[p.PostureName] = true
		}
	}
	var asOf *int64
	if snap != nil {
		asOf = i64p(snap.TakenAt)
	}
	sLeft, sNext, _ := e.downloadBudget("service_status", nowTS())
	out := map[string]any{
		"as_of": asOf, "totals": tot, "by_posture": gl, "services": svc, "zdx_by_os": zl,
		"extras": map[string]any{
			"profiles_ok": e.ProfilesErr == "" && e.ProfilesAt > 0, "profiles_error": e.ProfilesErr,
			"profiles_at": e.ProfilesAt, "app_profiles": len(e.Profiles), "posture_profiles": len(postureNames),
			"services_ok": e.ServicesErr == "" && e.ServicesAt > 0, "services_error": e.ServicesErr,
			"services_at": e.ServicesAt, "services_rows": e.ServicesRows, "services_columns": e.ServicesCols,
			"has_target": c != nil && len(c.Targets) > 0, "services_left": sLeft, "services_next_free": sNext, "demo": t.demo,
		},
	}
	if withRows {
		rows := make([]PostureRow, 0, len(all))
		for _, r := range all {
			if q["posture"] != "" && r.Posture != q["posture"] {
				continue
			}
			if q["outcome"] != "" && r.Outcome != q["outcome"] {
				continue
			}
			switch q["check"] {
			case "os_fail":
				if r.OSCheck != "fail" {
					continue
				}
			case "os_unknown":
				if r.OSCheck != "unknown" {
					continue
				}
			case "zcc_fail":
				if r.ZCCCheck != "fail" {
					continue
				}
			case "cur_fail":
				if r.CurCheck != "fail" {
					continue
				}
			case "zdx_missing":
				if r.ZDXModule != "" {
					continue
				}
			}
			if s := q["service"]; s != "" { // e.g. zia:Error
				parts := strings.SplitN(s, ":", 2)
				if len(parts) == 2 {
					v := map[string]string{"zia": r.ZIA, "zpa": r.ZPA, "zdx": r.ZDX}[parts[0]]
					if orDefault(v, "Unknown") != parts[1] {
						continue
					}
				}
			}
			rows = append(rows, r)
		}
		rank := map[string]int{"fails": 0, "unknown": 1, "meets": 2}
		sort.SliceStable(rows, func(i, j int) bool {
			if rank[rows[i].Outcome] != rank[rows[j].Outcome] {
				return rank[rows[i].Outcome] < rank[rows[j].Outcome]
			}
			if len(rows[i].Reasons) != len(rows[j].Reasons) {
				return len(rows[i].Reasons) > len(rows[j].Reasons)
			}
			return strings.ToLower(rows[i].Hostname) < strings.ToLower(rows[j].Hostname)
		})
		out["rows"] = rows
	}
	return out
}
