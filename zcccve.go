package main

import (
	"fmt"
	"regexp"
	"strings"
)

// Built-in list of Zscaler Client Connector security advisories (as of lifecycleAsOf).
// Rules per platform: a device is affected when its ZCC version is below the fix for its
// branch (major.minor); branches older than the oldest fixed branch, or between fixed branches
// with no fix of their own, are affected; branches from UnaffectedFrom up are not.

type zccRule struct {
	Below          string            // simple rule: affected below this version
	Branches       map[string]string // branch "4.7" -> fixed version
	UnaffectedFrom string            // first branch not affected, e.g. "4.10"
	OnlyListed     bool              // branches not listed are not affected
}

// ZCCAdvisory is one published Client Connector security advisory and the versions it affects.
type ZCCAdvisory struct {
	ID        string             `json:"id"`
	CVEs      []string           `json:"cves"`
	Title     string             `json:"title"`
	Severity  string             `json:"severity"`
	Published string             `json:"published"`
	Fix       string             `json:"fix"`
	Source    string             `json:"source"`
	Rules     map[string]zccRule `json:"-"`
}

var zccAdvisories = []ZCCAdvisory{
	{
		ID: "zcc-2026-06", CVEs: []string{"CVE-2026-59568", "CVE-2026-59564", "CVE-2026-59567", "CVE-2026-59565"},
		Title: "Remote code execution, authentication bypass, privilege escalation and kernel crash", Severity: "Critical",
		Published: "2026-08-24", Source: "https://help.zscaler.com/zscaler-client-connector/client-connector-app-release-summary-2026",
		Fix: "Windows 4.6.0.457 / 4.7.0.317 / 4.8.0.232 / 4.9.0.372; macOS 4.5.2.312 / 4.7.0.292 / 4.8.0.191; Linux 3.7.2.64 / 4.2.1.64; Android 4.2; iOS 4.5.1 (or any newer branch)",
		Rules: map[string]zccRule{
			"Windows": {Branches: map[string]string{"4.6": "4.6.0.457", "4.7": "4.7.0.317", "4.8": "4.8.0.232", "4.9": "4.9.0.372"}, UnaffectedFrom: "4.10"},
			"macOS":   {Branches: map[string]string{"4.5": "4.5.2.312", "4.7": "4.7.0.292", "4.8": "4.8.0.191"}, UnaffectedFrom: "4.9"},
			"Linux":   {Branches: map[string]string{"3.7": "3.7.2.64", "4.2": "4.2.1.64"}, UnaffectedFrom: "4.3"},
			"Android": {Below: "4.2"},
			"iOS":     {Below: "4.5.1"},
		},
	},
	{
		ID: "zcc-2025-54983", CVEs: []string{"CVE-2025-54983"}, Title: "Health check port can let traffic bypass forwarding controls",
		Severity: "Medium", Published: "2025", Source: "https://nvd.nist.gov/vuln/detail/CVE-2025-54983",
		Fix:   "Windows 4.6.0.216 / 4.7.0.47 or later",
		Rules: map[string]zccRule{"Windows": {Branches: map[string]string{"4.6": "4.6.0.216", "4.7": "4.7.0.47"}, UnaffectedFrom: "4.8", OnlyListed: true}},
	},
	{
		ID: "zcc-2024-5407", CVEs: []string{"CVE-2024-5407"}, Title: "Privilege escalation through the repair function",
		Severity: "High", Published: "2024", Source: "https://nvd.nist.gov/vuln/detail/CVE-2024-5407",
		Fix:   "Windows 4.4.0.280 or later",
		Rules: map[string]zccRule{"Windows": {Below: "4.4.0.280"}},
	},
	{
		ID: "zcc-2024-win", CVEs: []string{"CVE-2024-23456", "CVE-2024-23457", "CVE-2024-23463", "CVE-2024-23464"},
		Title: "Anti-tampering bypass and protection disablement", Severity: "High", Published: "2024",
		Source: "https://nvd.nist.gov/vuln/detail/CVE-2024-23463", Fix: "Windows 4.2.1 or later",
		Rules: map[string]zccRule{"Windows": {Below: "4.2.1"}},
	},
	{
		ID: "zcc-2024-mac", CVEs: []string{"CVE-2024-23480", "CVE-2024-23482", "CVE-2024-23483", "CVE-2024-23460"},
		Title: "Code execution and privilege escalation on macOS", Severity: "High", Published: "2024",
		Source: "https://nvd.nist.gov/vuln/detail/CVE-2024-23482", Fix: "macOS 4.2.0.241 or later",
		Rules: map[string]zccRule{"macOS": {Below: "4.2.0.241"}},
	},
}

var reBitness = regexp.MustCompile(`(?i)\(\s*(32|64)\s*-?\s*bit\s*\)|\(\s*arm64\s*\)`)

// cleanVersion drops "(64-bit)" style suffixes so they don't read as version numbers.
func cleanVersion(v string) string { return strings.TrimSpace(reBitness.ReplaceAllString(v, "")) }

func lessVer(a, b string) bool { return cmpVersions(a, b) < 0 }

func (r zccRule) affected(version string) bool {
	k := vkey(version)
	if len(k) == 0 {
		return false
	}
	if r.Below != "" {
		return lessVer(version, r.Below)
	}
	minor := 0
	if len(k) > 1 {
		minor = k[1]
	}
	branch := fmt.Sprintf("%d.%d", k[0], minor)
	if fix, ok := r.Branches[branch]; ok {
		return lessVer(version, fix)
	}
	if r.UnaffectedFrom != "" && !lessVer(branch, r.UnaffectedFrom) {
		return false
	}
	if r.OnlyListed {
		return false
	}
	return true // older than every fixed branch, or a branch with no fix
}

// ZCCAdvisoriesFor lists the advisories that apply to one OS + Client Connector version.
func ZCCAdvisoriesFor(osName, version string) []string {
	if version == "" || version == "Unknown" {
		return nil
	}
	var out []string
	for _, a := range zccAdvisories {
		if r, ok := a.Rules[osName]; ok && r.affected(version) {
			out = append(out, a.ID)
		}
	}
	return out
}
