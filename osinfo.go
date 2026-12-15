package main

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Lifecycle data is built in and dated. Update it with each tool release.
const lifecycleAsOf = "2026-12-14"

// OSInfo is what the OS report knows about one device's operating system.
type OSInfo struct {
	Family  string `json:"os_family"`  // Windows 11, Windows 10, Windows Server 2022, macOS, iOS, Android, Ubuntu
	Release string `json:"os_release"` // 25H2, 27, 16, 24.04 ...
	Label   string `json:"os_label"`   // Windows 11 25H2
	Build   string `json:"os_build"`   // 10.0.26200, 26B131
	Edition string `json:"os_edition"` // Home/Pro or Enterprise (Windows only)
	Status  string `json:"os_support"` // supported, ending_soon, end_of_support, preview, unknown
	Until   string `json:"os_support_until"`
	Note    string `json:"os_support_note"`
	Source  string `json:"os_support_source"`
}

const (
	srcWin11   = "https://learn.microsoft.com/windows/release-health/windows11-release-information"
	srcWin10   = "https://learn.microsoft.com/lifecycle/products/windows-10-home-and-pro"
	srcWin10LT = "https://learn.microsoft.com/windows/release-health/release-information"
	srcServer  = "https://learn.microsoft.com/windows/release-health/windows-server-release-info"
	srcAndroid = "https://source.android.com/docs/security/bulletin"
	srcApple   = "https://support.apple.com/en-us/100100"
	srcUbuntu  = "https://ubuntu.com/about/release-cycle"
)

type winRel struct {
	release      string
	homePro, ent string // end of servicing, ISO date
}

var win11Builds = map[int]winRel{
	22000: {"21H2", "2023-10-10", "2024-10-08"},
	22621: {"22H2", "2024-10-08", "2025-10-14"},
	22631: {"23H2", "2025-11-11", "2026-11-10"},
	26100: {"24H2", "2026-10-13", "2027-10-12"},
	26200: {"25H2", "2027-10-12", "2028-10-10"},
	26300: {"26H2", "2028-10-10", "2029-10-09"},
	28000: {"26H1", "2028-03-14", "2029-03-13"}, // ships only on new devices; not an upgrade from 25H2
}

// ltscRel is a Long-Term Servicing release. These follow their own fixed lifecycle, and the
// IoT Enterprise edition is often supported for longer than the Enterprise one.
type ltscRel struct{ name, ent, iot string }

var win10LTSC = map[int]ltscRel{
	10240: {"LTSB 2015", "2025-10-14", "2025-10-14"},
	14393: {"LTSB 2016", "2026-10-13", "2026-10-13"},
	17763: {"LTSC 2019", "2029-01-09", "2029-01-09"},
	19044: {"LTSC 2021", "2027-01-12", "2032-01-13"},
}

var win11LTSC = map[int]ltscRel{
	26100: {"LTSC 2024", "2029-10-09", "2034-10-10"},
}
var win11ByName = func() map[string]int {
	m := map[string]int{}
	for b, r := range win11Builds {
		m[r.release] = b
	}
	return m
}()

var win10Builds = map[int]string{10240: "1507", 10586: "1511", 14393: "1607", 15063: "1703", 16299: "1709",
	17134: "1803", 17763: "1809", 18362: "1903", 18363: "1909", 19041: "2004", 19042: "20H2", 19043: "21H1",
	19044: "21H2", 19045: "22H2"}

type serverRel struct{ name, until string }

var serverBuilds = map[int]serverRel{
	14393: {"2016", "2027-01-12"}, 17763: {"2019", "2029-01-09"}, 20348: {"2022", "2031-10-14"}, 26100: {"2025", "2034-11-14"},
}

var (
	reBuild   = regexp.MustCompile(`10\.0\.(\d{5})`)
	reRelease = regexp.MustCompile(`\((\d{2}H\d|\d{4})\)`)
	reMajor   = regexp.MustCompile(`(\d+)(?:\.(\d+))?(?:\.(\d+))?`)
	reMacBld  = regexp.MustCompile(`Build ([0-9A-Za-z]+)`)
	reUbuntu  = regexp.MustCompile(`Ubuntu (\d+\.\d+)`)
	reAndroid = regexp.MustCompile(`Android[- ]?(\d+)`)
)

// Apple and Android publish no end dates. Apple patches the current release and, in practice,
// the two before it (macOS) or the one before it (iOS); Android bulletins list the AOSP versions patched.
var macMajors = []int{11, 12, 13, 14, 15, 26, 27}
var iosMajors = []int{15, 16, 17, 18, 26, 27}

const androidOldestPatched = 14

var ubuntuLTS = map[string]serverRel{
	"18.04": {"", "2023-05-31"}, "20.04": {"", "2025-05-31"}, "22.04": {"", "2027-04-30"}, "24.04": {"", "2029-04-30"}, "26.04": {"", "2031-04-30"},
}

// dateStatus turns an end date into a support status. The end date is the last supported day.
func dateStatus(until string, now time.Time) string {
	d, err := time.Parse("2006-01-02", until)
	if err != nil {
		return "unknown"
	}
	end := d.Add(24 * time.Hour)
	switch {
	case !now.Before(end):
		return "end_of_support"
	case end.Sub(now) < 90*24*time.Hour:
		return "ending_soon"
	}
	return "supported"
}

// ltscInfo fills in a Long-Term Servicing release, or reports false when the build is not one.
func ltscInfo(in *OSInfo, build int, iot bool, now time.Time) bool {
	family, src := "Windows 11", srcWin11
	r, ok := win11LTSC[build]
	if !ok {
		family, src = "Windows 10", srcWin10LT
		if r, ok = win10LTSC[build]; !ok {
			return false
		}
	}
	in.Family, in.Release, in.Source = family, r.name, src
	in.Edition, in.Until = "Enterprise LTSC", r.ent
	if iot {
		in.Edition, in.Until = "IoT Enterprise LTSC", r.iot
	}
	in.Status = dateStatus(in.Until, now)
	in.Note = "End of support for the " + in.Edition + " edition."
	return true
}

func majorIndex(list []int, m int) int {
	for i, v := range list {
		if v == m {
			return i
		}
	}
	return -1
}

// ParseOS classifies a device's osVersion string and looks up its support status.
func ParseOS(osName, osVersion string, now time.Time) OSInfo {
	s := strings.TrimSpace(osVersion)
	low := strings.ToLower(s)
	in := OSInfo{Family: osName, Status: "unknown", Build: ""}
	switch osName {
	case "Windows":
		build := 0
		if m := reBuild.FindStringSubmatch(s); m != nil {
			build, _ = strconv.Atoi(m[1])
			in.Build = "10.0." + m[1]
		}
		rel := ""
		if m := reRelease.FindStringSubmatch(s); m != nil {
			rel = m[1]
		}
		ent := strings.Contains(low, "enterprise") || strings.Contains(low, "education") || strings.Contains(low, "iot")
		in.Edition = "Home/Pro"
		if ent {
			in.Edition = "Enterprise/Education"
		}
		ltsc := strings.Contains(low, "ltsc") || strings.Contains(low, "ltsb")
		switch {
		case ltsc && ltscInfo(&in, build, strings.Contains(low, "iot"), now):
			// filled in by ltscInfo
		case strings.Contains(low, "server"):
			in.Edition = ""
			if r, ok := serverBuilds[build]; ok {
				in.Family, in.Release, in.Until, in.Source = "Windows Server "+r.name, r.name, r.until, srcServer
				in.Label = in.Family
				in.Status = dateStatus(r.until, now)
				in.Note = "Extended support end date."
			} else {
				in.Family = "Windows Server"
				in.Note = "Server build not recognised."
			}
		case strings.Contains(low, "windows 11") || build >= 22000:
			in.Family, in.Source = "Windows 11", srcWin11
			if strings.Contains(low, "insider") || (build > 26300 && win11Builds[build].release == "") {
				in.Release, in.Status, in.Note = "Insider Preview", "preview", "Insider Preview build. Not supported for production."
				break
			}
			r, ok := win11Builds[build]
			if !ok && rel != "" {
				r, ok = win11Builds[win11ByName[rel]]
			}
			if !ok {
				in.Release = rel
				in.Note = "The device didn't report its Windows build, so its release can't be checked."
				break
			}
			in.Release = r.release
			in.Until = r.homePro
			if ent {
				in.Until = r.ent
			}
			in.Status = dateStatus(in.Until, now)
			in.Note = "End of servicing for " + in.Edition + " editions."
		case strings.Contains(low, "windows 10") || (build >= 10240 && build < 22000):
			in.Family, in.Source = "Windows 10", srcWin10
			in.Release = win10Builds[build]
			if in.Release == "" {
				in.Release = rel
			}
			in.Until, in.Status = "2025-10-14", "end_of_support"
			in.Note = "Windows 10 support ended Oct 14, 2025. Only devices enrolled in paid Extended Security Updates (22H2 only) still get security fixes."
			if in.Release != "" && in.Release != "22H2" {
				in.Note = "Windows 10 support ended Oct 14, 2025, and this release can't use Extended Security Updates."
			}
		default:
			in.Family = "Windows"
			in.Note = "Windows version not recognised."
		}
	case "macOS":
		in.Source = srcApple
		if m := reMajor.FindStringSubmatch(s); m != nil {
			maj, _ := strconv.Atoi(m[1])
			in.Release = m[1]
			if maj == 10 && m[2] != "" { // Mac OS X 10.x: the second number names the release
				in.Release = "10." + m[2]
			}
			if mb := reMacBld.FindStringSubmatch(s); mb != nil {
				in.Build = mb[1]
			}
			i, last := majorIndex(macMajors, maj), len(macMajors)-1
			switch {
			case maj > 0 && maj < macMajors[0]:
				in.Status, in.Note = "end_of_support", "Apple no longer ships security updates for this release."
			case i == last:
				in.Status, in.Note = "supported", "Current macOS release."
			case i >= last-2 && i >= 0:
				in.Status, in.Note = "supported", "Older release that Apple still patches in practice (Apple publishes no end dates)."
			case i >= 0:
				in.Status, in.Note = "end_of_support", "Apple no longer ships security updates for this release in practice."
			default:
				in.Note = "macOS version not recognised."
			}
		}
		in.Label = "macOS " + in.Release
	case "iOS":
		in.Source = srcApple
		if m := reMajor.FindStringSubmatch(s); m != nil {
			maj, _ := strconv.Atoi(m[1])
			in.Release = m[1]
			if mb := reMacBld.FindStringSubmatch(s); mb != nil {
				in.Build = mb[1]
			}
			i, last := majorIndex(iosMajors, maj), len(iosMajors)-1
			switch {
			case i == last:
				in.Status, in.Note = "supported", "Current iOS release."
			case i == last-1:
				in.Status, in.Note = "supported", "Previous release: Apple ships some security fixes for devices that can't upgrade."
			case i >= 0:
				in.Status, in.Note = "end_of_support", "Two or more releases behind. Apple no longer patches it in practice."
			default:
				in.Note = "iOS version not recognised."
			}
		}
	case "Android":
		in.Source = srcAndroid
		if m := reAndroid.FindStringSubmatch(s); m != nil {
			maj, _ := strconv.Atoi(m[1])
			in.Release = m[1]
			if maj >= androidOldestPatched {
				in.Status, in.Note = "supported", fmt.Sprintf("Listed in current Android security bulletins (Android %d and later).", androidOldestPatched)
			} else {
				in.Status, in.Note = "end_of_support", fmt.Sprintf("Not listed in current Android security bulletins (they cover Android %d and later).", androidOldestPatched)
			}
		}
	case "Linux":
		if m := reUbuntu.FindStringSubmatch(s); m != nil {
			in.Family, in.Release, in.Source = "Ubuntu", m[1], srcUbuntu
			if r, ok := ubuntuLTS[m[1]]; ok {
				in.Until = r.until
				in.Status = dateStatus(r.until, now)
				in.Note = "End of standard support. Ubuntu Pro (ESM) extends security fixes."
			} else {
				in.Note = "Not an LTS release, or not recognised."
			}
		} else {
			in.Family = "Linux"
			in.Note = "Linux distribution not recognised."
		}
	default:
		in.Note = "OS not recognised."
	}
	if in.Label == "" {
		in.Label = strings.TrimSpace(in.Family + " " + in.Release)
		if in.Release == "" {
			in.Label = in.Family + " (release not reported)"
		}
	}
	return in
}
