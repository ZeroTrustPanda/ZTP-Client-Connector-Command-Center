package main

import "testing"

func TestParseDisableLong(t *testing.T) {
	b := []byte("\xEF\xBB\xBFUser,Device Hostname,UDID,Platform,Service,Disable Reason,Disable Time\n" +
		"a@x.com,H1,U1,3,ZIA,Teams call dropping,2026-12-10 14:02:11 GMT\n" +
		"b@x.com,H2,U2,Windows,Private Access,,2026-12-11 09:00:00\n")
	ev, _, err := ParseDisableReasons(b)
	if err != nil || len(ev) != 2 {
		t.Fatalf("%v %v", err, ev)
	}
	if ev[0].Service != "ZIA" || ev[0].OS != "Windows" || ev[0].At == 0 || ev[1].Service != "ZPA" || ev[1].Reason != "" {
		t.Fatalf("%+v", ev)
	}
	if reasonTheme(ev[0].Reason) != "meetings" || reasonTheme("") != "none" || reasonTheme("latest build") != "other" {
		t.Fatal("themes")
	}
}

func TestParseDisableWide(t *testing.T) {
	b := []byte("User,Hostname,UDID,ZIA Disable Reason,ZIA Disable Time,ZPA Disable Reason,ZPA Disable Time\n" +
		"a@x.com,H1,U1,hotel wifi,2026-12-10 14:02:11,,\n" +
		"c@x.com,H3,U3,,,printer,2026-12-12 10:00:00\n")
	ev, _, err := ParseDisableReasons(b)
	if err != nil || len(ev) != 2 || ev[0].Service != "ZIA" || ev[1].Service != "ZPA" || ev[1].At == 0 {
		t.Fatalf("%v %+v", err, ev)
	}
}

func TestDownloadBudget(t *testing.T) {
	es := newEnrichStore(t.TempDir(), false)
	now := int64(1_800_000_000)
	if !es.takeDownload("x", now, true) || es.takeDownload("x", now+3600, true) {
		t.Fatal("auto gap")
	}
	if !es.takeDownload("x", now+3600, false) || !es.takeDownload("x", now+7200, false) || es.takeDownload("x", now+7300, false) {
		t.Fatal("daily cap")
	}
	if !es.takeDownload("x", now+86401, false) {
		t.Fatal("frees after 24h")
	}
}
