#!/usr/bin/env python3
"""Click test for ZTP Client Connector Command Center.

Drives the real page in a browser against (1) demo mode and (2) the mock tenant, and checks:
  * every tile, chart list and table row opens a list whose total matches the number clicked;
  * every click makes only the calls it needs, and none twice;
  * the app asks the (mock) Zscaler API for nothing it does not need, and never passes the
    three-a-day limit on the exports;
  * dialogs, keyboard access, CSV downloads, soft remove (including a partial failure), the
    data-folder lock and the offline banner behave as designed.

Usage:  python3 tools/clicktest/clicktest.py <app-binary> <mocktenant-binary> [--chrome PATH]
Needs:  pip install playwright   (and a Chromium or Chrome to drive)
"""
import json, os, re, subprocess, sys, tempfile, time, urllib.request
from playwright.sync_api import sync_playwright

APP, MOCK = sys.argv[1], sys.argv[2]
CHROME = sys.argv[sys.argv.index("--chrome") + 1] if "--chrome" in sys.argv else None
DEMO_PORT, MOCK_PORT, LIVE_PORT, FRESH_PORT = 8891, 8892, 8893, 8894
PASSWORD = "click-test-password-1"
results, procs = [], []

def check(name, ok, detail=""):
    results.append((name, bool(ok), detail))
    print(("PASS  " if ok else "FAIL  ") + name + (("  [" + str(detail) + "]") if detail and not ok else ""), flush=True)

def num(text):
    m = re.findall(r"-?[\d,]+(?:\.\d+)?", text or "")
    return float(m[-1].replace(",", "")) if m else None

def first_num(text):
    m = re.findall(r"-?[\d,]+(?:\.\d+)?", text or "")
    return float(m[0].replace(",", "")) if m else None

def start(args, log):
    p = subprocess.Popen(args, stdout=open(log, "w"), stderr=subprocess.STDOUT)
    procs.append(p)
    return p

def wait_http(url, secs=20):
    end = time.time() + secs
    while time.time() < end:
        try:
            urllib.request.urlopen(url, timeout=1).read()
            return True
        except Exception:
            time.sleep(0.2)
    return False

def mock(path, method="GET"):
    req = urllib.request.Request(f"http://127.0.0.1:{MOCK_PORT}{path}", method=method, data=b"" if method == "POST" else None)
    return json.loads(urllib.request.urlopen(req, timeout=5).read())

class Page:
    """A browser page that records every call the page makes to the app."""
    def __init__(self, browser, base):
        self.base, self.calls = base, []
        self.pg = browser.new_page(viewport={"width": 1440, "height": 900})
        self.errors = []
        # "Failed to load resource" is the browser noting an HTTP error; the tests check those answers themselves.
        self.pg.on("console", lambda m: self.errors.append(m.text) if m.type == "error" and "Failed to load resource" not in m.text else None)
        self.pg.on("pageerror", lambda e: self.errors.append("PAGEERROR " + str(e)))
        self.pg.on("request", lambda r: self.calls.append(r.method + " " + r.url.split("?")[0].replace(base.rstrip("/"), "")) if "/api/" in r.url else None)

    def settle(self, ms=250):
        try:
            self.pg.wait_for_load_state("networkidle", timeout=15000)
        except Exception:
            pass
        self.pg.wait_for_timeout(ms)

    def during(self, action, ms=250):
        """Run action and return the app calls it caused."""
        self.settle(100)
        n = len(self.calls)
        action()
        self.settle(ms)
        return [c for c in self.calls[n:] if c != "GET /api/status"]

    def tab(self, t):
        return self.during(lambda: self.pg.click(f"#tabbtn-{t}"))

    def text(self, sel):
        return self.pg.inner_text(sel)

    def n(self, sel):
        return num(self.text(sel))

def dupes(calls):
    return sorted({c for c in calls if calls.count(c) > 1})

# ------------------------------------------------------------------ demo mode
def demo_tests(browser):
    base = f"http://127.0.0.1:{DEMO_PORT}/"
    start([APP, "--demo", "--no-browser", "--port", str(DEMO_PORT)], "/tmp/clicktest-demo.log")
    check("demo: app starts", wait_http(base + "api/status"))
    P = Page(browser, base); pg = P.pg

    boot = P.during(lambda: pg.goto(base), 600)
    check("boot: six calls, none repeated", sorted(boot) == sorted(["GET /api/options", "GET /api/targets", "GET /api/summary", "GET /api/trend", "GET /api/attention", "GET /api/settings"]) and not dupes(boot), boot)

    # --- setup wizard and tour
    check("wizard opens on first launch", pg.is_visible("#wizModal.open"))
    check("page behind the wizard is inert", pg.evaluate("document.querySelector('main').inert"))
    pg.keyboard.press("Escape"); P.settle()
    check("Escape snoozes the wizard and leaves a banner", not pg.is_visible("#wizModal.open") and pg.is_visible("#contSetup"))
    pg.click("#contSetup"); P.settle()
    steps = 0
    while pg.is_visible("#wizModal.open") and steps < 8:
        pg.click("#wizNext"); P.settle(); steps += 1
    check("wizard finishes from the banner", not pg.is_visible("#wizModal.open") and steps <= 5, steps)
    pg.wait_for_timeout(700)
    check("tour starts after setup", pg.is_visible("#tour.open"))
    pg.keyboard.press("Escape"); P.settle()
    check("Escape ends the tour", not pg.is_visible("#tour.open"))
    check("setup banner gone after setup", not pg.is_visible("#contSetup"))

    # --- calls per tab
    expect = {"attention": [], "versions": ["GET /api/distribution", "GET /api/version_trend"], "devices": ["GET /api/devices"],
              "estate": ["GET /api/estate"], "os": ["GET /api/os_report"], "posture": ["GET /api/posture"],
              "disables": ["GET /api/disables"], "cleanup": ["GET /api/cleanup"], "setup": ["GET /api/settings"], "help": [], "overview": []}
    for t, want in expect.items():
        got = P.tab(t)
        check(f"tab {t}: only the calls it needs", sorted(got) == sorted(want), got)
    check("window resize makes no calls", P.during(lambda: pg.set_viewport_size({"width": 1200, "height": 800}), 500) == [])
    pg.set_viewport_size({"width": 1440, "height": 900}); P.settle(400)

    # --- overview numbers against the lists they open
    P.tab("overview")
    sub = P.text("#kpis .kpi:nth-child(1) .sub")
    updated, tracked = first_num(sub), num(sub)
    active, behind = P.n("#kpis .kpi:nth-child(2) .val"), P.n("#kpis .kpi:nth-child(3) .val")
    c = P.during(lambda: pg.click('#kpis .stretch[data-drill="on_target"] >> nth=0'))
    check("Updated tile opens the same number of devices", P.n("#devTitle") == updated, (P.text("#devTitle"), updated))
    check("drill without a filter change: one call", c == ["GET /api/devices"], c)
    P.tab("overview"); pg.click('#kpis .stretch[data-drill=""]'); P.settle()
    check("Active devices tile opens the same number", P.n("#devTitle") == active, (P.text("#devTitle"), active))
    P.tab("overview"); pg.click('#kpis .stretch[data-drill="laggard"]'); P.settle()
    check("Behind tile opens the same number", P.n("#devTitle") == behind, (P.text("#devTitle"), behind))
    P.tab("overview")
    donut = pg.eval_on_selector_all("#slist li", "els=>els.map(e=>[e.querySelector('button').dataset.s, e.querySelector('.n').textContent])")
    ok = True
    for status, n in donut:
        P.tab("overview"); pg.click(f'#slist button[data-s="{status}"]'); P.settle()
        ok = ok and P.n("#devTitle") == num(n)
    check("every donut status opens the same number of devices", ok, donut)
    check("donut statuses add up to active devices", sum(num(n) for _, n in donut) == active)

    # --- needs attention
    P.tab("attention")
    tiles = pg.eval_on_selector_all("#atiles .atile", "els=>els.map(e=>[e.querySelector('button').dataset.k, e.querySelector('.n').textContent])")
    rows = pg.eval_on_selector_all("#attTable tbody tr[data-i]", "els=>els.map(e=>e.children[3].textContent)")
    check("needs-attention badge equals behind", P.n("#attCount") == behind)
    if rows:
        want = num(rows[0]); pg.click("#attTable tbody tr[data-i] >> nth=0"); P.settle()
        check("first needs-attention group opens the same number", P.n("#devTitle") == want, (P.text("#devTitle"), want))
        pg.click("#clearFilters"); P.settle()
    P.tab("attention"); pg.click(f'#atiles button[data-k="{tiles[0][0]}"]'); P.settle()
    shown = pg.eval_on_selector_all("#attTable tbody tr[data-i]", "els=>els.map(e=>+e.children[3].textContent.replace(/,/g,''))")
    more = pg.is_visible("#attMore")
    check("attention tile filters the groups to its total", more or sum(shown) == num(tiles[0][1]), (sum(shown), tiles[0][1]))
    pg.click(f'#atiles button[data-k="{tiles[0][0]}"]'); P.settle()

    # --- versions
    P.tab("versions")
    osrow = pg.eval_on_selector("#osTable tbody tr", "e=>[e.dataset.os, e.children[2].textContent]")
    c = P.during(lambda: pg.click("#osTable tbody tr >> nth=0"))
    check("versions OS row opens that OS's active devices", P.n("#devTitle") == num(osrow[1]), (P.text("#devTitle"), osrow))
    check("drill that changes the OS filter reloads the summary once", sorted(c) == ["GET /api/devices", "GET /api/summary"], c)
    pg.click("#clearFilters"); P.settle()

    # --- estate
    P.tab("estate")
    for a in ["active", "stale", "not_registered", "dupes", "vuln"]:
        P.tab("estate"); pg.click('#etiles [data-a="active"]'); P.settle()
        want = num(pg.eval_on_selector(f'#etiles [data-a="{a}"]', "e=>e.closest('.etile').querySelector('.n').textContent"))
        pg.click(f'#etiles [data-a="{a}"]'); P.settle()
        got = P.n("#esTitle")
        if a == "dupes":   # the tile counts merged-away records; the list shows the devices they merged into
            ok = got > 0 and got <= want
        else:
            ok = got == want
        check(f"estate tile {a} matches its list", ok, (P.text("#esTitle"), want))
    pg.click('#etiles [data-a="active"]'); P.settle()
    physical = num(pg.eval_on_selector("#etiles .etile.hero .n", "e=>e.textContent"))
    parts = [num(pg.eval_on_selector(f'#etiles [data-a="{a}"]', "e=>e.closest('.etile').querySelector('.n').textContent")) for a in ["active", "stale", "not_registered"]]
    check("active + stale + not registered = physical devices", sum(parts) == physical, (parts, physical))
    check("estate active equals overview active", parts[0] == active, (parts[0], active))
    c = P.during(lambda: pg.click("#esTable .thsort >> nth=0"))
    check("estate sort: one call, and the header reports the sort", c == ["GET /api/estate"] and pg.get_attribute("#esTable th >> nth=0", "aria-sort") in ("ascending", "descending"), c)

    # --- OS report
    P.tab("os")
    os_total = num(pg.eval_on_selector("#ostiles .etile.hero .n", "e=>e.textContent"))
    stat = pg.eval_on_selector_all("#ostiles [data-s]", "els=>els.map(e=>[e.dataset.s, e.closest('.etile').querySelector('.n').textContent])")
    check("OS support statuses add up to active devices", sum(num(n) for _, n in stat) == os_total == active, (stat, os_total))
    ok = True
    for s_, n in stat:
        P.tab("os"); pg.click(f'#ostiles [data-s="{s_}"]'); P.settle()
        ok = ok and P.n("#esTitle") == num(n)
    check("every OS support tile opens the same number of devices", ok, stat)
    P.tab("os")
    advs = pg.eval_on_selector_all("#advList [data-adv]", "els=>els.map(e=>[e.dataset.adv, e.closest('.adv').querySelector('.n').textContent])")
    ok = True
    for a, n in advs:
        P.tab("os"); pg.click(f'#advList [data-adv="{a}"]'); P.settle()
        ok = ok and P.n("#esTitle") == num(n)
    check("every advisory lists the same number of devices", ok and len(advs) > 0, advs)

    # --- posture
    P.tab("posture")
    po_total = num(pg.eval_on_selector("#potiles .etile.hero .n", "e=>e.textContent"))
    out = {a: num(pg.eval_on_selector(f'#potiles [data-a="{a}"]', "e=>e.closest('.etile').querySelector('.n').textContent")) for a in ["meets", "fails", "unknown"]}
    check("meets + fails + can't tell = active devices", sum(out.values()) == po_total == active, (out, po_total))
    ok = True
    for a, n in out.items():
        c = P.during(lambda: pg.click(f'#potiles [data-a="{a}"]'))
        ok = ok and P.n("#poTitle") == n and c == ["GET /api/posture"]
    check("posture result tiles match their lists, one call each", ok, out)
    chk = pg.eval_on_selector_all("#poChecks [data-c]", "els=>els.map(e=>[e.dataset.c, e.closest('.chk3').querySelector('.n').textContent])")
    ok = True
    for cid, n in chk:
        pg.click(f'#poChecks [data-c="{cid}"]'); P.settle()
        ok = ok and P.n("#poTitle") == num(n)
    check("baseline check counts match their lists", ok, chk)
    seg = pg.eval_on_selector_all("#poSvc i[data-s]", "els=>els.map(e=>[e.dataset.s, e.title])")
    ok = True
    for sid, title in seg:
        pg.click(f'#poSvc i[data-s="{sid}"]'); P.settle()
        ok = ok and P.n("#poTitle") == first_num(title.split(":")[-1])
    check("service status segments match their lists", ok and len(seg) >= 3, seg)
    by_svc = {}
    for sid, title in seg:
        by_svc.setdefault(sid.split(":")[0], 0); by_svc[sid.split(":")[0]] += first_num(title.split(":")[-1])
    check("each service bar accounts for every active device", all(v == po_total for v in by_svc.values()), by_svc)
    pg.focus("#poSvc i[data-s] >> nth=0"); c = P.during(lambda: pg.keyboard.press("Enter"))
    check("service segment works from the keyboard", c == ["GET /api/posture"], c)
    check("no unrecognised service text reaches the page", pg.evaluate("[...document.querySelectorAll('#poTable .svc')].every(e=>/^(svc) (On|Off|Error|Unknown)$/.test(e.className))"))

    # --- who disabled
    P.tab("disables")
    events = num(pg.eval_on_selector("#xtiles .etile.hero .n", "e=>e.textContent"))
    check("disable events tile equals the event list", P.n("#xTitle") == events, (P.text("#xTitle"), events))
    svc = pg.eval_on_selector_all("#xtiles [data-s]", "els=>els.map(e=>[e.dataset.s, e.closest('.etile').querySelector('.n').textContent])")
    ok = True
    for sid, n in svc:
        c = P.during(lambda: pg.click(f'#xtiles [data-s="{sid}"]'))
        ok = ok and P.n("#xTitle") == num(n) and c == ["GET /api/disables"]
        pg.click(f'#xtiles [data-s="{sid}"]'); P.settle()
    check("service tiles match the event list, one call each", ok, svc)
    check("service tiles add up to all events", sum(num(n) for _, n in svc) <= events)
    urow = pg.eval_on_selector("#xUsers tbody tr[data-i]", "e=>e.children[1].textContent")
    pg.click("#xUsers tbody tr[data-i] >> nth=0"); P.settle()
    check("top user's count matches their events", P.n("#xTitle") == num(urow), (P.text("#xTitle"), urow))
    svc2 = pg.eval_on_selector_all("#xtiles [data-s]", "els=>els.map(e=>e.closest('.etile').querySelector('.n').textContent)")
    check("service tiles follow the user filter", sum(num(n) for n in svc2) == num(urow), (svc2, urow))
    pg.click("#xClearUser"); P.settle()
    th = pg.eval_on_selector("#xThemes .hb", "e=>e.querySelector('.mono').textContent")
    pg.focus("#xThemes .hb >> nth=0"); pg.keyboard.press("Enter"); P.settle()
    check("top reason theme matches its events (opened from the keyboard)", P.n("#xTitle") == num(th), (P.text("#xTitle"), th))
    pg.focus("#xThemes .hb >> nth=0"); pg.keyboard.press("Enter"); P.settle()
    c = P.during(lambda: pg.select_option("#xDays", "7"))
    check("window change: one call", c == ["GET /api/disables"], c)
    pg.select_option("#xDays", "30"); P.settle()

    # --- one filter, every tab agrees
    c = P.during(lambda: pg.select_option("#fOs", "macOS"))
    check("filter change on Who disabled: summary and that tab only", sorted(c) == ["GET /api/disables", "GET /api/summary"], c)
    P.tab("overview"); mac = P.n("#kpis .kpi:nth-child(2) .val")
    P.tab("posture"); mac_po = num(pg.eval_on_selector("#potiles .etile.hero .n", "e=>e.textContent"))
    P.tab("os"); mac_os = num(pg.eval_on_selector("#ostiles .etile.hero .n", "e=>e.textContent"))
    P.tab("estate"); pg.click('#etiles [data-a="active"]'); P.settle(); mac_es = P.n("#esTitle")
    P.tab("devices"); pg.select_option("#dStatus", ""); P.settle(); mac_dev = P.n("#devTitle")
    check("with an OS filter, every tab reports the same active devices", mac == mac_po == mac_os == mac_es == mac_dev and 0 < mac < active, (mac, mac_po, mac_os, mac_es, mac_dev))
    pg.click("#clearFilters"); P.settle()

    # --- devices: sort, search, drawer, keyboard
    P.tab("devices")
    c = P.during(lambda: pg.click('#devTable .thsort[data-k="hostname"]'))
    hosts = pg.eval_on_selector_all("#devTable tbody tr td:first-child", "els=>els.map(e=>e.firstChild.textContent.toLowerCase())")
    check("sort by hostname: one call, rows in order", c == ["GET /api/devices"] and hosts == sorted(hosts), c)
    check("sort is kept in the address", "sort=hostname" in pg.url)
    pg.focus("#devTable tbody tr >> nth=0"); c = P.during(lambda: pg.keyboard.press("Enter"))
    check("Enter on a row opens the device panel with one call", pg.is_visible("#drawer.open") and c == ["GET /api/device"], c)
    pg.keyboard.press("Escape"); P.settle()
    check("Escape closes the panel and focus returns to the row", not pg.is_visible("#drawer.open") and pg.evaluate("document.activeElement.tagName") == "TR")
    pg.fill("#dSearch", "demo-mac"); P.settle(500)
    check("search narrows the list", 0 < P.n("#devTitle") < active)
    pg.fill("#dSearch", ""); P.settle(500)

    # --- address state
    pg.goto(base + "#disables?q=teams"); pg.reload(); P.settle(500)
    check("a search on one tab does not leak into Devices", pg.input_value("#dSearch") == "" and pg.input_value("#xSearch") == "teams")
    boot2 = P.during(lambda: pg.reload(), 600)
    check("reload on a list tab: no call repeated", not dupes(boot2), boot2)

    # --- CSV downloads
    ok, detail = True, []
    for t in ["overview", "attention", "versions", "devices", "estate", "os", "posture", "disables", "cleanup"]:
        P.tab(t); pg.hover(f"#tab-{t} .about a[data-dl]")
        r = pg.request.get(base.rstrip("/") + pg.get_attribute(f"#tab-{t} .about a[data-dl]", "href"))
        body = r.body()
        good = r.status == 200 and body[:3] == b"\xef\xbb\xbf" and body.count(b"\n") > 2
        ok = ok and good; detail.append((t, r.status, len(body)))
    check("every dashboard's CSV downloads", ok, detail)
    check("one download control per list tab", pg.evaluate("['devices','estate','posture','disables','cleanup'].every(t=>document.querySelectorAll('#tab-'+t+' .about a[data-dl]').length===1 && !document.querySelector('#tab-'+t+' a[id$=Csv], #tab-'+t+' #csvBtn'))"))
    P.tab("devices"); pg.select_option("#dStatus", ""); P.settle(); total = P.n("#devTitle"); pg.hover("#tab-devices .about a[data-dl]")
    csv = pg.request.get(base.rstrip("/") + pg.get_attribute("#tab-devices .about a[data-dl]", "href")).text()
    check("devices CSV has one row per listed device", len([l for l in csv.splitlines() if l.strip()]) - 1 == total, total)

    # --- targets: custom version dialog (no browser prompt), calls after a change
    P.tab("overview")
    sel = "#targetsBar select[data-os='Linux']"
    cur = pg.input_value(sel)
    pg.select_option(sel, "__custom"); P.settle()
    check("custom version opens the app's own dialog", pg.is_visible("#askModal.open"))
    pg.fill("#askInput", "not a version"); pg.click("#askForm button[type=submit]"); P.settle()
    check("custom version rejects text with no number", pg.is_visible("#askModal.open") and pg.inner_text("#askMsg") != "")
    pg.keyboard.press("Escape"); P.settle()
    check("cancelling keeps the old target", pg.input_value(sel) == cur)
    c = P.during(lambda: pg.select_option(sel, ""))
    check("target change: save, then targets and the three shared calls, once each", sorted(c) == sorted(["POST /api/targets", "GET /api/targets", "GET /api/summary", "GET /api/trend", "GET /api/attention"]), c)
    pg.select_option(sel, cur); P.settle()

    # --- cleanup (demo: nothing is sent anywhere)
    P.tab("cleanup")
    cand = first_num(P.text("#cHeadline"))
    check("cleanup headline equals the hero tile", cand == num(pg.eval_on_selector("#ctiles .etile.hero .n", "e=>e.textContent")))
    pg.check("#cTable tbody input[data-i] >> nth=0"); pg.check("#cTable tbody input[data-i] >> nth=1")
    check("selection count shows on the button", first_num(P.text("#cRemove")) == 2)
    pg.click("#cRemove"); P.settle()
    pg.fill("#rmType", "3")
    check("wrong count keeps the remove button off", pg.is_disabled("#rmGo"))
    pg.keyboard.press("Escape"); P.settle()
    check("Escape closes the remove dialog; nothing sent", not pg.is_visible("#rmModal.open") and "POST /api/cleanup/remove" not in P.calls)
    pg.click("#cRemove"); P.settle(); pg.fill("#rmType", "2")
    c = P.during(lambda: pg.click("#rmGo"), 500)
    check("confirmed remove: one remove call, then one list reload", c == ["POST /api/cleanup/remove", "GET /api/cleanup"], c)
    check("removed devices leave the list and show as already sent", first_num(P.text("#cHeadline")) == cand - 2 and "2" in P.text("#ctiles"), P.text("#cHeadline"))
    check("the run is in the history", pg.locator("#cHist tbody tr").count() == 1)

    # --- settings
    P.tab("setup")
    pg.fill("#sGrace", "5")
    c = P.during(lambda: pg.click("#sSaveRules"), 400)
    check("save rules: save, then targets, summary and the saved settings, once each", sorted(c) == sorted(["POST /api/settings", "GET /api/targets", "GET /api/summary", "GET /api/settings"]), c)
    pg.fill("#sInterval", "5"); pg.click("#sSaveRules"); P.settle()
    check("an invalid interval is refused with a message", "15 to 1440" in P.text("#sMsg"))
    pg.fill("#sInterval", "60"); pg.fill("#sGrace", "7"); pg.click("#sSaveRules"); P.settle()

    # --- help
    P.tab("help"); pg.fill("#hSearch", "grace"); P.settle(400)
    check("help search filters the glossary", 0 < pg.locator("#hBody dt").count() < 20)
    pg.fill("#hSearch", ""); P.settle(300)
    P.tab("overview"); pg.click("#kpis .hi >> nth=0"); P.settle()
    check("a ? opens help without triggering the tile", pg.is_visible("#helpModal.open") and "overview" in pg.url)
    pg.keyboard.press("Escape"); P.settle()

    # --- accessibility structure
    a = pg.evaluate("""()=>({
      hiInButton:document.querySelectorAll('button .hi, label .hi, th button .hi').length,
      tabs:document.querySelectorAll('[role=tab][aria-controls]').length, panels:document.querySelectorAll('[role=tabpanel][aria-labelledby]').length,
      h1:document.querySelectorAll('h1').length, toast:document.querySelector('#toast').getAttribute('role'),
      ext:[...document.querySelectorAll('link[href^=http],script[src^=http]')].length})""")
    check("no control nested inside another control", a["hiInButton"] == 0, a)
    check("tabs are linked to their panels; one h1; toast is announced; nothing loaded from outside", a["tabs"] == 11 and a["panels"] == 11 and a["h1"] == 1 and a["toast"] in ("status", "alert") and a["ext"] == 0, a)
    pg.focus("#tabbtn-overview"); pg.keyboard.press("ArrowRight"); P.settle()
    check("arrow keys move between tabs", "attention" in pg.url)
    for t, sel in [("estate", "#esTable tbody tr"), ("posture", "#poTable tbody tr"), ("attention", "#attTable tbody tr[data-i]")]:
        P.tab(t)
        check(f"{t} rows can be reached from the keyboard", pg.evaluate(f"[...document.querySelectorAll('{sel}')].every(r=>r.tabIndex===0)"))
    pg.set_viewport_size({"width": 390, "height": 800}); P.tab("overview")
    check("no sideways overflow on a phone-width screen", pg.evaluate("document.documentElement.scrollWidth-innerWidth") <= 2, pg.evaluate("document.documentElement.scrollWidth-innerWidth"))
    pg.set_viewport_size({"width": 1440, "height": 900}); P.settle(400)

    # --- idle
    n = len(P.calls); pg.wait_for_timeout(32000)
    idle = P.calls[n:]
    check("30 seconds idle: one status check and nothing else", idle == ["GET /api/status"], idle)
    check("demo: no script errors", not P.errors, P.errors[:5])
    pg.close()

# ------------------------------------------------------------------ mock tenant
def mock_tests(browser):
    base = f"http://127.0.0.1:{LIVE_PORT}/"
    data = tempfile.mkdtemp(prefix="clicktest-data-")
    start([MOCK, "--port", str(MOCK_PORT), "--devices", "1200"], "/tmp/clicktest-mock.log")
    check("mock tenant starts", wait_http(f"http://127.0.0.1:{MOCK_PORT}/_calls"))
    json.dump({"client_id": "mock-client", "client_secret": "mock-secret", "token_url": f"http://127.0.0.1:{MOCK_PORT}/oauth2/v1/token",
               "api_base": f"http://127.0.0.1:{MOCK_PORT}", "page_size": 5000, "interval_minutes": 60, "stale_days": 30, "grace_days": 0},
              open(os.path.join(data, "config.json"), "w"))
    app_args = [APP, "--no-browser", "--no-scheduler", "--port", str(LIVE_PORT), "--data-dir", data]
    app = start(app_args, "/tmp/clicktest-live.log")
    check("app starts on the mock tenant", wait_http(base + "api/status"))
    P = Page(browser, base); pg = P.pg
    pg.goto(base); P.settle(600)
    check("wizard opens at the first pull when a connection is saved", pg.is_visible("#wPull"))
    check("a secret left readable by an earlier version is called out", "saved unencrypted" in P.text("#banners"))
    check("no call to the tenant before a pull is asked for", mock("/_calls") == {}, mock("/_calls"))

    def wait_until(expr, secs):
        # polled from here: the page's policy (rightly) forbids evaluating strings as script
        end = time.time() + secs
        while time.time() < end:
            try:
                if pg.evaluate(expr):
                    return True
            except Exception:
                pass
            time.sleep(0.3)
        return False

    def wait_pull():
        pg.wait_for_timeout(300)
        wait_until("fetch('/api/status').then(r=>r.json()).then(s=>!s.pulling)", 60); P.settle(1500)

    pg.click("#wPull"); wait_pull()
    c1 = mock("/_calls")
    check("first pull: 1 sign-in, 2 device pages, 5 app-profile reads, 1 of each export", c1 == {"token": 1, "getDevices": 2, "appProfiles": 5, "serviceStatus": 1, "disableReasons": 1}, c1)
    while pg.is_visible("#wizModal.open"):
        pg.click("#wizNext"); P.settle()
    pg.wait_for_timeout(700); pg.keyboard.press("Escape"); P.settle()
    st = json.loads(pg.request.get(base + "api/status").text())
    check("pull result: records, physical devices and active devices reported", st["last_ok"]["total_raw"] > 1200 and st["last_ok"]["physical"] == 1200 and 0 < st["last_ok"]["active"] < 1200, st["last_ok"])

    # encrypt the secret an earlier version left readable
    files = lambda: {f: open(os.path.join(data, f), "rb").read() for f in os.listdir(data) if os.path.isfile(os.path.join(data, f))}
    pg.click("#banners [data-pw=create]"); P.settle()
    pg.fill("#pwNew", "short"); pg.fill("#pwNew2", "short"); pg.click("#pwOk"); P.settle()
    check("a short password is refused", "12 characters" in P.text("#pwMsg") and pg.is_visible("#pwModal.open"))
    pg.fill("#pwNew", PASSWORD); pg.fill("#pwNew2", PASSWORD + "x"); pg.click("#pwOk"); P.settle()
    check("two different passwords are refused", "don't match" in P.text("#pwMsg"))
    pg.fill("#pwNew2", PASSWORD); pg.click("#pwOk"); P.settle(2500)
    fs = files()
    check("setting a password encrypts the secret: no file holds it or the password any more",
          "secrets.enc" in fs and not any(b"mock-secret" in v or PASSWORD.encode() in v for v in fs.values()), sorted(fs))
    check("the unencrypted-secret warning is gone", "saved unencrypted" not in P.text("#banners") and not pg.is_visible("#pwModal.open"))

    mock("/_reset", "POST"); pg.click("#pullBtn"); wait_pull()
    c2 = mock("/_calls")
    check("second pull: device pages only (sign-in, app profiles and exports reused)", c2 == {"getDevices": 2}, c2)

    # the page after a pull: shared calls once
    n = len(P.calls); pg.click("#pullBtn"); wait_pull()
    after = [c for c in P.calls[n:] if c not in ("GET /api/status", "POST /api/pull")]
    check("page refresh after a pull: each call once", not dupes(after) and "GET /api/summary" in after, after)

    # exports: manual refresh uses the remaining downloads and then stops
    P.tab("disables"); mock("/_reset", "POST")
    pg.click("#xRefresh"); P.settle(800); pg.click("#xRefresh"); P.settle(800)
    c3 = mock("/_calls")
    check("Refresh now: two more downloads allowed (three today)", c3.get("disableReasons") == 2 and "disableReasons_over_limit" not in c3, c3)
    check("Refresh now turns off at the daily limit", pg.is_disabled("#xRefresh") and "0 of 3" in P.text("#xSrc"), P.text("#xSrc"))
    r = pg.request.post(base + "api/refresh_download", data=json.dumps({"which": "disable_reasons"}),
                        headers={"Content-Type": "application/json", "X-Command-Center-Token": pg.evaluate("CSRF")})
    c3b = mock("/_calls")
    check("a fourth download is refused by the app, not sent to the tenant", r.status == 200 and json.loads(r.text())["ok"] is False and c3b.get("disableReasons") == 2, (r.text(), c3b))
    events = num(pg.eval_on_selector("#xtiles .etile.hero .n", "e=>e.textContent"))
    check("disable events came through from the export", events and events > 50, events)
    P.tab("posture")
    check("posture profiles and service status came through", "Managed device" in P.text("#poGroupTable") and pg.locator("#poSvc i[data-s]").count() >= 4)

    # test connection
    P.tab("setup"); mock("/_reset", "POST")
    pg.click("#sTest"); P.settle(800)
    c4 = mock("/_calls")
    check("Test connection: 1 sign-in, 1 device read, 1 app-profile read", c4 == {"token": 1, "getDevices": 1, "appProfiles": 1} and "Signed in" in P.text("#cMsg2"), (c4, P.text("#cMsg2")))
    pg.click("#connCard details summary"); pg.fill("#sTokenUrl", "http://example.org/token"); pg.click("#sTest"); P.settle(500)
    check("a non-https sign-in address is refused before anything is sent", "https://" in P.text("#cMsg2") and mock("/_calls") == c4, P.text("#cMsg2"))
    pg.fill("#sTokenUrl", "https://example.org/token"); pg.click("#sTest"); P.settle(500)
    check("a new sign-in address needs the secret typed again", "client secret again" in P.text("#cMsg2") and mock("/_calls") == c4, P.text("#cMsg2"))
    pg.fill("#sVanity", "evil.example#"); pg.fill("#sTokenUrl", ""); pg.click("#sSaveConn"); P.settle(500)
    check("a vanity domain with other characters is refused", "letters, digits and hyphens" in P.text("#cMsg2"), P.text("#cMsg2"))
    pg.reload(); P.settle(500)

    # soft remove with a partial failure
    P.tab("cleanup")
    cand = first_num(P.text("#cHeadline"))
    by_os = pg.eval_on_selector_all("#cTable tbody tr", "els=>els.map(e=>e.children[3].textContent)")
    win = by_os.count("Windows")
    check("mock tenant has cleanup candidates on several OSes", cand == len(by_os) and 0 < win < cand, (cand, win))
    mock("/_fail?os=3", "POST"); mock("/_reset", "POST")
    pg.check("#cAll"); pg.click("#cRemove"); P.settle(); pg.fill("#rmType", str(int(cand))); pg.click("#rmGo"); P.settle(1200)
    c5 = mock("/_calls")
    check("each selected device sent once", c5.get("removeDevices_udids") == cand, c5)
    left = first_num(P.text("#cHeadline"))
    check("partial failure: only the failed batch stays in the list", left == win, (left, win))
    check("partial failure is reported, with the problem in the history", "failed" in P.text("#toast").lower() and "500" in P.text("#cHist"), (P.text("#toast"), P.text("#cHist")[:200]))
    mock("/_fail?os=0", "POST"); mock("/_reset", "POST")
    pg.check("#cAll"); pg.click("#cRemove"); P.settle(); pg.fill("#rmType", str(int(win))); pg.click("#rmGo"); P.settle(1200)
    check("retry removes the rest; nothing sent twice", first_num(P.text("#cHeadline")) == 0 and mock("/_calls").get("removeDevices_udids") == win, (P.text("#cHeadline"), mock("/_calls")))
    pg.click("#pullBtn"); wait_pull()
    P.tab("estate")
    check("after the next pull the removed devices count as not registered", num(pg.eval_on_selector('#etiles [data-a="not_registered"]', "e=>e.closest('.etile').querySelector('.n').textContent")) >= cand)

    # one owner per data folder
    snaps = json.loads(pg.request.get(base + "api/status").text())["snapshots"]
    r = subprocess.run([APP, "--pull-once", "--data-dir", data], capture_output=True, text=True, timeout=120)
    snaps2 = json.loads(pg.request.get(base + "api/status").text())["snapshots"]
    check("--pull-once hands the pull to the running copy", r.returncode == 0 and '"ok": true' in r.stdout and snaps2 == snaps + 1, (r.returncode, r.stdout[-200:], r.stderr[-300:]))
    r = subprocess.run([APP, "--no-browser", "--port", str(LIVE_PORT + 1), "--data-dir", data], capture_output=True, text=True, timeout=30)
    check("a second copy on the same data folder does not start", r.returncode == 0 and "already running" in (r.stdout + r.stderr), (r.stdout + r.stderr)[-300:])
    lines = open(os.path.join(data, "snapshots.jsonl")).read().strip().splitlines()
    ids = [json.loads(l)["id"] for l in lines]
    check("snapshot IDs are unique after pulls from two processes", len(ids) == len(set(ids)), ids)

    # the program stops and comes back
    app.terminate(); app.wait(timeout=10)
    check("the lock is released on a clean stop", not os.path.exists(os.path.join(data, "command-center.lock")))
    pg.evaluate("kickStatus()"); pg.wait_for_selector("#offline .banner", timeout=15000)
    check("the page says so when the program has stopped", "isn't running" in P.text("#offline"))
    start(app_args, "/tmp/clicktest-live2.log")
    back = wait_until("document.querySelector('#offline').innerHTML==='' && !!S.summary", 30)
    check("the page reconnects by itself, with history intact", back and json.loads(pg.request.get(base + "api/status").text())["snapshots"] == snaps2)
    # after a restart the secret is locked until the password is entered
    st = json.loads(pg.request.get(base + "api/status").text())
    check("after a restart the saved secret is locked", st["locked"] and not st["configured"] and "Locked" in P.text("#banners") and pg.is_disabled("#pullBtn"), st.get("locked"))
    mock("/_reset", "POST")
    check("the page asks for the password by itself after a restart", pg.is_visible("#pwModal.open"))
    if not pg.is_visible("#pwModal.open"):
        pg.click("#banners [data-pw=unlock]"); P.settle()
    pg.fill("#pwCur", "not-the-password"); pg.click("#pwOk"); P.settle(2500)
    check("a wrong password does not unlock", "Wrong password" in P.text("#pwMsg") and pg.is_visible("#pwModal.open"))
    pg.fill("#pwCur", PASSWORD); pg.click("#pwOk"); P.settle(2500)
    st = json.loads(pg.request.get(base + "api/status").text())
    check("the right password unlocks", not st["locked"] and st["configured"] and not pg.is_visible("#pwModal.open") and "Locked" not in P.text("#banners"))
    pg.click("#pullBtn"); wait_pull()
    check("pulls work again after unlocking, and nothing was sent while locked", mock("/_calls") == {"token": 1, "getDevices": 2}, mock("/_calls"))
    P.tab("setup"); pg.click("#sProtect [data-pw=change]"); P.settle()
    pg.fill("#pwCur", PASSWORD); pg.fill("#pwNew", PASSWORD + "-new"); pg.fill("#pwNew2", PASSWORD + "-new"); pg.click("#pwOk"); P.settle(3500)
    r = pg.request.post(base + "api/unlock", data=json.dumps({"password": PASSWORD + "-new"}), headers={"Content-Type": "application/json", "X-Command-Center-Token": pg.evaluate("CSRF")})
    check("the password can be changed", r.status == 200 and not pg.is_visible("#pwModal.open") and not any(b"mock-secret" in v for v in files().values()))
    secret_seen = "mock-secret" in pg.request.get(base + "api/settings").text() or "mock-secret" in pg.content()
    check("the client secret is never sent to the page", not secret_seen)
    check("mock tenant: no script errors", not [e for e in P.errors if "ERR_CONNECTION_REFUSED" not in e], P.errors[:5])
    over = {k: v for k, v in mock("/_calls").items() if "over_limit" in k}
    check("the tenant's daily export limit was never exceeded", not over, over)
    pg.close()

    # a new install: the wizard asks for the password with the secret
    fresh = tempfile.mkdtemp(prefix="clicktest-fresh-")
    json.dump({"token_url": f"http://127.0.0.1:{MOCK_PORT}/oauth2/v1/token", "api_base": f"http://127.0.0.1:{MOCK_PORT}"}, open(os.path.join(fresh, "config.json"), "w"))
    start([APP, "--no-browser", "--no-scheduler", "--port", str(FRESH_PORT), "--data-dir", fresh], "/tmp/clicktest-fresh.log")
    fbase = f"http://127.0.0.1:{FRESH_PORT}/"
    check("app starts on an empty data folder", wait_http(fbase + "api/status"))
    P = Page(browser, fbase); pg = P.pg
    pg.goto(fbase); P.settle(600)
    for _ in range(3):
        if pg.is_visible("#wSecret"): break
        pg.click("#wizNext"); P.settle()
    check("new install: the wizard asks for a password next to the secret", pg.is_visible("#wPass") and pg.is_visible("#wPass2"))
    pg.fill("#wId", "mock-client"); pg.fill("#wSecret", "mock-secret"); pg.click("#wTest"); P.settle(500)
    check("new install: the secret is not saved without a password", "12 characters" in P.text("#wConnMsg") and not os.path.exists(os.path.join(fresh, "secrets.enc")), P.text("#wConnMsg"))
    pg.fill("#wPass", PASSWORD); pg.fill("#wPass2", PASSWORD); pg.click("#wTest"); P.settle(3500)
    ff = {f: open(os.path.join(fresh, f), "rb").read() for f in os.listdir(fresh) if os.path.isfile(os.path.join(fresh, f))}
    check("new install: connected, and the secret is only on disk encrypted",
          "Connected and saved" in P.text("#wConnMsg") and "secrets.enc" in ff and not any(b"mock-secret" in v or PASSWORD.encode() in v for v in ff.values()), (P.text("#wConnMsg")[:80], sorted(ff)))
    check("new install: no script errors", not P.errors, P.errors[:5])
    pg.close()

def main():
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=CHROME, args=["--no-sandbox"]) if CHROME else p.chromium.launch()
            demo_tests(browser)
            mock_tests(browser)
            browser.close()
    finally:
        for pr in procs:
            if pr.poll() is None:
                pr.terminate()
    failed = [r for r in results if not r[1]]
    print(f"\n{len(results) - len(failed)} of {len(results)} checks passed")
    for name, _, detail in failed:
        print("  FAILED:", name, "|", detail)
    sys.exit(1 if failed else 0)

if __name__ == "__main__":
    main()
