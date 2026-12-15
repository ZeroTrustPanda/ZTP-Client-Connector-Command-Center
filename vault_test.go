package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func init() { vaultIters = 2000 } // the real work factor makes every test wait

const testPassword = "correct horse battery"

func dirHolds(t *testing.T, dir string, needles ...string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		b, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		for _, n := range needles {
			if bytes.Contains(b, []byte(n)) {
				return e.Name() + " holds " + n
			}
		}
	}
	return ""
}

func TestVault(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, vaultFile)
	v := NewVault(path, true)
	if v.Exists() || v.Unlocked() || v.Set("k", "x") == nil {
		t.Fatal("a new vault must be absent, locked and refuse writes")
	}
	if !errors.Is(v.Create("too short"), errVaultShort) || v.Exists() {
		t.Fatal("a short password must be refused and leave nothing behind")
	}
	if err := v.Create(testPassword); err != nil {
		t.Fatal(err)
	}
	if err := v.Set(secretClient, "s3cret-value"); err != nil {
		t.Fatal(err)
	}
	if found := dirHolds(t, dir, "s3cret-value", testPassword); found != "" {
		t.Fatal(found)
	}
	if !errors.Is(v.Create(testPassword), errVaultExists) {
		t.Fatal("a second Create must be refused")
	}

	again := NewVault(path, true) // as after a restart
	if !again.Exists() || again.Unlocked() || again.Get(secretClient) != "" {
		t.Fatal("after a restart the vault is there, locked, and gives nothing")
	}
	if !errors.Is(again.Unlock("not the password!"), errVaultPassword) || again.Unlocked() {
		t.Fatal("a wrong password must not unlock")
	}
	if err := again.Unlock(testPassword); err != nil || again.Get(secretClient) != "s3cret-value" {
		t.Fatalf("unlock: %v", err)
	}
	if !errors.Is(again.ChangePassword("not the password!", "another long password"), errVaultPassword) {
		t.Fatal("changing the password needs the current one")
	}
	if err := again.ChangePassword(testPassword, "another long password"); err != nil {
		t.Fatal(err)
	}
	third := NewVault(path, true)
	if third.Unlock(testPassword) == nil || third.Unlock("another long password") != nil || third.Get(secretClient) != "s3cret-value" {
		t.Fatal("only the new password opens the vault after a change")
	}

	// A changed file must not open, even with the right password.
	b, _ := os.ReadFile(path)
	i := bytes.Index(b, []byte(`"data": "`)) + len(`"data": "`)
	b[i] ^= 1
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if NewVault(path, true).Unlock("another long password") == nil {
		t.Fatal("a tampered vault opened")
	}
	if err := third.Reset(); err != nil || third.Exists() {
		t.Fatalf("reset: %v", err)
	}
}

func TestSecretIsNeverWrittenReadable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	cs := NewConfigStore(path, true)
	// No password yet: the secret works for this run but must not reach the disk.
	if err := cs.Update(func(c *Config) { c.ClientID, c.ClientSecret, c.VanityDomain = "id", "s3cret-value", "acme" }); err != nil {
		t.Fatal(err)
	}
	if !cs.Effective().Configured() {
		t.Fatal("the secret should be usable in this run")
	}
	if found := dirHolds(t, dir, "s3cret-value"); found != "" {
		t.Fatal(found)
	}
	if err := cs.vault.Create(testPassword); err != nil {
		t.Fatal(err)
	}
	if err := cs.Protect(); err != nil {
		t.Fatal(err)
	}
	if found := dirHolds(t, dir, "s3cret-value"); found != "" {
		t.Fatal(found)
	}
	after := NewConfigStore(path, true)
	if !after.Locked() || after.Effective().Configured() || !after.SecretStored() {
		t.Fatal("after a restart the secret is saved but locked")
	}
	if err := after.vault.Unlock(testPassword); err != nil || after.Effective().ClientSecret != "s3cret-value" || after.Locked() {
		t.Fatalf("unlock: %v", err)
	}
	if err := after.ForgetSecret(); err != nil || after.SecretStored() || after.vault.Exists() {
		t.Fatalf("forget: %v", err)
	}
}

func TestSecretFromEarlierVersionIsMoved(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	old := `{"client_id":"id","client_secret":"s3cret-value","vanity_domain":"acme","interval_minutes":60}`
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	cs := NewConfigStore(path, true)
	if !cs.LegacySecret() || cs.Locked() || !cs.Effective().Configured() {
		t.Fatal("an old readable secret keeps working and is reported")
	}
	// Saving another setting must not drop it before a password exists.
	if err := cs.Update(func(c *Config) { c.IntervalMinutes = 120 }); err != nil {
		t.Fatal(err)
	}
	if !NewConfigStore(path, true).Effective().Configured() {
		t.Fatal("the old secret was lost by an unrelated save")
	}
	if err := cs.vault.Create(testPassword); err != nil {
		t.Fatal(err)
	}
	if err := cs.Protect(); err != nil {
		t.Fatal(err)
	}
	if found := dirHolds(t, dir, "s3cret-value"); found != "" || cs.LegacySecret() || cs.Effective().ClientSecret != "s3cret-value" {
		t.Fatalf("the secret should now be in the vault only: %s", found)
	}
}

func TestSecretSettingsOverHTTP(t *testing.T) {
	dir := t.TempDir()
	tr, err := NewTracker(context.Background(), dir, false)
	if err != nil {
		t.Fatal(err)
	}
	s, ts := testServer(t)
	s.t = tr
	post := func(path, body string) (int, string) {
		code, b, _ := do(t, "POST", ts.URL+path, body, map[string]string{tokenHeader: "tok"})
		return code, b
	}
	conn := `"vanity_domain":"acme","client_id":"id","client_secret":"s3cret-value"`
	if code, b := post("/api/settings", "{"+conn+"}"); code != http.StatusBadRequest || !strings.Contains(b, "password") {
		t.Fatalf("a secret with no password: %d %s", code, b)
	}
	if code, b := post("/api/settings", "{"+conn+`,"secret_password":"short"}`); code != http.StatusBadRequest || tr.cfg.vault.Exists() {
		t.Fatalf("a short password: %d %s", code, b)
	}
	if code, b := post("/api/settings", "{"+conn+`,"secret_password":"`+testPassword+`"}`); code != 200 {
		t.Fatalf("a secret with a password: %d %s", code, b)
	}
	if found := dirHolds(t, dir, "s3cret-value", testPassword); found != "" {
		t.Fatal(found)
	}
	_, body, _ := do(t, "GET", ts.URL+"/api/settings", "", nil)
	if strings.Contains(body, "s3cret-value") || !strings.Contains(body, `"client_secret_set":true`) || !strings.Contains(body, `"unlocked":true`) {
		t.Fatalf("settings: %s", body)
	}

	// After a restart: locked, a new secret can't be saved, and a new sign-in host still needs the secret.
	tr2, err := NewTracker(context.Background(), dir, false)
	if err != nil {
		t.Fatal(err)
	}
	s.t = tr2
	if _, body, _ = do(t, "GET", ts.URL+"/api/status", "", nil); !strings.Contains(body, `"locked":true`) || !strings.Contains(body, `"configured":false`) {
		t.Fatalf("status after restart: %s", body)
	}
	if res := tr2.Pull(context.Background()); res.OK || !strings.Contains(res.Error, "locked") {
		t.Fatalf("a pull while locked: %+v", res)
	}
	if code, _ := post("/api/settings", `{"client_secret":"other"}`); code != http.StatusLocked {
		t.Fatalf("saving a secret while locked got %d", code)
	}
	if code, b := post("/api/settings", `{"vanity_domain":"elsewhere"}`); code != http.StatusBadRequest || !strings.Contains(b, "secret again") {
		t.Fatalf("moving the sign-in host while locked: %d %s", code, b)
	}
	if code, _ := post("/api/unlock", `{"password":"not the password!"}`); code != http.StatusForbidden {
		t.Fatalf("wrong password got %d", code)
	}
	if code, b := post("/api/unlock", `{"password":"`+testPassword+`"}`); code != 200 || tr2.cfg.Effective().ClientSecret != "s3cret-value" {
		t.Fatalf("unlock: %d %s", code, b)
	}
	if code, b := post("/api/password", `{"current":"`+testPassword+`","new":"a brand new password"}`); code != 200 {
		t.Fatalf("change password: %d %s", code, b)
	}
}

func TestPasswordFromEnvironmentUnlocksAtStart(t *testing.T) {
	dir := t.TempDir()
	cs := NewConfigStore(filepath.Join(dir, "config.json"), true)
	if err := cs.vault.Create(testPassword); err != nil {
		t.Fatal(err)
	}
	if err := cs.Update(func(c *Config) { c.ClientID, c.ClientSecret, c.VanityDomain = "id", "s3cret-value", "acme" }); err != nil {
		t.Fatal(err)
	}
	t.Setenv(passwordEnv, testPassword)
	tr, err := NewTracker(context.Background(), dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if tr.cfg.Locked() || !tr.cfg.Effective().Configured() {
		t.Fatal("the password in the environment should unlock the secret at start")
	}
}
