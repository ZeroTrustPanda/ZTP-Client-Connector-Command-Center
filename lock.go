package main

// One process owns a data folder at a time. The owner writes a lock file that says how to
// reach it, so a second copy can open the running one instead of starting again, and
// --pull-once can ask the running copy to pull instead of writing to the same files.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

const (
	lockName = "command-center.lock"
	// A headless pull holds the lock without a port to check, so its lock is trusted for this
	// long. A real pull finishes well inside it; a lock older than this was left by a crash.
	headlessLockTTL = 30 * time.Minute
)

// instanceInfo is what the lock file holds about the process that owns the data folder.
type instanceInfo struct {
	App     string `json:"app"`
	PID     int    `json:"pid"`
	Port    int    `json:"port"`  // 0 for a headless pull
	Token   string `json:"token"` // the owner's request token, so --pull-once can ask it to pull
	Started int64  `json:"started"`
}

func (i instanceInfo) url() string { return fmt.Sprintf("http://127.0.0.1:%d/", i.Port) }

// acquireLock claims the data folder. If a live process already owns it, that process's
// details are returned and nothing is claimed. A lock left behind by a killed process is replaced.
func acquireLock(dir string, me instanceInfo) (release func(), other *instanceInfo, err error) {
	path := filepath.Join(dir, lockName)
	b, err := json.Marshal(me)
	if err != nil {
		return nil, nil, err
	}
	for range 2 {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_, werr := f.Write(b)
			if cerr := f.Close(); werr == nil {
				werr = cerr
			}
			if werr != nil {
				os.Remove(path)
				return nil, nil, werr
			}
			return func() { os.Remove(path) }, nil, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, nil, err
		}
		var cur instanceInfo
		if raw, rerr := os.ReadFile(path); rerr == nil && json.Unmarshal(raw, &cur) == nil && cur.alive() {
			return nil, &cur, nil
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) { // stale lock
			return nil, nil, err
		}
	}
	return nil, nil, errors.New("could not claim the data folder: another copy keeps starting at the same time")
}

// alive reports whether the process that wrote the lock is still running.
func (i instanceInfo) alive() bool {
	if i.App != appID {
		return false
	}
	if i.Port == 0 {
		return time.Since(time.Unix(i.Started, 0)) < headlessLockTTL
	}
	return isCommandCenter(i.url())
}

// isCommandCenter reports whether a running copy of this app answers at base.
func isCommandCenter(base string) bool {
	cl := http.Client{Timeout: 700 * time.Millisecond}
	resp, err := cl.Get(base + "api/status")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	var st struct {
		App string `json:"app"`
	}
	return resp.StatusCode == http.StatusOK && json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&st) == nil && st.App == appID
}

// delegatePull asks the running copy to pull, waits for it to finish and returns the result.
func delegatePull(ctx context.Context, owner instanceInfo) (IngestResult, error) {
	type status struct {
		Pulling bool      `json:"pulling"`
		Last    *Snapshot `json:"last"`
	}
	cl := http.Client{Timeout: 30 * time.Second}
	get := func() (status, error) {
		var st status
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, owner.url()+"api/status", nil)
		if err != nil {
			return st, err
		}
		resp, err := cl.Do(req)
		if err != nil {
			return st, err
		}
		defer resp.Body.Close()
		return st, json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&st)
	}
	before, err := get()
	if err != nil {
		return IngestResult{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, owner.url()+"api/pull", bytes.NewReader([]byte("{}")))
	if err != nil {
		return IngestResult{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(tokenHeader, owner.Token)
	resp, err := cl.Do(req)
	if err != nil {
		return IngestResult{}, err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK && !before.Pulling {
		return IngestResult{}, fmt.Errorf("the running copy refused the pull (HTTP %d)", resp.StatusCode)
	}
	for {
		if err := sleepCtx(ctx, 2*time.Second); err != nil {
			return IngestResult{}, err
		}
		st, err := get()
		if err != nil {
			return IngestResult{}, err
		}
		if st.Pulling || st.Last == nil || (before.Last != nil && st.Last.ID == before.Last.ID) {
			continue
		}
		l := st.Last
		return IngestResult{OK: l.OK, SnapshotID: l.ID, Total: l.TotalRaw, Physical: l.Physical, Active: l.Active, Error: l.Error}, nil
	}
}
