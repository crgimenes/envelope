package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

func testServer(t *testing.T) (*server, *time.Time) {
	t.Helper()
	s, err := newServer(t.TempDir(), 3, "example.ts.net", "Tailscale-User-Login", "Tailscale-User-Name")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	return s, &now
}

func do(t *testing.T, s *server, method, path, body string, header map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	for k, v := range header {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	s.routes().ServeHTTP(w, r)
	return w
}

func TestPageCSPMatchesInlineScript(t *testing.T) {
	s, _ := testServer(t)
	w := do(t, s, "GET", "/", "", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d", w.Code)
	}
	body := w.Body.String()
	if !strings.Contains(body, `content="example.ts.net"`) {
		t.Fatal("rpid not filled in")
	}
	script, _, _ := strings.Cut(strings.SplitN(body, "<script>", 2)[1], "</script>")
	sum := sha256.Sum256([]byte(script))
	want := "script-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), want) {
		t.Fatalf("CSP %q lacks %q", w.Header().Get("Content-Security-Policy"), want)
	}
}

func TestKeyDirectory(t *testing.T) {
	s, _ := testServer(t)
	key := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	alice := map[string]string{"Tailscale-User-Login": "alice@example.com", "Tailscale-User-Name": "=?utf-8?q?Al=C3=ADce?="}

	if w := do(t, s, "POST", "/api/keys", `{"key":"`+key+`"}`, nil); w.Code != http.StatusForbidden {
		t.Fatalf("no identity: status %d", w.Code)
	}
	if w := do(t, s, "POST", "/api/keys", `{"key":"AAAA"}`, alice); w.Code != http.StatusBadRequest {
		t.Fatalf("short key: status %d", w.Code)
	}
	for range 2 {
		if w := do(t, s, "POST", "/api/keys", `{"key":"`+key+`"}`, alice); w.Code != http.StatusOK {
			t.Fatalf("add: status %d %s", w.Code, w.Body)
		}
	}

	reloaded, err := newServer(s.dir, 3, "", "Tailscale-User-Login", "Tailscale-User-Name")
	if err != nil {
		t.Fatal(err)
	}
	var list []person
	err = json.Unmarshal(do(t, reloaded, "GET", "/api/keys", "", nil).Body.Bytes(), &list)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Name != "Alíce" || len(list[0].Keys) != 1 || list[0].Keys[0] != key {
		t.Fatalf("directory after reload: %+v", list)
	}
}

func TestDayKeysExpire(t *testing.T) {
	s, now := testServer(t)
	var first struct {
		Day int64
		Key string
	}
	err := json.Unmarshal(do(t, s, "GET", "/api/day", "", nil).Body.Bytes(), &first)
	if err != nil || len(first.Key) != 43 {
		t.Fatalf("today: %+v %v", first, err)
	}
	day := "/api/day/" + strconv.FormatInt(first.Day, 10)

	*now = now.Add(48 * time.Hour)
	if w := do(t, s, "GET", day, "", nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), first.Key) {
		t.Fatalf("within window: %d %s", w.Code, w.Body)
	}
	if w := do(t, s, "GET", "/api/day/"+strconv.FormatInt(first.Day+3, 10), "", nil); w.Code != http.StatusNotFound {
		t.Fatalf("future day: %d", w.Code)
	}
	*now = now.Add(24 * time.Hour)
	if w := do(t, s, "GET", day, "", nil); w.Code != http.StatusGone {
		t.Fatalf("after window: %d", w.Code)
	}
}

func TestCryptoSelfTest(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, node, "crypto_test.mjs").CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}
