package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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
	alice["Content-Type"] = "application/json"
	bob := map[string]string{"Tailscale-User-Login": "bob@example.com", "Content-Type": "application/json"}

	if w := do(t, s, "POST", "/api/keys", `{"key":"`+key+`"}`, nil); w.Code != http.StatusForbidden {
		t.Fatalf("no identity: status %d", w.Code)
	}
	if w := do(t, s, "POST", "/api/keys", `{"key":"AAAA"}`, alice); w.Code != http.StatusBadRequest {
		t.Fatalf("short key: status %d", w.Code)
	}
	if w := do(t, s, "POST", "/api/keys", `{"key":"`+key+`"}`, map[string]string{"Tailscale-User-Login": "alice@example.com"}); w.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("form post: status %d", w.Code)
	}
	crossSite := map[string]string{"Tailscale-User-Login": "alice@example.com", "Content-Type": "application/json", "Sec-Fetch-Site": "cross-site"}
	if w := do(t, s, "POST", "/api/keys", `{"key":"`+key+`"}`, crossSite); w.Code != http.StatusForbidden {
		t.Fatalf("cross-site post: status %d", w.Code)
	}
	for range 2 {
		if w := do(t, s, "POST", "/api/keys", `{"key":"`+key+`"}`, alice); w.Code != http.StatusOK {
			t.Fatalf("add: status %d %s", w.Code, w.Body)
		}
	}

	if w := do(t, s, "POST", "/api/keys", `{"key":"`+key+`"}`, bob); w.Code != http.StatusConflict {
		t.Fatalf("same key for another login: status %d", w.Code)
	}
	alias := key[:42] + "B"
	if w := do(t, s, "POST", "/api/keys", `{"key":"`+alias+`"}`, bob); w.Code != http.StatusConflict {
		t.Fatalf("another spelling of the same key: status %d %s", w.Code, w.Body)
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
	if len(list) != 1 || list[0].Name != "Alíce" || len(list[0].Keys) != 1 || list[0].Keys[0].Key != key || list[0].Keys[0].Added != "2026-12-01" {
		t.Fatalf("directory after reload: %+v", list)
	}
}

func TestRemoveKey(t *testing.T) {
	s, _ := testServer(t)
	alice := map[string]string{"Tailscale-User-Login": "alice@example.com", "Content-Type": "application/json"}
	bob := map[string]string{"Tailscale-User-Login": "bob@example.com"}
	k1 := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	k2 := base64.RawURLEncoding.EncodeToString(append(make([]byte, 31), 1))
	for _, k := range []string{k1, k2} {
		if w := do(t, s, "POST", "/api/keys", `{"key":"`+k+`","device":"iPhone"}`, alice); w.Code != http.StatusOK {
			t.Fatalf("add: %d %s", w.Code, w.Body)
		}
	}
	if w := do(t, s, "DELETE", "/api/keys/"+k1, "", bob); w.Code != http.StatusNotFound {
		t.Fatalf("someone else's key: status %d", w.Code)
	}
	crossSite := map[string]string{"Tailscale-User-Login": "alice@example.com", "Sec-Fetch-Site": "cross-site"}
	if w := do(t, s, "DELETE", "/api/keys/"+k1, "", crossSite); w.Code != http.StatusForbidden {
		t.Fatalf("cross-site delete: status %d", w.Code)
	}
	for _, k := range []string{k1, k2} {
		if w := do(t, s, "DELETE", "/api/keys/"+k, "", alice); w.Code != http.StatusOK {
			t.Fatalf("remove: %d %s", w.Code, w.Body)
		}
	}
	if body := do(t, s, "GET", "/api/keys", "", nil).Body.String(); strings.TrimSpace(body) != "[]" {
		t.Fatalf("person with no keys should leave the directory: %s", body)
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

func TestDamagedDayKeyIsReplacedToday(t *testing.T) {
	s, _ := testServer(t)
	path := filepath.Join(s.dir, "days", strconv.FormatInt(s.today(), 10))
	err := os.WriteFile(path, []byte("short"), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	var got struct{ Key string }
	err = json.Unmarshal(do(t, s, "GET", "/api/day", "", nil).Body.Bytes(), &got)
	if err != nil || len(got.Key) != 43 {
		t.Fatalf("today's key after damage: %+v %v", got, err)
	}
}

func TestUnixSocketIsOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no Unix socket permissions on Windows")
	}
	path := filepath.Join(t.TempDir(), "e.sock")
	for range 2 { // the second run replaces the stale socket
		ln, err := listen("unix:" + path)
		if err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("socket mode %v, want 0600", fi.Mode().Perm())
		}
		// Closing a unix listener unlinks the file; keep it to test the
		// stale-socket path.
		ln.(*net.UnixListener).SetUnlinkOnClose(false)
		_ = ln.Close()
	}
}

func TestCryptoSelfTest(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, page := range []string{"index.html", "docs/index.html"} {
		out, err := exec.CommandContext(ctx, node, "crypto_test.mjs", page).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", page, err, out)
		}
	}
}

// The standalone page on GitHub Pages is a separate copy: its crypto must
// not drift from the main page, and its CSP lives in a meta tag that has
// to follow every edit of its script or style.
func TestStandalonePage(t *testing.T) {
	b, err := os.ReadFile("docs/index.html")
	if err != nil {
		t.Fatal(err)
	}
	page := string(b)
	block := func(s string) string {
		return strings.SplitN(strings.SplitN(s, "// crypto:begin", 2)[1], "// crypto:end", 2)[0]
	}
	if block(page) != block(indexHTML) {
		t.Error("docs/index.html crypto block differs from index.html; copy it over")
	}
	want := `<meta http-equiv="Content-Security-Policy" content="` + inlineCSP(page) + "; connect-src 'none'" + `">`
	if !strings.Contains(page, want) {
		t.Errorf("docs/index.html CSP is stale; put this line in its head:\n%s", want)
	}
	if strings.Contains(page, "/api/") {
		t.Error("docs/index.html must not call the server")
	}
}

// An unclosed section nests every later view inside it, and the router,
// which only toggles direct children of main, then shows a blank page.
func TestPageTagsBalanced(t *testing.T) {
	for _, tag := range []string{"section", "div", "p", "button", "nav", "main"} {
		open := strings.Count(indexHTML, "<"+tag+">") + strings.Count(indexHTML, "<"+tag+" ")
		closed := strings.Count(indexHTML, "</"+tag+">")
		if open != closed {
			t.Errorf("<%s>: %d opened, %d closed", tag, open, closed)
		}
	}
}
