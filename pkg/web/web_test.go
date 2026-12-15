package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cr4n5/HDU-KillCourse/config"
)

func setupWebTestDir(t *testing.T) {
	t.Helper()
	tmpDir := t.TempDir()
	t.Setenv("APPDATA", tmpDir)
	t.Setenv("XDG_CONFIG_HOME", tmpDir)
	t.Setenv("HOME", tmpDir)

	origWd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd failed: %v", err)
	}
	if err := os.Chdir(tmpDir); err != nil {
		t.Fatalf("Chdir failed: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(origWd)
	})
}

func TestIsAllowedHostAndOrigin(t *testing.T) {
	if !isAllowedHost("127.0.0.1:6688", 6688) || !isAllowedHost("localhost:6688", 6688) {
		t.Fatalf("expected loopback hosts to be allowed")
	}
	if isAllowedHost("evil.com:6688", 6688) || isAllowedHost("192.168.1.5:6688", 6688) {
		t.Fatalf("expected non-loopback hosts to be rejected")
	}

	req, _ := http.NewRequest(http.MethodPost, "http://127.0.0.1:6688/saveConfig", nil)
	req.Header.Set("Origin", "https://evil.com")
	if isAllowedOrigin(req, 6688) {
		t.Fatalf("expected cross-origin Origin header to be rejected")
	}
	req.Header.Set("Origin", "http://127.0.0.1:6688")
	if !isAllowedOrigin(req, 6688) {
		t.Fatalf("expected matching loopback Origin header to be allowed")
	}
}

func TestWebServerAuthRedactionAndShutdown(t *testing.T) {
	setupWebTestDir(t)

	if err := os.WriteFile(filepath.Join(".", "config.json"), []byte(`{
		"cas_login": {"username": "22019999", "password": "SuperSecretPassword", "dingDingQrLoginEnabled": "0", "level": "0"},
		"newjw_login": {"username": "", "password": "", "level": "1"},
		"cookies": {"JSESSIONID": "cookie-secret", "route": "route-secret", "enabled": "1"},
		"time": {"XueNian": "2024", "XueQi": "1"},
		"course": {"(2024-2025-1)-C2092011-01": "1"},
		"wait_course": {"interval": 60, "enabled": "0"},
		"smtp_email": {"host": "smtp.qq.com", "username": "", "password": "", "to": "", "enabled": "0"},
		"start_time": "2024-07-25 12:00:00"
	}`), 0600); err != nil {
		t.Fatalf("WriteFile config.json failed: %v", err)
	}

	baseURL, authToken, stopWeb, err := startWebServer("127.0.0.1", 16688)
	if err != nil {
		t.Fatalf("startWebServer failed: %v", err)
	}
	defer stopWeb()

	parsedBase, err := url.Parse(baseURL)
	if err != nil {
		t.Fatalf("url.Parse failed: %v", err)
	}
	var portNum int
	if _, err := fmt.Sscanf(parsedBase.Port(), "%d", &portNum); err != nil {
		t.Fatalf("parse port failed: %v", err)
	}

	unauthClient := &http.Client{}

	// Unauthenticated requests must be rejected.
	resp, err := unauthClient.Get(baseURL + "/getConfig")
	if err != nil {
		t.Fatalf("unauthenticated GET /getConfig failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated /getConfig, got %d", resp.StatusCode)
	}

	// Host header DNS rebinding check.
	reqHost, _ := http.NewRequest(http.MethodGet, baseURL+"/getConfig", nil)
	reqHost.Host = fmt.Sprintf("attacker.example:%d", portNum)
	hostResp, err := unauthClient.Do(reqHost)
	if err != nil {
		t.Fatalf("DNS rebinding test request failed: %v", err)
	}
	hostResp.Body.Close()
	if hostResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for non-loopback Host header, got %d", hostResp.StatusCode)
	}

	// CSRF / missing X-Requested-With check on POST /saveConfig.
	reqCSRF, _ := http.NewRequest(http.MethodPost, baseURL+"/saveConfig", bytes.NewBufferString("{}"))
	reqCSRF.Header.Set("X-Auth-Token", authToken)
	csrfResp, err := unauthClient.Do(reqCSRF)
	if err != nil {
		t.Fatalf("CSRF test request failed: %v", err)
	}
	csrfResp.Body.Close()
	if csrfResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when X-Requested-With is missing, got %d", csrfResp.StatusCode)
	}

	// Authenticate via one-time token URL and follow redirect into session cookie.
	jar, _ := cookiejar.New(nil)
	authClient := &http.Client{Jar: jar}
	pageResp, err := authClient.Get(baseURL + "/?token=" + authToken)
	if err != nil {
		t.Fatalf("authenticated GET /?token failed: %v", err)
	}
	pageBody, _ := io.ReadAll(pageResp.Body)
	pageResp.Body.Close()
	if pageResp.StatusCode != http.StatusOK || !strings.Contains(string(pageBody), "HDU-KillCourse") {
		t.Fatalf("expected 200 HTML page after token login, got %d", pageResp.StatusCode)
	}

	// Authenticated /getConfig must redact saved secrets.
	cfgResp, err := authClient.Get(baseURL + "/getConfig")
	if err != nil {
		t.Fatalf("authenticated GET /getConfig failed: %v", err)
	}
	cfgBytes, _ := io.ReadAll(cfgResp.Body)
	cfgResp.Body.Close()
	if cfgResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for authenticated /getConfig, got %d", cfgResp.StatusCode)
	}
	if strings.Contains(string(cfgBytes), "SuperSecretPassword") || strings.Contains(string(cfgBytes), "cookie-secret") {
		t.Fatalf("GET /getConfig leaked sensitive credentials")
	}

	var webCfg WebConfig
	if err := json.Unmarshal(cfgBytes, &webCfg); err != nil {
		t.Fatalf("Unmarshal WebConfig failed: %v", err)
	}
	if !webCfg.CasPasswordSet || !webCfg.CookiesSet || webCfg.CasLogin.Password != "" {
		t.Fatalf("unexpected redacted WebConfig flags/fields: %+v", webCfg)
	}

	// Saving with KeepCasPassword/KeepCookies preserves existing encrypted credentials.
	webCfg.KeepCasPassword = true
	webCfg.KeepCookies = true
	payload, err := json.Marshal(webCfg)
	if err != nil {
		t.Fatalf("Marshal WebConfig failed: %v", err)
	}
	saveReq, _ := http.NewRequest(http.MethodPost, baseURL+"/saveConfig", bytes.NewReader(payload))
	saveReq.Header.Set("Content-Type", "application/json")
	saveReq.Header.Set("X-Requested-With", "HDU-KillCourse")
	saveResp, err := authClient.Do(saveReq)
	if err != nil {
		t.Fatalf("authenticated POST /saveConfig failed: %v", err)
	}
	saveBody, _ := io.ReadAll(saveResp.Body)
	saveResp.Body.Close()
	if saveResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on POST /saveConfig, got %d (%s)", saveResp.StatusCode, string(saveBody))
	}

	afterCfg, err := config.InitCfg()
	if err != nil {
		t.Fatalf("config.InitCfg after /saveConfig failed: %v", err)
	}
	if afterCfg.CasLogin.Password != "SuperSecretPassword" || afterCfg.Cookies.JSESSIONID != "cookie-secret" {
		t.Fatalf("expected existing secrets to be preserved and encrypted on disk")
	}

	// Shutdown stops accepting new connections.
	stopWeb()
	if _, err := authClient.Get(baseURL + "/"); err == nil {
		t.Fatalf("expected connection failure after stopWeb")
	}
}
