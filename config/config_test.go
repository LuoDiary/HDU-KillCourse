package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iancoleman/orderedmap"
)

func withTempWorkDir(t *testing.T) string {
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
	return tmpDir
}

func TestSaveConfigEncryptsAtRestAndInitCfgMigrates(t *testing.T) {
	tmpDir := withTempWorkDir(t)

	courses := orderedmap.New()
	courses.Set("(2024-2025-1)-C2092011-01", "1")

	cfg := &Config{
		CasLogin: CasLogin{
			Username: "22010001",
			Password: "MyCasSecretPassword",
			Level:    "0",
		},
		NewjwLogin: NewjwLogin{
			Username: "22010001",
			Password: "MyNewjwPassword",
			Level:    "1",
		},
		Cookies: Cookies{
			JSESSIONID: "secret-jsession-id",
			Route:      "secret-route",
			Enabled:    "1",
		},
		Time: Time{
			XueNian: "2024",
			XueQi:   "1",
		},
		Course: courses,
		SmtpEmail: SmtpEmail{
			Host:     "smtp.qq.com",
			Username: "user@qq.com",
			Password: "smtp-auth-code",
			To:       "to@qq.com",
			Enabled:  "1",
		},
		StartTime: "2024-07-25 12:00:00",
	}

	if err := SaveConfig(cfg); err != nil {
		t.Fatalf("SaveConfig failed: %v", err)
	}

	// In-memory cfg must remain usable in plaintext.
	if cfg.CasLogin.Password != "MyCasSecretPassword" {
		t.Fatalf("SaveConfig mutated in-memory password")
	}

	raw, err := os.ReadFile(filepath.Join(tmpDir, "config.json"))
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	rawStr := string(raw)
	for _, secret := range []string{"MyCasSecretPassword", "MyNewjwPassword", "secret-jsession-id", "secret-route", "smtp-auth-code"} {
		if strings.Contains(rawStr, secret) {
			t.Fatalf("config.json contains plaintext secret %q", secret)
		}
	}
	if !strings.Contains(rawStr, "enc:v1:") {
		t.Fatalf("expected enc:v1: encrypted values in config.json")
	}

	loaded, err := InitCfg()
	if err != nil {
		t.Fatalf("InitCfg failed: %v", err)
	}
	if loaded.CasLogin.Password != "MyCasSecretPassword" || loaded.Cookies.JSESSIONID != "secret-jsession-id" {
		t.Fatalf("InitCfg did not decrypt credentials properly")
	}

	// Legacy plaintext config.json should auto-migrate to encrypted storage on InitCfg.
	legacyJSON := `{
		"cas_login": {"username": "22010002", "password": "LegacyPlainPassword", "dingDingQrLoginEnabled": "0", "level": "0"},
		"newjw_login": {"username": "", "password": "", "level": "1"},
		"cookies": {"JSESSIONID": "", "route": "", "enabled": "1"},
		"time": {"XueNian": "2024", "XueQi": "1"},
		"course": {"(2024-2025-1)-C2092011-01": "1"},
		"wait_course": {"interval": 60, "enabled": "0"},
		"smtp_email": {"host": "", "username": "", "password": "", "to": "", "enabled": "0"},
		"start_time": "2024-07-25 12:00:00"
	}`
	if err := os.WriteFile(filepath.Join(tmpDir, "config.json"), []byte(legacyJSON), 0600); err != nil {
		t.Fatalf("WriteFile legacy failed: %v", err)
	}
	migratedCfg, err := InitCfg()
	if err != nil {
		t.Fatalf("InitCfg migration failed: %v", err)
	}
	if migratedCfg.CasLogin.Password != "LegacyPlainPassword" {
		t.Fatalf("unexpected migrated password: %q", migratedCfg.CasLogin.Password)
	}
	afterRaw, err := os.ReadFile(filepath.Join(tmpDir, "config.json"))
	if err != nil {
		t.Fatalf("ReadFile after migration failed: %v", err)
	}
	if strings.Contains(string(afterRaw), "LegacyPlainPassword") {
		t.Fatalf("expected legacy plaintext password to be encrypted on disk after InitCfg")
	}
}
