package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/cr4n5/HDU-KillCourse/config"
	"github.com/cr4n5/HDU-KillCourse/log"
	"github.com/iancoleman/orderedmap"
)

//go:embed main.html
var htmlFile embed.FS

const (
	sessionCookieName = "hdu_kc_session"
	maxSaveBodyBytes  = 1 << 20 // 1 MB
)

// 将 OrderedMap 转化为二维数组列表
func orderedMapToArrayList(omap *orderedmap.OrderedMap) [][]string {
	var result [][]string
	if omap == nil {
		return result
	}
	for _, key := range omap.Keys() {
		value, ok := omap.Get(key)
		if !ok {
			continue
		}
		strVal, ok := value.(string)
		if !ok {
			strVal = fmt.Sprint(value)
		}
		result = append(result, []string{key, strVal})
	}
	return result
}

// 将二维数组列表转化为 OrderedMap
func arrayListToOrderedMap(arrayList [][]string) *orderedmap.OrderedMap {
	omap := orderedmap.New()
	for _, item := range arrayList {
		if len(item) == 2 {
			omap.Set(item[0], item[1])
		} else {
			log.Error("二维数组列表中的项不是长度为2的数组，跳过: ", item)
		}
	}
	return omap
}

type WebConfig struct {
	CasLogin          config.CasLogin   `json:"cas_login"`
	NewjwLogin        config.NewjwLogin `json:"newjw_login"`
	UserAgent         string            `json:"user_agent"`
	Cookies           config.Cookies    `json:"cookies"`
	Time              config.Time       `json:"time"`
	Course            [][]string        `json:"course"` // 使用二维数组列表来存储课程信息
	WaitCourse        config.WaitCourse `json:"wait_course"`
	SmtpEmail         config.SmtpEmail  `json:"smtp_email"`
	StartTime         string            `json:"start_time"`
	CasPasswordSet    bool              `json:"cas_password_set"`
	NewjwPasswordSet  bool              `json:"newjw_password_set"`
	CookiesSet        bool              `json:"cookies_set"`
	SmtpPasswordSet   bool              `json:"smtp_password_set"`
	KeepCasPassword   bool              `json:"keep_cas_password,omitempty"`
	KeepNewjwPassword bool              `json:"keep_newjw_password,omitempty"`
	KeepCookies       bool              `json:"keep_cookies,omitempty"`
	KeepSmtpPassword  bool              `json:"keep_smtp_password,omitempty"`
}

func generateRandomHex(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func constantTimeEqual(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func isAllowedHost(host string, port int) bool {
	expectedIP := fmt.Sprintf("127.0.0.1:%d", port)
	expectedLocal := fmt.Sprintf("localhost:%d", port)
	return host == expectedIP || strings.EqualFold(host, expectedLocal)
}

func isAllowedOrigin(r *http.Request, port int) bool {
	origin := r.Header.Get("Origin")
	if origin != "" {
		expectedIP := fmt.Sprintf("http://127.0.0.1:%d", port)
		expectedLocal := fmt.Sprintf("http://localhost:%d", port)
		if origin != expectedIP && !strings.EqualFold(origin, expectedLocal) {
			return false
		}
	}
	referer := r.Header.Get("Referer")
	if referer != "" {
		prefixIP := fmt.Sprintf("http://127.0.0.1:%d/", port)
		prefixLocal := fmt.Sprintf("http://localhost:%d/", port)
		if !strings.HasPrefix(referer, prefixIP) && !strings.HasPrefix(strings.ToLower(referer), prefixLocal) {
			return false
		}
	}
	return true
}

func hasValidSessionCookie(r *http.Request, sessionSecret string) bool {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return false
	}
	return constantTimeEqual(cookie.Value, sessionSecret)
}

func hasValidHeaderToken(r *http.Request, authToken string) bool {
	if token := r.Header.Get("X-Auth-Token"); token != "" {
		return constantTimeEqual(token, authToken)
	}
	authHeader := r.Header.Get("Authorization")
	if strings.HasPrefix(authHeader, "Bearer ") {
		return constantTimeEqual(strings.TrimPrefix(authHeader, "Bearer "), authToken)
	}
	return false
}

func isAuthenticated(r *http.Request, authToken, sessionSecret string) bool {
	return hasValidSessionCookie(r, sessionSecret) || hasValidHeaderToken(r, authToken)
}

func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
}

func resolveUpdatedSecret(newVal, existingVal string, keepExisting bool) string {
	if newVal != "" {
		return newVal
	}
	if keepExisting {
		return existingVal
	}
	return ""
}

func buildRedactedWebConfig(cfg *config.Config) WebConfig {
	casPwdSet := config.IsConfiguredSecret(cfg.CasLogin.Password)
	newjwPwdSet := config.IsConfiguredSecret(cfg.NewjwLogin.Password)
	smtpPwdSet := config.IsConfiguredSecret(cfg.SmtpEmail.Password)
	cookiesSet := cfg.Cookies.JSESSIONID != "" || cfg.Cookies.Route != ""

	casLogin := cfg.CasLogin
	casLogin.Password = ""
	newjwLogin := cfg.NewjwLogin
	newjwLogin.Password = ""
	cookies := cfg.Cookies
	cookies.JSESSIONID = ""
	cookies.Route = ""
	smtpEmail := cfg.SmtpEmail
	smtpEmail.Password = ""

	return WebConfig{
		CasLogin:         casLogin,
		NewjwLogin:       newjwLogin,
		UserAgent:        cfg.UserAgent,
		Cookies:          cookies,
		Time:             cfg.Time,
		Course:           orderedMapToArrayList(cfg.Course),
		WaitCourse:       cfg.WaitCourse,
		SmtpEmail:        smtpEmail,
		StartTime:        cfg.StartTime,
		CasPasswordSet:   casPwdSet,
		NewjwPasswordSet: newjwPwdSet,
		CookiesSet:       cookiesSet,
		SmtpPasswordSet:  smtpPwdSet,
	}
}

// StartWebServer 启动仅限本机访问且带令牌鉴权的 Web 配置服务器，返回用于关闭服务器的函数。
func StartWebServer() (func(), error) {
	_, _, stop, err := startWebServer("127.0.0.1", 6688)
	return stop, err
}

func startWebServer(bindHost string, startPort int) (string, string, func(), error) {
	authToken, err := generateRandomHex(32)
	if err != nil {
		return "", "", nil, err
	}
	sessionSecret, err := generateRandomHex(32)
	if err != nil {
		return "", "", nil, err
	}

	var listener net.Listener
	port := startPort
	for {
		listener, err = net.Listen("tcp", fmt.Sprintf("%s:%d", bindHost, port))
		if err == nil {
			break
		}
		port++
		if port > 65535 {
			return "", "", nil, errors.New("未找到可用本地端口")
		}
	}

	mux := http.NewServeMux()

	// 提供 HTML 页面
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, "方法不允许", http.StatusMethodNotAllowed)
			return
		}
		if !isAllowedHost(r.Host, port) {
			http.Error(w, "禁止访问", http.StatusForbidden)
			return
		}

		if token := r.URL.Query().Get("token"); token != "" {
			if !constantTimeEqual(token, authToken) {
				http.Error(w, "访问令牌无效", http.StatusUnauthorized)
				return
			}
			http.SetCookie(w, &http.Cookie{
				Name:     sessionCookieName,
				Value:    sessionSecret,
				Path:     "/",
				HttpOnly: true,
				SameSite: http.SameSiteStrictMode,
			})
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}

		if !hasValidSessionCookie(r, sessionSecret) {
			http.Error(w, "未经授权的访问：请使用终端输出的带令牌本地地址访问", http.StatusUnauthorized)
			return
		}

		data, readErr := htmlFile.ReadFile("main.html")
		if readErr != nil {
			http.Error(w, "无法加载页面", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(data)
	})

	// 获取配置（不返回已保存的明文密码和 Cookie）
	mux.HandleFunc("/getConfig", func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)
		if r.Method != http.MethodGet {
			http.Error(w, "方法不允许", http.StatusMethodNotAllowed)
			return
		}
		if !isAllowedHost(r.Host, port) || !isAllowedOrigin(r, port) {
			http.Error(w, "禁止访问", http.StatusForbidden)
			return
		}
		if !isAuthenticated(r, authToken, sessionSecret) {
			http.Error(w, "未经授权的访问", http.StatusUnauthorized)
			return
		}

		cfg, loadErr := config.LoadConfig()
		if loadErr != nil {
			http.Error(w, "无法读取配置文件: "+loadErr.Error(), http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(buildRedactedWebConfig(cfg))
	})

	// 保存配置
	mux.HandleFunc("/saveConfig", func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)
		if r.Method != http.MethodPost {
			http.Error(w, "方法不允许", http.StatusMethodNotAllowed)
			return
		}
		if !isAllowedHost(r.Host, port) || !isAllowedOrigin(r, port) {
			http.Error(w, "禁止访问", http.StatusForbidden)
			return
		}
		if r.Header.Get("X-Requested-With") != "HDU-KillCourse" {
			http.Error(w, "缺少合法请求标识", http.StatusForbidden)
			return
		}
		if !isAuthenticated(r, authToken, sessionSecret) {
			http.Error(w, "未经授权的访问", http.StatusUnauthorized)
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, maxSaveBodyBytes)
		var req WebConfig
		if decErr := json.NewDecoder(r.Body).Decode(&req); decErr != nil {
			http.Error(w, "无法解析配置: "+decErr.Error(), http.StatusBadRequest)
			return
		}

		cfg, loadErr := config.LoadConfig()
		if loadErr != nil {
			http.Error(w, "无法读取现有配置: "+loadErr.Error(), http.StatusInternalServerError)
			return
		}

		existingCasPwd := cfg.CasLogin.Password
		existingNewjwPwd := cfg.NewjwLogin.Password
		existingSmtpPwd := cfg.SmtpEmail.Password
		existingJSESSIONID := cfg.Cookies.JSESSIONID
		existingRoute := cfg.Cookies.Route

		cfg.CasLogin = req.CasLogin
		cfg.CasLogin.Password = resolveUpdatedSecret(req.CasLogin.Password, existingCasPwd, req.KeepCasPassword)

		cfg.NewjwLogin = req.NewjwLogin
		cfg.NewjwLogin.Password = resolveUpdatedSecret(req.NewjwLogin.Password, existingNewjwPwd, req.KeepNewjwPassword)

		cfg.UserAgent = req.UserAgent

		cfg.Cookies = req.Cookies
		if req.Cookies.JSESSIONID == "" && req.Cookies.Route == "" && req.KeepCookies {
			cfg.Cookies.JSESSIONID = existingJSESSIONID
			cfg.Cookies.Route = existingRoute
		}

		cfg.Time = req.Time
		cfg.Course = arrayListToOrderedMap(req.Course)
		cfg.WaitCourse = req.WaitCourse

		cfg.SmtpEmail = req.SmtpEmail
		cfg.SmtpEmail.Password = resolveUpdatedSecret(req.SmtpEmail.Password, existingSmtpPwd, req.KeepSmtpPassword)

		cfg.StartTime = req.StartTime

		if valErr := cfg.Validate(); valErr != nil {
			http.Error(w, "配置验证失败: "+valErr.Error(), http.StatusBadRequest)
			return
		}

		if saveErr := config.SaveConfig(cfg); saveErr != nil {
			http.Error(w, "无法保存配置文件: "+saveErr.Error(), http.StatusInternalServerError)
			return
		}

		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("配置保存成功"))
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
	}

	baseURL := fmt.Sprintf("http://%s:%d", bindHost, port)
	log.Info(fmt.Sprintf("访问该地址编辑配置（仅限本机访问）: %s/?token=%s", baseURL, authToken))
	go func() {
		if serveErr := srv.Serve(listener); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			log.Error("Web服务器启动失败: ", serveErr)
		}
	}()

	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if shutdownErr := srv.Shutdown(ctx); shutdownErr != nil {
				_ = srv.Close()
			}
			log.Info("Web配置服务器已关闭")
		})
	}
	return baseURL, authToken, stop, nil
}
