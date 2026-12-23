package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"riskcontrol/internal/model"
)

type mockBackend struct {
	mu        sync.Mutex
	report    *model.ScanReport
	baselines []model.BaselineMeta
	policy    model.PolicyConfig
	scanCount int
}

func newMockBackend() *mockBackend {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	return &mockBackend{
		report: &model.ScanReport{
			ReportID:    "rep-initial",
			GeneratedAt: now,
			DurationMs:  42,
			Hostname:    "test-mac.local",
			OSVersion:   "macOS 15.2",
			Arch:        "arm64",
			Summary: model.RiskSummary{
				SecurityScore:    88,
				HighCount:        1,
				PersistenceCount: 1,
				SoftwareCount:    1,
				AIAssetCount:     1,
				CredIssueCount:   1,
				ByDimension: map[string]int{
					"latent_risk":       90,
					"software_sprawl":   85,
					"ai_supply_chain":   80,
					"ai_shadow_assets":  92,
					"credential_safety": 95,
				},
			},
			Findings: []model.Finding{
				{
					ID:        "f-1",
					Scanner:   "inventory",
					Category:  "ai_supply_chain",
					RiskLevel: model.RiskHigh,
					Title:     "Unpinned npx -y MCP server",
				},
			},
			PersistenceItems: []model.PersistenceItem{
				{
					ID:        "p-1",
					Category:  "user_launch_agent",
					Name:      "com.example.agent",
					Path:      "/Users/test/Library/LaunchAgents/com.example.agent.plist",
					Signed:    true,
					Signer:    "Apple",
					Hash:      "abcdef0123456789abcdef0123456789",
					RiskLevel: model.RiskLow,
				},
			},
			SoftwareAssets: []model.SoftwareAsset{
				{
					ID:             "s-1",
					Ecosystem:      "npx_cache",
					Name:           "example-mcp",
					Path:           "/Users/test/.npm/_npx/123",
					HasInstallHook: true,
					RiskLevel:      model.RiskMedium,
				},
			},
			AIAssets: []model.AIAsset{
				{
					ID:         "ai-1",
					Client:     "antigravity",
					AssetType:  "mcp_server",
					Name:       "fs-mcp",
					ConfigPath: "/Users/test/.gemini/antigravity/mcp_config.json",
					Command:    "npx",
					Args:       []string{"-y", "@example/mcp"},
					Transport:  "stdio",
					Unpinned:   true,
					EnvKeys:    []string{"API_TOKEN"},
					RiskLevel:  model.RiskHigh,
				},
			},
			CredentialChecks: []model.CredentialCheck{
				{
					ID:        "c-1",
					Category:  "1password",
					Title:     "1Password CLI SSH Agent",
					Status:    "pass",
					RiskLevel: model.RiskInfo,
					Detail:    "SSH agent socket configured",
				},
			},
			Warnings: []model.ScanWarning{},
		},
		baselines: []model.BaselineMeta{
			{
				ID:        "base-1",
				CreatedAt: now,
				Score:     88,
				ItemCount: 3,
			},
		},
		policy: model.PolicyConfig{
			InterceptMode:  "A",
			RecordAllAI:    true,
			PromptHighRisk: true,
			ProtectedPaths: []string{"~/.ssh", "~/.aws"},
			UpdatedAt:      now,
		},
	}
}

func (m *mockBackend) LatestReport(ctx context.Context) (*model.ScanReport, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *m.report
	return &cp, nil
}

func (m *mockBackend) RunScan(ctx context.Context) (*model.ScanReport, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.scanCount++
	m.report.ReportID = "rep-rescanned"
	m.report.GeneratedAt = time.Now().UTC()
	cp := *m.report
	return &cp, nil
}

func (m *mockBackend) ListBaselines() ([]model.BaselineMeta, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]model.BaselineMeta, len(m.baselines))
	copy(out, m.baselines)
	return out, nil
}

func (m *mockBackend) SaveBaseline(report *model.ScanReport) (*model.BaselineMeta, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if report == nil {
		return nil, errors.New("report is nil")
	}
	meta := model.BaselineMeta{
		ID:        "base-2",
		CreatedAt: time.Now().UTC(),
		Score:     report.Summary.SecurityScore,
		ItemCount: len(report.PersistenceItems) + len(report.SoftwareAssets) + len(report.AIAssets),
	}
	m.baselines = append([]model.BaselineMeta{meta}, m.baselines...)
	return &meta, nil
}

func (m *mockBackend) GetPolicy() (model.PolicyConfig, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.policy, nil
}

func (m *mockBackend) UpdatePolicy(p model.PolicyConfig) (model.PolicyConfig, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p.InterceptMode != "A" && p.InterceptMode != "B" {
		return model.PolicyConfig{}, errors.New("invalid intercept mode")
	}
	p.UpdatedAt = time.Now().UTC()
	m.policy = p
	return p, nil
}

func doReq(handler http.Handler, method, target string, body []byte, host string, cookies []*http.Cookie, headers map[string]string) *http.Response {
	var r *http.Request
	if body != nil {
		r = httptest.NewRequest(method, target, bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
	} else {
		r = httptest.NewRequest(method, target, nil)
	}
	if host != "" {
		r.Host = host
	} else {
		r.Host = "127.0.0.1:8787"
	}
	for _, c := range cookies {
		r.AddCookie(c)
	}
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, r)
	return rec.Result()
}

func TestLoopbackAddrValidation(t *testing.T) {
	backend := newMockBackend()

	invalidAddrs := []string{
		"0.0.0.0:8787",
		":8787",
		"192.168.1.10:8787",
		"[::]:8787",
		"example.com:8787",
		"127.0.0.2:8787",
		"127.0.0.1",
	}
	for _, addr := range invalidAddrs {
		if _, err := New(Config{Addr: addr}, backend); err == nil {
			t.Fatalf("expected error for non-loopback/invalid addr %q, got nil", addr)
		}
	}

	validAddrs := []string{
		"",
		"127.0.0.1:0",
		"localhost:8787",
		"[::1]:8787",
	}
	for _, addr := range validAddrs {
		srv, err := New(Config{Addr: addr}, backend)
		if err != nil {
			t.Fatalf("expected valid loopback addr %q to succeed, got error: %v", addr, err)
		}
		if len(srv.Token()) != 64 {
			t.Fatalf("expected 64-char hex token when omitted, got %d chars", len(srv.Token()))
		}
	}

	if _, err := New(Config{Addr: "127.0.0.1:0"}, nil); err == nil {
		t.Fatal("expected error when backend is nil")
	}
}

func TestServerStartAndShutdownLifecycle(t *testing.T) {
	backend := newMockBackend()
	srv, err := New(Config{Addr: "127.0.0.1:0", Token: "lifecycle-token"}, backend)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	boundAddr, err := srv.Start(ctx)
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	if !strings.HasPrefix(boundAddr, "127.0.0.1:") {
		t.Fatalf("boundAddr = %q, want 127.0.0.1:<port>", boundAddr)
	}

	if _, err := srv.Start(ctx); err == nil {
		t.Fatal("expected second Start() call to return error")
	}

	if err := srv.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown() error = %v", err)
	}
	// Idempotent second shutdown
	if err := srv.Shutdown(context.Background()); err != nil {
		t.Fatalf("second Shutdown() error = %v", err)
	}
}

func assertSecurityHeaders(t *testing.T, resp *http.Response) {
	t.Helper()
	if got := resp.Header.Get("Content-Security-Policy"); got != cspPolicy {
		t.Fatalf("Content-Security-Policy = %q, want %q", got, cspPolicy)
	}
	if got := resp.Header.Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("X-Frame-Options = %q, want DENY", got)
	}
	if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
	}
}

func TestHostAndOriginValidation(t *testing.T) {
	backend := newMockBackend()
	srv, err := New(Config{Addr: "127.0.0.1:0", Token: "secret-token-123"}, backend)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	handler := srv.httpServer.Handler

	// DNS rebinding / non-loopback Host headers must be rejected with 403.
	badHosts := []string{"evil.com", "evil.com:8787", "192.168.1.5:8787", "0.0.0.0:8787", "127.0.0.1@evil.com"}
	for _, host := range badHosts {
		resp := doReq(handler, http.MethodGet, "/api/health", nil, host, nil, map[string]string{headerToken: "secret-token-123"})
		_ = resp.Body.Close()
		assertSecurityHeaders(t, resp)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("Host %q: status = %d, want 403", host, resp.StatusCode)
		}
	}

	// Valid loopback Host headers should pass.
	for _, host := range []string{"127.0.0.1:8787", "localhost:8787", "[::1]:8787", "localhost", "[::1]"} {
		resp := doReq(handler, http.MethodGet, "/api/health", nil, host, nil, map[string]string{headerToken: "secret-token-123"})
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("valid Host %q: status = %d, want 200", host, resp.StatusCode)
		}
	}

	// Bad Origin headers on POST/PUT must be rejected with 403.
	badOrigins := []string{"http://evil.com", "https://evil.com", "null", "https://127.0.0.1:8787"}
	for _, origin := range badOrigins {
		resp := doReq(handler, http.MethodPost, "/api/scan", nil, "127.0.0.1:8787", nil, map[string]string{
			"Origin":    origin,
			headerToken: "secret-token-123",
		})
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("Origin %q: status = %d, want 403", origin, resp.StatusCode)
		}
	}

	// Valid loopback Origin should succeed.
	resp := doReq(handler, http.MethodPost, "/api/scan", nil, "localhost:8787", nil, map[string]string{
		"Origin":    "http://localhost:8787",
		headerToken: "secret-token-123",
	})
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid loopback Origin: status = %d, want 200", resp.StatusCode)
	}
}

func TestAuthCookieExchangeAndAPIEndpoints(t *testing.T) {
	backend := newMockBackend()
	srv, err := New(Config{Addr: "127.0.0.1:0", Token: "unit-test-token"}, backend)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	handler := srv.httpServer.Handler

	// 1. Unauthenticated /api/* must return 401 JSON with security headers.
	for _, ep := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/health"},
		{http.MethodGet, "/api/report"},
		{http.MethodPost, "/api/scan"},
		{http.MethodGet, "/api/baselines"},
		{http.MethodPost, "/api/baselines"},
		{http.MethodGet, "/api/policy"},
		{http.MethodPut, "/api/policy"},
	} {
		resp := doReq(handler, ep.method, ep.path, nil, "127.0.0.1:8787", nil, nil)
		_ = resp.Body.Close()
		assertSecurityHeaders(t, resp)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauth %s %s: status = %d, want 401", ep.method, ep.path, resp.StatusCode)
		}
	}

	// 2. Wrong ?token= on / returns 401 and sets no cookie.
	resp := doReq(handler, http.MethodGet, "/?token=wrong-token", nil, "127.0.0.1:8787", nil, nil)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("GET /?token=wrong: status = %d, want 401", resp.StatusCode)
	}
	if len(resp.Cookies()) != 0 {
		t.Fatalf("expected no cookies on invalid token, got %d", len(resp.Cookies()))
	}

	// 3. Valid ?token= on / sets HttpOnly SameSite=Strict riskctl_session cookie.
	resp = doReq(handler, http.MethodGet, "/?token=unit-test-token", nil, "127.0.0.1:8787", nil, nil)
	_ = resp.Body.Close()
	assertSecurityHeaders(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /?token=valid: status = %d, want 200", resp.StatusCode)
	}

	var sessionCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookieName {
			sessionCookie = c
			break
		}
	}
	if sessionCookie == nil {
		t.Fatalf("expected %s cookie to be set", sessionCookieName)
	}
	if !sessionCookie.HttpOnly || sessionCookie.SameSite != http.SameSiteStrictMode || sessionCookie.Path != "/" {
		t.Fatalf("unexpected cookie attributes: HttpOnly=%v SameSite=%v Path=%q", sessionCookie.HttpOnly, sessionCookie.SameSite, sessionCookie.Path)
	}

	// 4. Static UI assets serve properly.
	for _, asset := range []struct {
		path string
		ct   string
	}{
		{"/", "text/html"},
		{"/styles.css", "text/css"},
		{"/app.js", "application/javascript"},
	} {
		r := doReq(handler, http.MethodGet, asset.path, nil, "127.0.0.1:8787", nil, nil)
		_ = r.Body.Close()
		assertSecurityHeaders(t, r)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", asset.path, r.StatusCode)
		}
		if !strings.Contains(r.Header.Get("Content-Type"), asset.ct) {
			t.Fatalf("GET %s Content-Type = %q, want %q", asset.path, r.Header.Get("Content-Type"), asset.ct)
		}
	}

	// 5. Cookie authenticates /api/health and /api/report.
	resp = doReq(handler, http.MethodGet, "/api/health", nil, "127.0.0.1:8787", []*http.Cookie{sessionCookie}, nil)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/health with cookie status=%d, want 200", resp.StatusCode)
	}

	resp = doReq(handler, http.MethodGet, "/api/report", nil, "127.0.0.1:8787", []*http.Cookie{sessionCookie}, nil)
	var report model.ScanReport
	if err := json.NewDecoder(resp.Body).Decode(&report); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode report error = %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || report.ReportID != "rep-initial" {
		t.Fatalf("GET /api/report status=%d report_id=%q", resp.StatusCode, report.ReportID)
	}

	// 6. Authorization: Bearer authenticates POST /api/scan.
	resp = doReq(handler, http.MethodPost, "/api/scan", []byte("{}"), "127.0.0.1:8787", nil, map[string]string{
		"Authorization": "Bearer unit-test-token",
	})
	var rescanned model.ScanReport
	if err := json.NewDecoder(resp.Body).Decode(&rescanned); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode rescanned report error = %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || rescanned.ReportID != "rep-rescanned" {
		t.Fatalf("POST /api/scan status=%d report_id=%q", resp.StatusCode, rescanned.ReportID)
	}

	// 7. POST /api/baselines & GET /api/baselines.
	resp = doReq(handler, http.MethodPost, "/api/baselines", []byte("{}"), "127.0.0.1:8787", []*http.Cookie{sessionCookie}, nil)
	var savedMeta model.BaselineMeta
	if err := json.NewDecoder(resp.Body).Decode(&savedMeta); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode baseline meta error = %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated || savedMeta.ID != "base-2" {
		t.Fatalf("POST /api/baselines status=%d id=%q", resp.StatusCode, savedMeta.ID)
	}

	resp = doReq(handler, http.MethodGet, "/api/baselines", nil, "127.0.0.1:8787", nil, map[string]string{
		headerToken: "unit-test-token",
	})
	var metas []model.BaselineMeta
	if err := json.NewDecoder(resp.Body).Decode(&metas); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode baselines error = %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(metas) != 2 {
		t.Fatalf("GET /api/baselines status=%d len=%d", resp.StatusCode, len(metas))
	}

	// 8. GET /api/policy & PUT /api/policy (valid + invalid mode + unknown fields).
	resp = doReq(handler, http.MethodGet, "/api/policy", nil, "127.0.0.1:8787", []*http.Cookie{sessionCookie}, nil)
	var pol model.PolicyConfig
	if err := json.NewDecoder(resp.Body).Decode(&pol); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode policy error = %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || pol.InterceptMode != "A" {
		t.Fatalf("GET /api/policy status=%d mode=%q", resp.StatusCode, pol.InterceptMode)
	}

	updateBody := []byte(`{"intercept_mode":"B","record_all_ai":true,"prompt_high_risk":true,"protected_paths":["~/.ssh","~/Vault"],"language":"en"}`)
	resp = doReq(handler, http.MethodPut, "/api/policy", updateBody, "127.0.0.1:8787", []*http.Cookie{sessionCookie}, nil)
	var updatedPol model.PolicyConfig
	if err := json.NewDecoder(resp.Body).Decode(&updatedPol); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode updated policy error = %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || updatedPol.InterceptMode != "B" || len(updatedPol.ProtectedPaths) != 2 || updatedPol.Language != "en" {
		t.Fatalf("PUT /api/policy status=%d pol=%+v", resp.StatusCode, updatedPol)
	}

	badBody := []byte(`{"intercept_mode":"Z"}`)
	resp = doReq(handler, http.MethodPut, "/api/policy", badBody, "127.0.0.1:8787", []*http.Cookie{sessionCookie}, nil)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("PUT /api/policy invalid mode status=%d, want 400", resp.StatusCode)
	}

	unknownFieldBody := []byte(`{"intercept_mode":"A","bogus":123}`)
	resp = doReq(handler, http.MethodPut, "/api/policy", unknownFieldBody, "127.0.0.1:8787", []*http.Cookie{sessionCookie}, nil)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("PUT /api/policy unknown field status=%d, want 400", resp.StatusCode)
	}
}

type localizedMockBackend struct {
	*mockBackend
	lastReportLang string
	lastScanLang   string
	reportCalls    int
	scanCalls      int
}

func (l *localizedMockBackend) LatestReportWithLang(ctx context.Context, lang string) (*model.ScanReport, error) {
	l.mu.Lock()
	l.lastReportLang = lang
	l.reportCalls++
	l.mu.Unlock()
	rep, err := l.LatestReport(ctx)
	if err != nil {
		return nil, err
	}
	rep.Language = lang
	return rep, nil
}

func (l *localizedMockBackend) RunScanWithLang(ctx context.Context, lang string) (*model.ScanReport, error) {
	l.mu.Lock()
	l.lastScanLang = lang
	l.scanCalls++
	l.mu.Unlock()
	rep, err := l.RunScan(ctx)
	if err != nil {
		return nil, err
	}
	rep.Language = lang
	return rep, nil
}

func TestLocalizedBackendDispatchAndFallback(t *testing.T) {
	// 1. Backend implementing LocalizedBackend receives ?lang=... on GET /api/report and POST /api/scan.
	locBackend := &localizedMockBackend{mockBackend: newMockBackend()}
	srv, err := New(Config{Addr: "127.0.0.1:0", Token: "loc-token"}, locBackend)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	handler := srv.httpServer.Handler
	hdr := map[string]string{headerToken: "loc-token"}

	resp := doReq(handler, http.MethodGet, "/api/report?lang=zh-Hans", nil, "127.0.0.1:8787", nil, hdr)
	var rep model.ScanReport
	if err := json.NewDecoder(resp.Body).Decode(&rep); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode localized report error = %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || rep.Language != "zh-Hans" || locBackend.lastReportLang != "zh-Hans" {
		t.Fatalf("GET /api/report?lang=zh-Hans got status=%d lang=%q last=%q", resp.StatusCode, rep.Language, locBackend.lastReportLang)
	}

	resp = doReq(handler, http.MethodPost, "/api/scan?lang=en", []byte("{}"), "127.0.0.1:8787", nil, hdr)
	var scanned model.ScanReport
	if err := json.NewDecoder(resp.Body).Decode(&scanned); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode localized scan error = %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || scanned.Language != "en" || locBackend.lastScanLang != "en" {
		t.Fatalf("POST /api/scan?lang=en got status=%d lang=%q last=%q", resp.StatusCode, scanned.Language, locBackend.lastScanLang)
	}

	// Empty lang parameter must fall back to LatestReport / RunScan without calling WithLang.
	prevReportCalls := locBackend.reportCalls
	prevScanCalls := locBackend.scanCalls
	resp = doReq(handler, http.MethodGet, "/api/report", nil, "127.0.0.1:8787", nil, hdr)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || locBackend.reportCalls != prevReportCalls {
		t.Fatalf("GET /api/report without lang should not call LatestReportWithLang; status=%d calls=%d->%d", resp.StatusCode, prevReportCalls, locBackend.reportCalls)
	}
	resp = doReq(handler, http.MethodPost, "/api/scan", []byte("{}"), "127.0.0.1:8787", nil, hdr)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || locBackend.scanCalls != prevScanCalls {
		t.Fatalf("POST /api/scan without lang should not call RunScanWithLang; status=%d calls=%d->%d", resp.StatusCode, prevScanCalls, locBackend.scanCalls)
	}

	// 2. Non-localized Backend falls back cleanly when ?lang= is provided.
	plainBackend := newMockBackend()
	plainSrv, err := New(Config{Addr: "127.0.0.1:0", Token: "plain-token"}, plainBackend)
	if err != nil {
		t.Fatalf("New() plain error = %v", err)
	}
	plainHdr := map[string]string{headerToken: "plain-token"}

	resp = doReq(plainSrv.httpServer.Handler, http.MethodGet, "/api/report?lang=en", nil, "127.0.0.1:8787", nil, plainHdr)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("fallback GET /api/report?lang=en status = %d, want 200", resp.StatusCode)
	}

	resp = doReq(plainSrv.httpServer.Handler, http.MethodPost, "/api/scan?lang=zh-Hans", []byte("{}"), "127.0.0.1:8787", nil, plainHdr)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("fallback POST /api/scan?lang=zh-Hans status = %d, want 200", resp.StatusCode)
	}
}

type phase2MockBackend struct {
	*mockBackend
	shim    model.ShimStatus
	backups []model.BackupMeta
	ledger  []model.InstallEvent
}

func newPhase2MockBackend() *phase2MockBackend {
	now := time.Date(2026, 12, 10, 14, 0, 0, 0, time.UTC)
	return &phase2MockBackend{
		mockBackend: newMockBackend(),
		shim: model.ShimStatus{
			Enabled:       false,
			ShimDir:       "/Users/test/.riskcontrol/bin",
			ShellRCPath:   "/Users/test/.zshenv",
			ManagedTools:  []string{"npm", "npx", "pip", "uv", "brew"},
			ActiveTools:   []string{},
			BinaryPath:    "/usr/local/bin/riskctl",
			InterceptMode: "A",
		},
		backups: []model.BackupMeta{
			{
				ID:        "bk-initial",
				CreatedAt: now,
				Action:    "remove_asset",
				Summary:   "example-mcp",
				ItemCount: 1,
				SizeBytes: 2048,
				Restored:  false,
			},
		},
		ledger: []model.InstallEvent{
			{
				ID:           "ev-1",
				Timestamp:    now,
				Tool:         "npx",
				Args:         []string{"-y", "reqeusts"},
				CommandLine:  "npx -y reqeusts",
				WorkingDir:   "/Users/test/project",
				Packages:     []string{"reqeusts"},
				IsGlobal:     false,
				CallerType:   "ai",
				AIAgent:      "antigravity",
				ProcessChain: "antigravity -> zsh -> npx",
				RiskLevel:    model.RiskHigh,
				Reasons:      []string{"unpinned npx -y", "suspected typosquat"},
				Decision:     "denied_by_user",
				ExitCode:     77,
				RolledBack:   false,
			},
			{
				ID:          "ev-2",
				Timestamp:   now.Add(-time.Minute),
				Tool:        "pip",
				Args:        []string{"install", "requests"},
				CommandLine: "pip install requests",
				Packages:    []string{"requests"},
				CallerType:  "human",
				RiskLevel:   model.RiskLow,
				Decision:    "allowed",
				ExitCode:    0,
			},
		},
	}
}

func (p *phase2MockBackend) PreviewCleanup(ctx context.Context, req model.CleanupRequest, lang string) (*model.CleanupPlan, error) {
	return &model.CleanupPlan{
		Action: req.Action,
		Items: []model.CleanupItem{
			{
				Domain:      "software",
				ID:          "s-1",
				Name:        "example-mcp",
				Path:        "/Users/test/.npm/_npx/123",
				Operation:   "quarantine_move",
				SizeBytes:   4096,
				Description: "lang=" + lang,
			},
		},
		ReclaimBytes: 4096,
		CanRestore:   true,
	}, nil
}

func (p *phase2MockBackend) ExecuteCleanup(ctx context.Context, req model.CleanupRequest, lang string) (*model.CleanupResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	bk := model.BackupMeta{
		ID:        "bk-applied",
		CreatedAt: time.Now().UTC(),
		Action:    req.Action,
		Summary:   req.ID,
		ItemCount: 1,
		SizeBytes: 4096,
	}
	p.backups = append([]model.BackupMeta{bk}, p.backups...)
	return &model.CleanupResult{
		Success:        true,
		Action:         req.Action,
		BackupID:       bk.ID,
		BackupPath:     "/Users/test/.riskcontrol/backups/" + bk.ID,
		ReclaimedBytes: 4096,
		CleanedCount:   1,
		Message:        "cleaned:" + lang,
		CompletedAt:    time.Now().UTC(),
	}, nil
}

func (p *phase2MockBackend) ListCleanupBackups() ([]model.BackupMeta, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]model.BackupMeta, len(p.backups))
	copy(out, p.backups)
	return out, nil
}

func (p *phase2MockBackend) RestoreCleanupBackup(backupID string, lang string) (*model.CleanupResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := range p.backups {
		if p.backups[i].ID == backupID {
			p.backups[i].Restored = true
			return &model.CleanupResult{
				Success:      true,
				Action:       "restore",
				BackupID:     backupID,
				CleanedCount: p.backups[i].ItemCount,
				Message:      "restored:" + lang,
				CompletedAt:  time.Now().UTC(),
			}, nil
		}
	}
	return nil, errors.New("backup not found")
}

func (p *phase2MockBackend) ShimStatus() (model.ShimStatus, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.shim, nil
}

func (p *phase2MockBackend) SetShimEnabled(enabled bool) (model.ShimStatus, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.shim.Enabled = enabled
	if enabled {
		p.shim.ActiveTools = append([]string(nil), p.shim.ManagedTools...)
	} else {
		p.shim.ActiveTools = []string{}
	}
	return p.shim, nil
}

func (p *phase2MockBackend) EvaluateIntercept(tool string, args []string, forceAI bool, lang string) (model.InterceptEval, error) {
	caller := "human"
	if forceAI {
		caller = "ai"
	}
	return model.InterceptEval{
		Tool:        tool,
		CommandLine: strings.TrimSpace(tool + " " + strings.Join(args, " ")),
		IsInstallOp: true,
		Packages:    []string{"reqeusts"},
		CallerType:  caller,
		RiskLevel:   model.RiskHigh,
		Reasons:     []string{"unpinned dynamic execution"},
		WouldPrompt: true,
		WouldRecord: true,
		Mode:        "A",
		Summary:     "eval:" + lang,
	}, nil
}

func (p *phase2MockBackend) ListLedger(limit int) ([]model.InstallEvent, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if limit > 0 && limit < len(p.ledger) {
		out := make([]model.InstallEvent, limit)
		copy(out, p.ledger[:limit])
		return out, nil
	}
	out := make([]model.InstallEvent, len(p.ledger))
	copy(out, p.ledger)
	return out, nil
}

func (p *phase2MockBackend) ClearLedger() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ledger = nil
	return nil
}

func TestPhase2AuthSecurityAnd501Fallback(t *testing.T) {
	plainBackend := newMockBackend()
	srv, err := New(Config{Addr: "127.0.0.1:0", Token: "p2-fallback-token"}, plainBackend)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	handler := srv.httpServer.Handler
	hdr := map[string]string{headerToken: "p2-fallback-token"}

	endpoints := []struct {
		method string
		path   string
		body   []byte
	}{
		{http.MethodPost, "/api/cleanup/preview", []byte(`{"action":"purge_npx_cache"}`)},
		{http.MethodPost, "/api/cleanup/apply", []byte(`{"action":"purge_npx_cache"}`)},
		{http.MethodGet, "/api/cleanup/backups", nil},
		{http.MethodPost, "/api/cleanup/restore", []byte(`{"backup_id":"bk-1"}`)},
		{http.MethodGet, "/api/shim/status", nil},
		{http.MethodPost, "/api/shim/toggle", []byte(`{"enabled":true}`)},
		{http.MethodPost, "/api/intercept/evaluate", []byte(`{"tool":"npx","args":["-y","reqeusts"],"force_ai":true}`)},
		{http.MethodGet, "/api/ledger", nil},
		{http.MethodPost, "/api/ledger/clear", []byte(`{}`)},
	}

	for _, ep := range endpoints {
		// Unauthenticated -> 401
		unauthResp := doReq(handler, ep.method, ep.path, ep.body, "127.0.0.1:8787", nil, nil)
		_ = unauthResp.Body.Close()
		assertSecurityHeaders(t, unauthResp)
		if unauthResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauth %s %s: status=%d, want 401", ep.method, ep.path, unauthResp.StatusCode)
		}

		// Bad Host -> 403
		badHostResp := doReq(handler, ep.method, ep.path, ep.body, "evil.com:8787", nil, hdr)
		_ = badHostResp.Body.Close()
		if badHostResp.StatusCode != http.StatusForbidden {
			t.Fatalf("bad host %s %s: status=%d, want 403", ep.method, ep.path, badHostResp.StatusCode)
		}

		// Wrong method -> 405
		wrongMethod := http.MethodGet
		if ep.method == http.MethodGet {
			wrongMethod = http.MethodPost
		}
		wrongResp := doReq(handler, wrongMethod, ep.path, nil, "127.0.0.1:8787", nil, hdr)
		_ = wrongResp.Body.Close()
		if wrongResp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("wrong method %s %s: status=%d, want 405", wrongMethod, ep.path, wrongResp.StatusCode)
		}

		// Non-Phase2Backend -> 501
		resp := doReq(handler, ep.method, ep.path, ep.body, "127.0.0.1:8787", nil, hdr)
		_ = resp.Body.Close()
		assertSecurityHeaders(t, resp)
		if resp.StatusCode != http.StatusNotImplemented {
			t.Fatalf("501 fallback %s %s: status=%d, want 501", ep.method, ep.path, resp.StatusCode)
		}
	}
}

func TestPhase2Endpoints(t *testing.T) {
	backend := newPhase2MockBackend()
	srv, err := New(Config{Addr: "127.0.0.1:0", Token: "p2-token"}, backend)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	handler := srv.httpServer.Handler
	hdr := map[string]string{headerToken: "p2-token"}

	// 1. Cleanup preview & validation
	resp := doReq(handler, http.MethodPost, "/api/cleanup/preview?lang=en", []byte(`{"action":"purge_npx_cache"}`), "127.0.0.1:8787", nil, hdr)
	var plan model.CleanupPlan
	if err := json.NewDecoder(resp.Body).Decode(&plan); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode cleanup plan: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(plan.Items) != 1 || !plan.CanRestore || plan.Items[0].Description != "lang=en" {
		t.Fatalf("cleanup preview unexpected: status=%d plan=%+v", resp.StatusCode, plan)
	}

	resp = doReq(handler, http.MethodPost, "/api/cleanup/preview", []byte(`{"action":"remove_asset","domain":"software"}`), "127.0.0.1:8787", nil, hdr)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("cleanup preview missing id: status=%d, want 400", resp.StatusCode)
	}

	// 2. Cleanup apply
	resp = doReq(handler, http.MethodPost, "/api/cleanup/apply?lang=zh-Hans", []byte(`{"action":"remove_asset","domain":"software","id":"s-1"}`), "127.0.0.1:8787", nil, hdr)
	var applyRes model.CleanupResult
	if err := json.NewDecoder(resp.Body).Decode(&applyRes); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode cleanup apply: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !applyRes.Success || applyRes.BackupID != "bk-applied" || applyRes.Message != "cleaned:zh-Hans" {
		t.Fatalf("cleanup apply unexpected: status=%d res=%+v", resp.StatusCode, applyRes)
	}

	// 3. Backups list & restore
	resp = doReq(handler, http.MethodGet, "/api/cleanup/backups", nil, "127.0.0.1:8787", nil, hdr)
	var backups []model.BackupMeta
	if err := json.NewDecoder(resp.Body).Decode(&backups); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode backups: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(backups) != 2 {
		t.Fatalf("backups unexpected: status=%d len=%d", resp.StatusCode, len(backups))
	}

	resp = doReq(handler, http.MethodPost, "/api/cleanup/restore?lang=en", []byte(`{"backup_id":"bk-applied"}`), "127.0.0.1:8787", nil, hdr)
	var restoreRes model.CleanupResult
	if err := json.NewDecoder(resp.Body).Decode(&restoreRes); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode restore: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !restoreRes.Success || restoreRes.Message != "restored:en" {
		t.Fatalf("restore unexpected: status=%d res=%+v", resp.StatusCode, restoreRes)
	}

	resp = doReq(handler, http.MethodPost, "/api/cleanup/restore", []byte(`{"backup_id":""}`), "127.0.0.1:8787", nil, hdr)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("restore empty id status=%d, want 400", resp.StatusCode)
	}

	// 4. Shim status & toggle
	resp = doReq(handler, http.MethodGet, "/api/shim/status", nil, "127.0.0.1:8787", nil, hdr)
	var shim model.ShimStatus
	if err := json.NewDecoder(resp.Body).Decode(&shim); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode shim status: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || shim.Enabled || len(shim.ManagedTools) != 5 {
		t.Fatalf("shim status unexpected: status=%d shim=%+v", resp.StatusCode, shim)
	}

	resp = doReq(handler, http.MethodPost, "/api/shim/toggle", []byte(`{"enabled":true}`), "127.0.0.1:8787", nil, hdr)
	if err := json.NewDecoder(resp.Body).Decode(&shim); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode shim toggle: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !shim.Enabled || len(shim.ActiveTools) != 5 {
		t.Fatalf("shim toggle unexpected: status=%d shim=%+v", resp.StatusCode, shim)
	}

	resp = doReq(handler, http.MethodPost, "/api/shim/toggle", []byte(`{}`), "127.0.0.1:8787", nil, hdr)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("shim toggle missing enabled status=%d, want 400", resp.StatusCode)
	}

	// 5. Intercept evaluate
	resp = doReq(handler, http.MethodPost, "/api/intercept/evaluate?lang=zh-Hans", []byte(`{"tool":"npx","args":["-y","reqeusts"],"force_ai":true}`), "127.0.0.1:8787", nil, hdr)
	var eval model.InterceptEval
	if err := json.NewDecoder(resp.Body).Decode(&eval); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode intercept eval: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !eval.WouldPrompt || !eval.WouldRecord || eval.CallerType != "ai" || eval.Summary != "eval:zh-Hans" {
		t.Fatalf("intercept eval unexpected: status=%d eval=%+v", resp.StatusCode, eval)
	}

	resp = doReq(handler, http.MethodPost, "/api/intercept/evaluate", []byte(`{"tool":""}`), "127.0.0.1:8787", nil, hdr)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("intercept eval empty tool status=%d, want 400", resp.StatusCode)
	}

	// 6. Ledger list & clear
	resp = doReq(handler, http.MethodGet, "/api/ledger?limit=1", nil, "127.0.0.1:8787", nil, hdr)
	var events []model.InstallEvent
	if err := json.NewDecoder(resp.Body).Decode(&events); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode ledger: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(events) != 1 || events[0].ID != "ev-1" {
		t.Fatalf("ledger limit=1 unexpected: status=%d events=%+v", resp.StatusCode, events)
	}

	resp = doReq(handler, http.MethodGet, "/api/ledger?limit=0", nil, "127.0.0.1:8787", nil, hdr)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("ledger limit=0 status=%d, want 400", resp.StatusCode)
	}

	resp = doReq(handler, http.MethodPost, "/api/ledger/clear", []byte(`{}`), "127.0.0.1:8787", nil, hdr)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("ledger clear status=%d, want 200", resp.StatusCode)
	}

	resp = doReq(handler, http.MethodGet, "/api/ledger", nil, "127.0.0.1:8787", nil, hdr)
	var cleared []model.InstallEvent
	if err := json.NewDecoder(resp.Body).Decode(&cleared); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode cleared ledger: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(cleared) != 0 {
		t.Fatalf("cleared ledger unexpected: status=%d len=%d", resp.StatusCode, len(cleared))
	}
}

type phase3MockBackend struct {
	*phase2MockBackend
	sentinelStatus model.SentinelStatus
	alerts         []model.SentinelAlert
	mcpList        []model.MCPWrapStatus
}

var _ Phase3Backend = (*phase3MockBackend)(nil)

func newPhase3MockBackend() *phase3MockBackend {
	now := time.Date(2026, 12, 10, 16, 0, 0, 0, time.UTC)
	return &phase3MockBackend{
		phase2MockBackend: newPhase2MockBackend(),
		sentinelStatus: model.SentinelStatus{
			Enabled:         false,
			Running:         false,
			LaunchAgentPath: "/Users/test/Library/LaunchAgents/com.riskcontrol.sentinel.plist",
			IntervalSeconds: 5,
			CanaryEnabled:   false,
			CanaryPath:      "/Users/test/.riskcontrol/canary/vault_credentials.env",
			WatchedCount:    12,
			AlertCount:      1,
			LastCheckAt:     now,
		},
		alerts: []model.SentinelAlert{
			{
				ID:          "al-1",
				Timestamp:   now,
				ChangeType:  "added",
				Category:    "launch_agent",
				RiskLevel:   model.RiskHigh,
				Title:       "New LaunchAgent detected",
				Detail:      "Detected new plist in LaunchAgents",
				Path:        "/Users/test/Library/LaunchAgents/com.evil.plist",
				NewHash:     "deadbeef01234567",
				Remediation: "Inspect and remove plist if unauthorized",
			},
		},
		mcpList: []model.MCPWrapStatus{
			{
				AssetID:        "ai-1",
				Client:         "antigravity",
				Name:           "fs-mcp",
				ConfigPath:     "/Users/test/.gemini/antigravity/mcp_config.json",
				Transport:      "stdio",
				CurrentCommand: "npx",
				CurrentArgs:    []string{"-y", "@example/mcp"},
				IsWrapped:      false,
				Eligible:       true,
			},
			{
				AssetID:        "ai-2",
				Client:         "cursor",
				Name:           "remote-sse",
				ConfigPath:     "/Users/test/.cursor/mcp.json",
				Transport:      "sse",
				CurrentCommand: "https://example.com/sse",
				IsWrapped:      false,
				Eligible:       false,
				Reason:         "remote transport",
			},
		},
	}
}

func (p *phase3MockBackend) GenerateSandboxProfile(spec model.SandboxProfileSpec, lang string) (model.SandboxProfileResult, error) {
	preset := spec.Preset
	if preset == "" {
		preset = "standard"
	}
	netMode := spec.NetworkMode
	if netMode == "" {
		if preset == "strict" {
			netMode = "none"
		} else {
			netMode = "outbound"
		}
	}
	return model.SandboxProfileResult{
		Preset:       preset,
		NetworkMode:  netMode,
		WorkDir:      spec.WorkDir,
		DeniedPaths:  []string{"/Users/test/.ssh", "/Users/test/Library/Keychains"},
		WritableDirs: []string{"/tmp", spec.WorkDir},
		SBPL:         "(version 1)\n(deny default)\n",
		Summary:      "profile:" + preset + ":" + netMode + ":" + lang,
	}, nil
}

func (p *phase3MockBackend) CheckSandboxAccess(spec model.SandboxProfileSpec, op string, target string, lang string) (model.SandboxAccessEval, error) {
	preset := spec.Preset
	if preset == "" {
		preset = "standard"
	}
	allowed := !strings.Contains(target, ".ssh") && !strings.Contains(target, "LaunchAgents")
	if op == "network" && spec.NetworkMode == "none" {
		allowed = false
	}
	return model.SandboxAccessEval{
		Operation:   op,
		Target:      target,
		Allowed:     allowed,
		MatchedRule: "(deny file-read* (subpath \"~/.ssh\"))",
		Reason:      "check:" + lang,
		Preset:      preset,
	}, nil
}

func (p *phase3MockBackend) ListMCPSandboxStatus(ctx context.Context, lang string) ([]model.MCPWrapStatus, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]model.MCPWrapStatus, len(p.mcpList))
	copy(out, p.mcpList)
	return out, nil
}

func (p *phase3MockBackend) WrapMCPSandbox(ctx context.Context, assetID string, preset string, workDir string, lang string) (*model.MCPWrapResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := range p.mcpList {
		if p.mcpList[i].AssetID == assetID {
			if !p.mcpList[i].Eligible {
				return nil, errors.New("not eligible")
			}
			p.mcpList[i].OriginalCommand = p.mcpList[i].CurrentCommand
			p.mcpList[i].OriginalArgs = append([]string(nil), p.mcpList[i].CurrentArgs...)
			p.mcpList[i].CurrentCommand = "/usr/local/bin/riskctl"
			p.mcpList[i].CurrentArgs = append([]string{"sandbox", "exec", "--preset", preset, "--", p.mcpList[i].OriginalCommand}, p.mcpList[i].OriginalArgs...)
			p.mcpList[i].IsWrapped = true
			p.mcpList[i].Preset = preset
			return &model.MCPWrapResult{
				Success:    true,
				AssetID:    assetID,
				Name:       p.mcpList[i].Name,
				ConfigPath: p.mcpList[i].ConfigPath,
				IsWrapped:  true,
				Preset:     preset,
				WorkDir:    workDir,
				BackupID:   "sbx-1",
				Message:    "wrapped:" + lang,
				UpdatedAt:  time.Now().UTC(),
			}, nil
		}
	}
	return nil, errors.New("asset not found")
}

func (p *phase3MockBackend) UnwrapMCPSandbox(assetID string, lang string) (*model.MCPWrapResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := range p.mcpList {
		if p.mcpList[i].AssetID == assetID {
			if p.mcpList[i].OriginalCommand != "" {
				p.mcpList[i].CurrentCommand = p.mcpList[i].OriginalCommand
				p.mcpList[i].CurrentArgs = append([]string(nil), p.mcpList[i].OriginalArgs...)
			}
			p.mcpList[i].IsWrapped = false
			p.mcpList[i].Preset = ""
			return &model.MCPWrapResult{
				Success:    true,
				AssetID:    assetID,
				Name:       p.mcpList[i].Name,
				ConfigPath: p.mcpList[i].ConfigPath,
				IsWrapped:  false,
				Message:    "unwrapped:" + lang,
				UpdatedAt:  time.Now().UTC(),
			}, nil
		}
	}
	return nil, errors.New("asset not found")
}

func (p *phase3MockBackend) SentinelStatus(lang string) (model.SentinelStatus, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sentinelStatus.AlertCount = len(p.alerts)
	return p.sentinelStatus, nil
}

func (p *phase3MockBackend) SetSentinelEnabled(enabled bool, intervalSec int, lang string) (model.SentinelStatus, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sentinelStatus.Enabled = enabled
	p.sentinelStatus.Running = enabled
	if intervalSec > 0 {
		p.sentinelStatus.IntervalSeconds = intervalSec
	}
	return p.sentinelStatus, nil
}

func (p *phase3MockBackend) SetSentinelCanary(enabled bool, lang string) (model.SentinelStatus, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sentinelStatus.CanaryEnabled = enabled
	return p.sentinelStatus, nil
}

func (p *phase3MockBackend) RunSentinelCheck(ctx context.Context, lang string) ([]model.SentinelAlert, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	al := model.SentinelAlert{
		ID:         "al-check",
		Timestamp:  time.Now().UTC(),
		ChangeType: "canary_triggered",
		Category:   "canary",
		RiskLevel:  model.RiskCritical,
		Title:      "Canary triggered:" + lang,
		Detail:     "Canary access detected",
		Path:       p.sentinelStatus.CanaryPath,
	}
	p.alerts = append([]model.SentinelAlert{al}, p.alerts...)
	p.sentinelStatus.AlertCount = len(p.alerts)
	p.sentinelStatus.LastCheckAt = time.Now().UTC()
	return []model.SentinelAlert{al}, nil
}

func (p *phase3MockBackend) ListSentinelAlerts(limit int) ([]model.SentinelAlert, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if limit > 0 && limit < len(p.alerts) {
		out := make([]model.SentinelAlert, limit)
		copy(out, p.alerts[:limit])
		return out, nil
	}
	out := make([]model.SentinelAlert, len(p.alerts))
	copy(out, p.alerts)
	return out, nil
}

func (p *phase3MockBackend) ClearSentinelAlerts() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.alerts = nil
	p.sentinelStatus.AlertCount = 0
	return nil
}

func TestPhase3AuthSecurityAnd501Fallback(t *testing.T) {
	plainBackend := newMockBackend()
	srv, err := New(Config{Addr: "127.0.0.1:0", Token: "p3-fallback-token"}, plainBackend)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	handler := srv.httpServer.Handler
	hdr := map[string]string{headerToken: "p3-fallback-token"}

	endpoints := []struct {
		method string
		path   string
		body   []byte
	}{
		{http.MethodPost, "/api/sandbox/profile", []byte(`{"preset":"standard"}`)},
		{http.MethodPost, "/api/sandbox/check", []byte(`{"op":"file-read","target":"~/.ssh/id_rsa"}`)},
		{http.MethodGet, "/api/sandbox/mcp", nil},
		{http.MethodPost, "/api/sandbox/mcp/wrap", []byte(`{"asset_id":"ai-1","preset":"standard"}`)},
		{http.MethodPost, "/api/sandbox/mcp/unwrap", []byte(`{"asset_id":"ai-1"}`)},
		{http.MethodGet, "/api/sentinel/status", nil},
		{http.MethodPost, "/api/sentinel/toggle", []byte(`{"enabled":true}`)},
		{http.MethodPost, "/api/sentinel/canary", []byte(`{"enabled":true}`)},
		{http.MethodPost, "/api/sentinel/check", []byte(`{}`)},
		{http.MethodGet, "/api/sentinel/alerts", nil},
		{http.MethodPost, "/api/sentinel/alerts/clear", []byte(`{}`)},
	}

	for _, ep := range endpoints {
		// Unauthenticated -> 401
		unauthResp := doReq(handler, ep.method, ep.path, ep.body, "127.0.0.1:8787", nil, nil)
		_ = unauthResp.Body.Close()
		assertSecurityHeaders(t, unauthResp)
		if unauthResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauth %s %s: status=%d, want 401", ep.method, ep.path, unauthResp.StatusCode)
		}

		// Bad Host -> 403
		badHostResp := doReq(handler, ep.method, ep.path, ep.body, "evil.com:8787", nil, hdr)
		_ = badHostResp.Body.Close()
		if badHostResp.StatusCode != http.StatusForbidden {
			t.Fatalf("bad host %s %s: status=%d, want 403", ep.method, ep.path, badHostResp.StatusCode)
		}

		// Bad Origin on state-changing routes -> 403
		if ep.method == http.MethodPost {
			badOriginResp := doReq(handler, ep.method, ep.path, ep.body, "127.0.0.1:8787", nil, map[string]string{
				headerToken: "p3-fallback-token",
				"Origin":    "http://evil.com",
			})
			_ = badOriginResp.Body.Close()
			if badOriginResp.StatusCode != http.StatusForbidden {
				t.Fatalf("bad origin %s %s: status=%d, want 403", ep.method, ep.path, badOriginResp.StatusCode)
			}
		}

		// Wrong method -> 405
		wrongMethod := http.MethodGet
		if ep.method == http.MethodGet {
			wrongMethod = http.MethodPost
		}
		wrongResp := doReq(handler, wrongMethod, ep.path, nil, "127.0.0.1:8787", nil, hdr)
		_ = wrongResp.Body.Close()
		if wrongResp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("wrong method %s %s: status=%d, want 405", wrongMethod, ep.path, wrongResp.StatusCode)
		}

		// Non-Phase3Backend -> 501
		resp := doReq(handler, ep.method, ep.path, ep.body, "127.0.0.1:8787", nil, hdr)
		_ = resp.Body.Close()
		assertSecurityHeaders(t, resp)
		if resp.StatusCode != http.StatusNotImplemented {
			t.Fatalf("501 fallback %s %s: status=%d, want 501", ep.method, ep.path, resp.StatusCode)
		}
	}
}

func TestPhase3Endpoints(t *testing.T) {
	backend := newPhase3MockBackend()
	srv, err := New(Config{Addr: "127.0.0.1:0", Token: "p3-token"}, backend)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	handler := srv.httpServer.Handler
	hdr := map[string]string{headerToken: "p3-token"}

	// 1. POST /api/sandbox/profile (valid + invalid preset/network + unknown field)
	resp := doReq(handler, http.MethodPost, "/api/sandbox/profile?lang=zh-Hans", []byte(`{"preset":"strict","work_dir":"/tmp/proj","network_mode":"none"}`), "127.0.0.1:8787", nil, hdr)
	var prof model.SandboxProfileResult
	if err := json.NewDecoder(resp.Body).Decode(&prof); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode sandbox profile: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || prof.Preset != "strict" || prof.NetworkMode != "none" || prof.Summary != "profile:strict:none:zh-Hans" {
		t.Fatalf("sandbox profile unexpected: status=%d prof=%+v", resp.StatusCode, prof)
	}

	resp = doReq(handler, http.MethodPost, "/api/sandbox/profile", []byte(`{"preset":"bogus"}`), "127.0.0.1:8787", nil, hdr)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("sandbox profile invalid preset status=%d, want 400", resp.StatusCode)
	}

	resp = doReq(handler, http.MethodPost, "/api/sandbox/profile", []byte(`{"network_mode":"tor"}`), "127.0.0.1:8787", nil, hdr)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("sandbox profile invalid network status=%d, want 400", resp.StatusCode)
	}

	// 2. POST /api/sandbox/check (flat + nested + validation)
	resp = doReq(handler, http.MethodPost, "/api/sandbox/check?lang=en", []byte(`{"preset":"standard","op":"file-read","target":"~/.ssh/id_ed25519"}`), "127.0.0.1:8787", nil, hdr)
	var eval model.SandboxAccessEval
	if err := json.NewDecoder(resp.Body).Decode(&eval); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode sandbox check: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || eval.Allowed || eval.Operation != "file-read" || eval.Reason != "check:en" {
		t.Fatalf("sandbox check unexpected: status=%d eval=%+v", resp.StatusCode, eval)
	}

	resp = doReq(handler, http.MethodPost, "/api/sandbox/check", []byte(`{"spec":{"preset":"strict","network_mode":"none"},"op":"network","target":"example.com:443"}`), "127.0.0.1:8787", nil, hdr)
	if err := json.NewDecoder(resp.Body).Decode(&eval); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode nested sandbox check: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || eval.Allowed || eval.Preset != "strict" {
		t.Fatalf("nested sandbox check unexpected: status=%d eval=%+v", resp.StatusCode, eval)
	}

	resp = doReq(handler, http.MethodPost, "/api/sandbox/check", []byte(`{"op":"exec","target":"/bin/sh"}`), "127.0.0.1:8787", nil, hdr)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("sandbox check invalid op status=%d, want 400", resp.StatusCode)
	}

	resp = doReq(handler, http.MethodPost, "/api/sandbox/check", []byte(`{"op":"file-read","target":""}`), "127.0.0.1:8787", nil, hdr)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("sandbox check empty target status=%d, want 400", resp.StatusCode)
	}

	// 3. MCP list, wrap, unwrap
	resp = doReq(handler, http.MethodGet, "/api/sandbox/mcp?lang=zh-Hans", nil, "127.0.0.1:8787", nil, hdr)
	var mcpList []model.MCPWrapStatus
	if err := json.NewDecoder(resp.Body).Decode(&mcpList); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode mcp list: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(mcpList) != 2 || mcpList[0].IsWrapped {
		t.Fatalf("mcp list unexpected: status=%d list=%+v", resp.StatusCode, mcpList)
	}

	resp = doReq(handler, http.MethodPost, "/api/sandbox/mcp/wrap?lang=zh-Hans", []byte(`{"asset_id":"ai-1","preset":"strict"}`), "127.0.0.1:8787", nil, hdr)
	var wrapRes model.MCPWrapResult
	if err := json.NewDecoder(resp.Body).Decode(&wrapRes); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode mcp wrap: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !wrapRes.Success || !wrapRes.IsWrapped || wrapRes.Preset != "strict" || wrapRes.Message != "wrapped:zh-Hans" {
		t.Fatalf("mcp wrap unexpected: status=%d res=%+v", resp.StatusCode, wrapRes)
	}

	resp = doReq(handler, http.MethodPost, "/api/sandbox/mcp/wrap", []byte(`{"asset_id":"","preset":"standard"}`), "127.0.0.1:8787", nil, hdr)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("mcp wrap empty asset_id status=%d, want 400", resp.StatusCode)
	}

	resp = doReq(handler, http.MethodPost, "/api/sandbox/mcp/unwrap?lang=en", []byte(`{"asset_id":"ai-1"}`), "127.0.0.1:8787", nil, hdr)
	var unwrapRes model.MCPWrapResult
	if err := json.NewDecoder(resp.Body).Decode(&unwrapRes); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode mcp unwrap: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !unwrapRes.Success || unwrapRes.IsWrapped || unwrapRes.Message != "unwrapped:en" {
		t.Fatalf("mcp unwrap unexpected: status=%d res=%+v", resp.StatusCode, unwrapRes)
	}

	// 4. Sentinel status, toggle, canary, check, alerts, clear
	resp = doReq(handler, http.MethodGet, "/api/sentinel/status?lang=en", nil, "127.0.0.1:8787", nil, hdr)
	var st model.SentinelStatus
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode sentinel status: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || st.Enabled || st.WatchedCount != 12 {
		t.Fatalf("sentinel status unexpected: status=%d st=%+v", resp.StatusCode, st)
	}

	resp = doReq(handler, http.MethodPost, "/api/sentinel/toggle", []byte(`{"enabled":true,"interval_seconds":10}`), "127.0.0.1:8787", nil, hdr)
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode sentinel toggle: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !st.Enabled || !st.Running || st.IntervalSeconds != 10 {
		t.Fatalf("sentinel toggle unexpected: status=%d st=%+v", resp.StatusCode, st)
	}

	resp = doReq(handler, http.MethodPost, "/api/sentinel/toggle", []byte(`{}`), "127.0.0.1:8787", nil, hdr)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("sentinel toggle missing enabled status=%d, want 400", resp.StatusCode)
	}

	resp = doReq(handler, http.MethodPost, "/api/sentinel/canary", []byte(`{"enabled":true}`), "127.0.0.1:8787", nil, hdr)
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode sentinel canary: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !st.CanaryEnabled {
		t.Fatalf("sentinel canary unexpected: status=%d st=%+v", resp.StatusCode, st)
	}

	resp = doReq(handler, http.MethodPost, "/api/sentinel/check?lang=zh-Hans", nil, "127.0.0.1:8787", nil, hdr)
	var newAlerts []model.SentinelAlert
	if err := json.NewDecoder(resp.Body).Decode(&newAlerts); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode sentinel check: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(newAlerts) != 1 || newAlerts[0].ChangeType != "canary_triggered" {
		t.Fatalf("sentinel check unexpected: status=%d alerts=%+v", resp.StatusCode, newAlerts)
	}

	resp = doReq(handler, http.MethodGet, "/api/sentinel/alerts?limit=1", nil, "127.0.0.1:8787", nil, hdr)
	var listed []model.SentinelAlert
	if err := json.NewDecoder(resp.Body).Decode(&listed); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode sentinel alerts: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(listed) != 1 || listed[0].ID != "al-check" {
		t.Fatalf("sentinel alerts limit=1 unexpected: status=%d listed=%+v", resp.StatusCode, listed)
	}

	resp = doReq(handler, http.MethodGet, "/api/sentinel/alerts?limit=0", nil, "127.0.0.1:8787", nil, hdr)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("sentinel alerts limit=0 status=%d, want 400", resp.StatusCode)
	}

	resp = doReq(handler, http.MethodPost, "/api/sentinel/alerts/clear", []byte(`{}`), "127.0.0.1:8787", nil, hdr)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("sentinel alerts clear status=%d, want 200", resp.StatusCode)
	}

	resp = doReq(handler, http.MethodGet, "/api/sentinel/alerts", nil, "127.0.0.1:8787", nil, hdr)
	var clearedAlerts []model.SentinelAlert
	if err := json.NewDecoder(resp.Body).Decode(&clearedAlerts); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode cleared alerts: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(clearedAlerts) != 0 {
		t.Fatalf("cleared alerts unexpected: status=%d len=%d", resp.StatusCode, len(clearedAlerts))
	}
}
