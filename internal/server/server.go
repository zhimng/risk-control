package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"riskcontrol/internal/model"
	"riskcontrol/internal/ui"
)

const (
	defaultListenAddr = "127.0.0.1:8787"
	sessionCookieName = "riskctl_session"
	headerToken       = "X-RiskCtl-Token"
	maxJSONBodyBytes  = 1 << 20 // 1 MiB
	cspPolicy         = "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'"
)

// Backend defines the scan, baseline, and policy operations exposed by the HTTP server.
type Backend interface {
	LatestReport(ctx context.Context) (*model.ScanReport, error)
	RunScan(ctx context.Context) (*model.ScanReport, error)
	ListBaselines() ([]model.BaselineMeta, error)
	SaveBaseline(report *model.ScanReport) (*model.BaselineMeta, error)
	GetPolicy() (model.PolicyConfig, error)
	UpdatePolicy(p model.PolicyConfig) (model.PolicyConfig, error)
}

// LocalizedBackend is an optional extension of Backend supporting language-aware reports and scans.
type LocalizedBackend interface {
	LatestReportWithLang(ctx context.Context, lang string) (*model.ScanReport, error)
	RunScanWithLang(ctx context.Context, lang string) (*model.ScanReport, error)
}

// Phase2Backend is an optional extension of Backend supporting safe cleanup,
// backup restoration, shim guard management, intercept evaluation, and audit ledger queries.
type Phase2Backend interface {
	PreviewCleanup(ctx context.Context, req model.CleanupRequest, lang string) (*model.CleanupPlan, error)
	ExecuteCleanup(ctx context.Context, req model.CleanupRequest, lang string) (*model.CleanupResult, error)
	ListCleanupBackups() ([]model.BackupMeta, error)
	RestoreCleanupBackup(backupID string, lang string) (*model.CleanupResult, error)
	ShimStatus() (model.ShimStatus, error)
	SetShimEnabled(enabled bool) (model.ShimStatus, error)
	EvaluateIntercept(tool string, args []string, forceAI bool, lang string) (model.InterceptEval, error)
	ListLedger(limit int) ([]model.InstallEvent, error)
	ClearLedger() error
}

// Phase3Backend is an optional extension of Backend supporting Seatbelt kernel sandboxing,
// MCP server wrap/unwrap management, and background sentinel & canary monitoring.
type Phase3Backend interface {
	GenerateSandboxProfile(spec model.SandboxProfileSpec, lang string) (model.SandboxProfileResult, error)
	CheckSandboxAccess(spec model.SandboxProfileSpec, op string, target string, lang string) (model.SandboxAccessEval, error)
	ListMCPSandboxStatus(ctx context.Context, lang string) ([]model.MCPWrapStatus, error)
	WrapMCPSandbox(ctx context.Context, assetID string, preset string, workDir string, lang string) (*model.MCPWrapResult, error)
	UnwrapMCPSandbox(assetID string, lang string) (*model.MCPWrapResult, error)
	SentinelStatus(lang string) (model.SentinelStatus, error)
	SetSentinelEnabled(enabled bool, intervalSec int, lang string) (model.SentinelStatus, error)
	SetSentinelCanary(enabled bool, lang string) (model.SentinelStatus, error)
	RunSentinelCheck(ctx context.Context, lang string) ([]model.SentinelAlert, error)
	ListSentinelAlerts(limit int) ([]model.SentinelAlert, error)
	ClearSentinelAlerts() error
}

// Config configures the loopback-only RiskControl HTTP server.
type Config struct {
	Addr  string // e.g. "127.0.0.1:0" or "127.0.0.1:8787"; MUST reject non-loopback!
	Token string // optional; if empty, New() generates 32-byte crypto/rand hex
}

// Server serves the RiskControl web console and authenticated local JSON API.
type Server struct {
	addr       string
	token      string
	cookieVal  string
	backend    Backend
	assetsFS   fs.FS
	httpServer *http.Server

	mu       sync.Mutex
	started  bool
	listener net.Listener
	stopCh   chan struct{}
	serveErr chan error
}

// New validates Config (strictly enforcing loopback-only binding), prepares embedded UI assets,
// and returns a ready-to-start Server.
func New(cfg Config, backend Backend) (*Server, error) {
	if backend == nil {
		return nil, errors.New("server backend must not be nil")
	}

	addr, err := validateLoopbackListenAddr(cfg.Addr)
	if err != nil {
		return nil, err
	}

	token := strings.TrimSpace(cfg.Token)
	if token == "" {
		token, err = generateHexToken(32)
		if err != nil {
			return nil, fmt.Errorf("generate auth token: %w", err)
		}
	}

	cookieVal, err := generateHexToken(32)
	if err != nil {
		return nil, fmt.Errorf("generate session cookie secret: %w", err)
	}

	assetsFS, err := ui.Assets()
	if err != nil {
		return nil, fmt.Errorf("load embedded ui assets: %w", err)
	}

	s := &Server{
		addr:      addr,
		token:     token,
		cookieVal: cookieVal,
		backend:   backend,
		assetsFS:  assetsFS,
	}

	s.httpServer = &http.Server{
		Addr:              addr,
		Handler:           s.routes(),
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	return s, nil
}

// Token returns the authentication token required to establish a session or call /api/* directly.
func (s *Server) Token() string {
	return s.token
}

// Start binds the loopback TCP listener and begins serving HTTP requests until Shutdown or ctx cancel.
func (s *Server) Start(ctx context.Context) (string, error) {
	addr, err := validateLoopbackListenAddr(s.addr)
	if err != nil {
		return "", err
	}

	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return "", errors.New("server already started")
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.mu.Unlock()
		return "", fmt.Errorf("listen %s: %w", addr, err)
	}

	s.started = true
	s.listener = ln
	s.stopCh = make(chan struct{})
	s.serveErr = make(chan error, 1)
	stopCh := s.stopCh
	serveErr := s.serveErr
	s.mu.Unlock()

	boundAddr := ln.Addr().String()

	go func() {
		err := s.httpServer.Serve(ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErr <- err
		}
		close(serveErr)
	}()

	if ctx != nil && ctx.Done() != nil {
		go func() {
			select {
			case <-ctx.Done():
				_ = s.Shutdown(context.Background())
			case <-stopCh:
			}
		}()
	}

	return boundAddr, nil
}

// Shutdown gracefully stops the HTTP server.
func (s *Server) Shutdown(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	s.mu.Lock()
	if !s.started {
		s.mu.Unlock()
		return nil
	}
	stopCh := s.stopCh
	s.stopCh = nil
	s.started = false
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}

	return s.httpServer.Shutdown(ctx)
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/health", s.requireAPIAuth(s.handleHealth))
	mux.HandleFunc("/api/report", s.requireAPIAuth(s.handleReport))
	mux.HandleFunc("/api/scan", s.requireAPIAuth(s.handleScan))
	mux.HandleFunc("/api/baselines", s.requireAPIAuth(s.handleBaselines))
	mux.HandleFunc("/api/policy", s.requireAPIAuth(s.handlePolicy))
	mux.HandleFunc("/api/cleanup/preview", s.requireAPIAuth(s.handleCleanupPreview))
	mux.HandleFunc("/api/cleanup/apply", s.requireAPIAuth(s.handleCleanupApply))
	mux.HandleFunc("/api/cleanup/backups", s.requireAPIAuth(s.handleCleanupBackups))
	mux.HandleFunc("/api/cleanup/restore", s.requireAPIAuth(s.handleCleanupRestore))
	mux.HandleFunc("/api/shim/status", s.requireAPIAuth(s.handleShimStatus))
	mux.HandleFunc("/api/shim/toggle", s.requireAPIAuth(s.handleShimToggle))
	mux.HandleFunc("/api/intercept/evaluate", s.requireAPIAuth(s.handleInterceptEvaluate))
	mux.HandleFunc("/api/ledger", s.requireAPIAuth(s.handleLedger))
	mux.HandleFunc("/api/ledger/clear", s.requireAPIAuth(s.handleLedgerClear))
	mux.HandleFunc("/api/sandbox/profile", s.requireAPIAuth(s.handleSandboxProfile))
	mux.HandleFunc("/api/sandbox/check", s.requireAPIAuth(s.handleSandboxCheck))
	mux.HandleFunc("/api/sandbox/mcp", s.requireAPIAuth(s.handleSandboxMCP))
	mux.HandleFunc("/api/sandbox/mcp/wrap", s.requireAPIAuth(s.handleSandboxMCPWrap))
	mux.HandleFunc("/api/sandbox/mcp/unwrap", s.requireAPIAuth(s.handleSandboxMCPUnwrap))
	mux.HandleFunc("/api/sentinel/status", s.requireAPIAuth(s.handleSentinelStatus))
	mux.HandleFunc("/api/sentinel/toggle", s.requireAPIAuth(s.handleSentinelToggle))
	mux.HandleFunc("/api/sentinel/canary", s.requireAPIAuth(s.handleSentinelCanary))
	mux.HandleFunc("/api/sentinel/check", s.requireAPIAuth(s.handleSentinelCheck))
	mux.HandleFunc("/api/sentinel/alerts", s.requireAPIAuth(s.handleSentinelAlerts))
	mux.HandleFunc("/api/sentinel/alerts/clear", s.requireAPIAuth(s.handleSentinelAlertsClear))
	mux.HandleFunc("/", s.handleUI)

	return s.securityMiddleware(mux)
}

func (s *Server) securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)

		if !isLoopbackHostHeader(r.Host) {
			writeJSONError(w, http.StatusForbidden, "forbidden host header")
			return
		}

		if isStateChangingMethod(r.Method) {
			if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" && !isOwnOrigin(origin, r.Host) {
				writeJSONError(w, http.StatusForbidden, "forbidden origin header")
				return
			}
			// Other pages cannot send JSON without a CORS preflight, which is never granted.
			if r.ContentLength != 0 && !isJSONContentType(r.Header.Get("Content-Type")) {
				writeJSONError(w, http.StatusUnsupportedMediaType, "content type must be application/json")
				return
			}
		}
		if strings.HasPrefix(r.URL.Path, "/api/") && !isOwnFetchSite(r.Header.Get("Sec-Fetch-Site")) {
			writeJSONError(w, http.StatusForbidden, "cross-origin API request")
			return
		}

		next.ServeHTTP(w, r)
	})
}

func setSecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", cspPolicy)
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
}

func (s *Server) requireAPIAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !s.isAuthenticated(r) {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized: valid session cookie or token required")
			return
		}
		next(w, r)
	}
}

func (s *Server) isAuthenticated(r *http.Request) bool {
	if tok := strings.TrimSpace(r.Header.Get(headerToken)); tok != "" {
		if constantTimeEqual(tok, s.token) {
			return true
		}
	}

	if auth := strings.TrimSpace(r.Header.Get("Authorization")); auth != "" {
		if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
			bearer := strings.TrimSpace(auth[7:])
			if constantTimeEqual(bearer, s.token) {
				return true
			}
		}
	}

	if c, err := r.Cookie(sessionCookieName); err == nil {
		if constantTimeEqual(c.Value, s.cookieVal) {
			return true
		}
	}

	return false
}

func (s *Server) handleUI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	cleanPath := path.Clean("/" + r.URL.Path)
	if cleanPath == "/" {
		if qTok := r.URL.Query().Get("token"); qTok != "" {
			if !constantTimeEqual(qTok, s.token) {
				writeJSONError(w, http.StatusUnauthorized, "invalid access token")
				return
			}
			http.SetCookie(w, &http.Cookie{
				Name:     sessionCookieName,
				Value:    s.cookieVal,
				Path:     "/",
				HttpOnly: true,
				SameSite: http.SameSiteStrictMode,
			})
		}
		s.serveStaticFile(w, r, "index.html", "text/html; charset=utf-8")
		return
	}

	rel := strings.TrimPrefix(cleanPath, "/")
	rel = strings.TrimPrefix(rel, "assets/")
	switch rel {
	case "styles.css":
		s.serveStaticFile(w, r, "styles.css", "text/css; charset=utf-8")
	case "app.js":
		s.serveStaticFile(w, r, "app.js", "application/javascript; charset=utf-8")
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) serveStaticFile(w http.ResponseWriter, r *http.Request, name, contentType string) {
	data, err := fs.ReadFile(s.assetsFS, name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(data)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var (
		report *model.ScanReport
		err    error
	)
	lang := strings.TrimSpace(r.URL.Query().Get("lang"))
	if lang != "" {
		if lb, ok := s.backend.(LocalizedBackend); ok {
			report, err = lb.LatestReportWithLang(r.Context(), lang)
		} else {
			report, err = s.backend.LatestReport(r.Context())
		}
	} else {
		report, err = s.backend.LatestReport(r.Context())
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("load latest report: %v", err))
		return
	}
	if report == nil {
		writeJSONError(w, http.StatusNotFound, "no scan report available")
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var (
		report *model.ScanReport
		err    error
	)
	lang := strings.TrimSpace(r.URL.Query().Get("lang"))
	if lang != "" {
		if lb, ok := s.backend.(LocalizedBackend); ok {
			report, err = lb.RunScanWithLang(r.Context(), lang)
		} else {
			report, err = s.backend.RunScan(r.Context())
		}
	} else {
		report, err = s.backend.RunScan(r.Context())
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("run scan: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) handleBaselines(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		list, err := s.backend.ListBaselines()
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("list baselines: %v", err))
			return
		}
		if list == nil {
			list = []model.BaselineMeta{}
		}
		writeJSON(w, http.StatusOK, list)
	case http.MethodPost:
		var report *model.ScanReport
		if r.Body != nil {
			limited := io.LimitReader(r.Body, maxJSONBodyBytes)
			raw, err := io.ReadAll(limited)
			if err != nil {
				writeJSONError(w, http.StatusBadRequest, "read request body failed")
				return
			}
			trimmed := strings.TrimSpace(string(raw))
			if trimmed != "" && trimmed != "{}" {
				var candidate model.ScanReport
				if err := json.Unmarshal(raw, &candidate); err != nil {
					writeJSONError(w, http.StatusBadRequest, "invalid scan report JSON")
					return
				}
				if candidate.ReportID != "" || !candidate.GeneratedAt.IsZero() {
					report = &candidate
				}
			}
		}
		if report == nil {
			var err error
			report, err = s.backend.LatestReport(r.Context())
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("load latest report for baseline: %v", err))
				return
			}
		}
		meta, err := s.backend.SaveBaseline(report)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("save baseline: %v", err))
			return
		}
		writeJSON(w, http.StatusCreated, meta)
	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handlePolicy(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		policy, err := s.backend.GetPolicy()
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("get policy: %v", err))
			return
		}
		writeJSON(w, http.StatusOK, policy)
	case http.MethodPut:
		r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
		var req model.PolicyConfig
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid policy JSON: %v", err))
			return
		}
		mode := strings.ToUpper(strings.TrimSpace(req.InterceptMode))
		if mode != "A" && mode != "B" {
			writeJSONError(w, http.StatusBadRequest, "intercept_mode must be \"A\" or \"B\"")
			return
		}
		req.InterceptMode = mode
		req.Language = strings.TrimSpace(req.Language)

		updated, err := s.backend.UpdatePolicy(req)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("update policy: %v", err))
			return
		}
		writeJSON(w, http.StatusOK, updated)
	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) phase2Backend(w http.ResponseWriter) (Phase2Backend, bool) {
	p2, ok := s.backend.(Phase2Backend)
	if !ok {
		writeJSONError(w, http.StatusNotImplemented, "phase 2 operations not implemented by backend")
		return nil, false
	}
	return p2, true
}

func decodeJSONStrict(w http.ResponseWriter, r *http.Request, dst any) bool {
	if r.Body == nil {
		writeJSONError(w, http.StatusBadRequest, "request body required")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid JSON body: %v", err))
		return false
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		writeJSONError(w, http.StatusBadRequest, "unexpected trailing JSON data")
		return false
	}
	return true
}

func validateCleanupRequest(req *model.CleanupRequest) error {
	req.Action = strings.TrimSpace(req.Action)
	req.Domain = strings.TrimSpace(req.Domain)
	req.ID = strings.TrimSpace(req.ID)
	switch req.Action {
	case "purge_npx_cache":
		return nil
	case "remove_asset":
		if req.Domain != "software" && req.Domain != "ai_asset" {
			return errors.New("domain must be \"software\" or \"ai_asset\" for remove_asset")
		}
		if req.ID == "" {
			return errors.New("id is required for remove_asset")
		}
		return nil
	default:
		return errors.New("action must be \"remove_asset\" or \"purge_npx_cache\"")
	}
}

func (s *Server) handleCleanupPreview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	p2, ok := s.phase2Backend(w)
	if !ok {
		return
	}
	var req model.CleanupRequest
	if !decodeJSONStrict(w, r, &req) {
		return
	}
	if err := validateCleanupRequest(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	lang := strings.TrimSpace(r.URL.Query().Get("lang"))
	plan, err := p2.PreviewCleanup(r.Context(), req, lang)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("preview cleanup: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, plan)
}

func (s *Server) handleCleanupApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	p2, ok := s.phase2Backend(w)
	if !ok {
		return
	}
	var req model.CleanupRequest
	if !decodeJSONStrict(w, r, &req) {
		return
	}
	if err := validateCleanupRequest(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	lang := strings.TrimSpace(r.URL.Query().Get("lang"))
	res, err := p2.ExecuteCleanup(r.Context(), req, lang)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("execute cleanup: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleCleanupBackups(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	p2, ok := s.phase2Backend(w)
	if !ok {
		return
	}
	list, err := p2.ListCleanupBackups()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("list cleanup backups: %v", err))
		return
	}
	if list == nil {
		list = []model.BackupMeta{}
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleCleanupRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	p2, ok := s.phase2Backend(w)
	if !ok {
		return
	}
	var req struct {
		BackupID string `json:"backup_id"`
	}
	if !decodeJSONStrict(w, r, &req) {
		return
	}
	req.BackupID = strings.TrimSpace(req.BackupID)
	if req.BackupID == "" {
		writeJSONError(w, http.StatusBadRequest, "backup_id is required")
		return
	}
	lang := strings.TrimSpace(r.URL.Query().Get("lang"))
	res, err := p2.RestoreCleanupBackup(req.BackupID, lang)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("restore cleanup backup: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleShimStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	p2, ok := s.phase2Backend(w)
	if !ok {
		return
	}
	st, err := p2.ShimStatus()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("get shim status: %v", err))
		return
	}
	if st.ManagedTools == nil {
		st.ManagedTools = []string{}
	}
	if st.ActiveTools == nil {
		st.ActiveTools = []string{}
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleShimToggle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	p2, ok := s.phase2Backend(w)
	if !ok {
		return
	}
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if !decodeJSONStrict(w, r, &req) {
		return
	}
	if req.Enabled == nil {
		writeJSONError(w, http.StatusBadRequest, "enabled boolean is required")
		return
	}
	st, err := p2.SetShimEnabled(*req.Enabled)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("set shim enabled: %v", err))
		return
	}
	if st.ManagedTools == nil {
		st.ManagedTools = []string{}
	}
	if st.ActiveTools == nil {
		st.ActiveTools = []string{}
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleInterceptEvaluate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	p2, ok := s.phase2Backend(w)
	if !ok {
		return
	}
	var req struct {
		Tool    string   `json:"tool"`
		Args    []string `json:"args"`
		ForceAI bool     `json:"force_ai"`
		Lang    string   `json:"lang,omitempty"`
	}
	if !decodeJSONStrict(w, r, &req) {
		return
	}
	req.Tool = strings.TrimSpace(req.Tool)
	if req.Tool == "" {
		writeJSONError(w, http.StatusBadRequest, "tool is required")
		return
	}
	lang := strings.TrimSpace(r.URL.Query().Get("lang"))
	if lang == "" {
		lang = strings.TrimSpace(req.Lang)
	}
	eval, err := p2.EvaluateIntercept(req.Tool, req.Args, req.ForceAI, lang)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("evaluate intercept: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, eval)
}

func (s *Server) handleLedger(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	p2, ok := s.phase2Backend(w)
	if !ok {
		return
	}
	limit := 200
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed <= 0 {
			writeJSONError(w, http.StatusBadRequest, "limit must be a positive integer")
			return
		}
		limit = parsed
	}
	events, err := p2.ListLedger(limit)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("list ledger: %v", err))
		return
	}
	if events == nil {
		events = []model.InstallEvent{}
	}
	writeJSON(w, http.StatusOK, events)
}

func (s *Server) handleLedgerClear(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	p2, ok := s.phase2Backend(w)
	if !ok {
		return
	}
	if err := p2.ClearLedger(); err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("clear ledger: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) phase3Backend(w http.ResponseWriter) (Phase3Backend, bool) {
	p3, ok := s.backend.(Phase3Backend)
	if !ok {
		writeJSONError(w, http.StatusNotImplemented, "phase 3 operations not implemented by backend")
		return nil, false
	}
	return p3, true
}

func validateSandboxSpec(spec *model.SandboxProfileSpec) error {
	spec.Preset = strings.ToLower(strings.TrimSpace(spec.Preset))
	if spec.Preset != "" && spec.Preset != "standard" && spec.Preset != "strict" {
		return errors.New("preset must be \"standard\" or \"strict\"")
	}
	spec.WorkDir = strings.TrimSpace(spec.WorkDir)
	spec.NetworkMode = strings.ToLower(strings.TrimSpace(spec.NetworkMode))
	if spec.NetworkMode != "" && spec.NetworkMode != "outbound" && spec.NetworkMode != "loopback" && spec.NetworkMode != "none" {
		return errors.New("network_mode must be \"outbound\", \"loopback\", or \"none\"")
	}
	return nil
}

func decodeOptionalJSONStrict(w http.ResponseWriter, r *http.Request, dst any) bool {
	if r.Body == nil {
		return true
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("read request body: %v", err))
		return false
	}
	if strings.TrimSpace(string(raw)) == "" {
		return true
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid JSON body: %v", err))
		return false
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		writeJSONError(w, http.StatusBadRequest, "unexpected trailing JSON data")
		return false
	}
	return true
}

func (s *Server) handleSandboxProfile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	p3, ok := s.phase3Backend(w)
	if !ok {
		return
	}
	var req struct {
		Preset           string   `json:"preset,omitempty"`
		WorkDir          string   `json:"work_dir,omitempty"`
		NetworkMode      string   `json:"network_mode,omitempty"`
		ExtraReadPaths   []string `json:"extra_read_paths,omitempty"`
		ExtraWritePaths  []string `json:"extra_write_paths,omitempty"`
		ExtraDeniedPaths []string `json:"extra_denied_paths,omitempty"`
		Lang             string   `json:"lang,omitempty"`
	}
	if !decodeOptionalJSONStrict(w, r, &req) {
		return
	}
	spec := model.SandboxProfileSpec{
		Preset:           req.Preset,
		WorkDir:          req.WorkDir,
		NetworkMode:      req.NetworkMode,
		ExtraReadPaths:   req.ExtraReadPaths,
		ExtraWritePaths:  req.ExtraWritePaths,
		ExtraDeniedPaths: req.ExtraDeniedPaths,
	}
	if err := validateSandboxSpec(&spec); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	lang := strings.TrimSpace(r.URL.Query().Get("lang"))
	if lang == "" {
		lang = strings.TrimSpace(req.Lang)
	}
	res, err := p3.GenerateSandboxProfile(spec, lang)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("generate sandbox profile: %v", err))
		return
	}
	if res.DeniedPaths == nil {
		res.DeniedPaths = []string{}
	}
	if res.WritableDirs == nil {
		res.WritableDirs = []string{}
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSandboxCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	p3, ok := s.phase3Backend(w)
	if !ok {
		return
	}
	var req struct {
		Spec             *model.SandboxProfileSpec `json:"spec,omitempty"`
		Preset           string                    `json:"preset,omitempty"`
		WorkDir          string                    `json:"work_dir,omitempty"`
		NetworkMode      string                    `json:"network_mode,omitempty"`
		ExtraReadPaths   []string                  `json:"extra_read_paths,omitempty"`
		ExtraWritePaths  []string                  `json:"extra_write_paths,omitempty"`
		ExtraDeniedPaths []string                  `json:"extra_denied_paths,omitempty"`
		Op               string                    `json:"op"`
		Target           string                    `json:"target"`
		Lang             string                    `json:"lang,omitempty"`
	}
	if !decodeJSONStrict(w, r, &req) {
		return
	}
	req.Op = strings.ToLower(strings.TrimSpace(req.Op))
	if req.Op != "file-read" && req.Op != "file-write" && req.Op != "network" {
		writeJSONError(w, http.StatusBadRequest, "op must be \"file-read\", \"file-write\", or \"network\"")
		return
	}
	req.Target = strings.TrimSpace(req.Target)
	if req.Target == "" {
		writeJSONError(w, http.StatusBadRequest, "target is required")
		return
	}
	spec := model.SandboxProfileSpec{
		Preset:           req.Preset,
		WorkDir:          req.WorkDir,
		NetworkMode:      req.NetworkMode,
		ExtraReadPaths:   req.ExtraReadPaths,
		ExtraWritePaths:  req.ExtraWritePaths,
		ExtraDeniedPaths: req.ExtraDeniedPaths,
	}
	if req.Spec != nil {
		spec = *req.Spec
		if spec.Preset == "" {
			spec.Preset = req.Preset
		}
		if spec.WorkDir == "" {
			spec.WorkDir = req.WorkDir
		}
		if spec.NetworkMode == "" {
			spec.NetworkMode = req.NetworkMode
		}
	}
	if err := validateSandboxSpec(&spec); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	lang := strings.TrimSpace(r.URL.Query().Get("lang"))
	if lang == "" {
		lang = strings.TrimSpace(req.Lang)
	}
	eval, err := p3.CheckSandboxAccess(spec, req.Op, req.Target, lang)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("check sandbox access: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, eval)
}

func (s *Server) handleSandboxMCP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	p3, ok := s.phase3Backend(w)
	if !ok {
		return
	}
	lang := strings.TrimSpace(r.URL.Query().Get("lang"))
	items, err := p3.ListMCPSandboxStatus(r.Context(), lang)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("list mcp sandbox status: %v", err))
		return
	}
	if items == nil {
		items = []model.MCPWrapStatus{}
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handleSandboxMCPWrap(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	p3, ok := s.phase3Backend(w)
	if !ok {
		return
	}
	var req struct {
		AssetID string `json:"asset_id"`
		Preset  string `json:"preset,omitempty"`
		WorkDir string `json:"work_dir,omitempty"`
		Lang    string `json:"lang,omitempty"`
	}
	if !decodeJSONStrict(w, r, &req) {
		return
	}
	req.AssetID = strings.TrimSpace(req.AssetID)
	if req.AssetID == "" {
		writeJSONError(w, http.StatusBadRequest, "asset_id is required")
		return
	}
	req.Preset = strings.ToLower(strings.TrimSpace(req.Preset))
	if req.Preset == "" {
		req.Preset = "standard"
	}
	if req.Preset != "standard" && req.Preset != "strict" {
		writeJSONError(w, http.StatusBadRequest, "preset must be \"standard\" or \"strict\"")
		return
	}
	lang := strings.TrimSpace(r.URL.Query().Get("lang"))
	if lang == "" {
		lang = strings.TrimSpace(req.Lang)
	}
	res, err := p3.WrapMCPSandbox(r.Context(), req.AssetID, req.Preset, req.WorkDir, lang)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("wrap mcp sandbox: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSandboxMCPUnwrap(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	p3, ok := s.phase3Backend(w)
	if !ok {
		return
	}
	var req struct {
		AssetID string `json:"asset_id"`
		Lang    string `json:"lang,omitempty"`
	}
	if !decodeJSONStrict(w, r, &req) {
		return
	}
	req.AssetID = strings.TrimSpace(req.AssetID)
	if req.AssetID == "" {
		writeJSONError(w, http.StatusBadRequest, "asset_id is required")
		return
	}
	lang := strings.TrimSpace(r.URL.Query().Get("lang"))
	if lang == "" {
		lang = strings.TrimSpace(req.Lang)
	}
	res, err := p3.UnwrapMCPSandbox(req.AssetID, lang)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("unwrap mcp sandbox: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSentinelStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	p3, ok := s.phase3Backend(w)
	if !ok {
		return
	}
	lang := strings.TrimSpace(r.URL.Query().Get("lang"))
	st, err := p3.SentinelStatus(lang)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("get sentinel status: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleSentinelToggle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	p3, ok := s.phase3Backend(w)
	if !ok {
		return
	}
	var req struct {
		Enabled         *bool  `json:"enabled"`
		IntervalSeconds int    `json:"interval_seconds,omitempty"`
		Lang            string `json:"lang,omitempty"`
	}
	if !decodeJSONStrict(w, r, &req) {
		return
	}
	if req.Enabled == nil {
		writeJSONError(w, http.StatusBadRequest, "enabled boolean is required")
		return
	}
	if req.IntervalSeconds < 0 {
		writeJSONError(w, http.StatusBadRequest, "interval_seconds must be non-negative")
		return
	}
	lang := strings.TrimSpace(r.URL.Query().Get("lang"))
	if lang == "" {
		lang = strings.TrimSpace(req.Lang)
	}
	st, err := p3.SetSentinelEnabled(*req.Enabled, req.IntervalSeconds, lang)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("set sentinel enabled: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleSentinelCanary(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	p3, ok := s.phase3Backend(w)
	if !ok {
		return
	}
	var req struct {
		Enabled *bool  `json:"enabled"`
		Lang    string `json:"lang,omitempty"`
	}
	if !decodeJSONStrict(w, r, &req) {
		return
	}
	if req.Enabled == nil {
		writeJSONError(w, http.StatusBadRequest, "enabled boolean is required")
		return
	}
	lang := strings.TrimSpace(r.URL.Query().Get("lang"))
	if lang == "" {
		lang = strings.TrimSpace(req.Lang)
	}
	st, err := p3.SetSentinelCanary(*req.Enabled, lang)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("set sentinel canary: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleSentinelCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	p3, ok := s.phase3Backend(w)
	if !ok {
		return
	}
	var req struct {
		Lang string `json:"lang,omitempty"`
	}
	if !decodeOptionalJSONStrict(w, r, &req) {
		return
	}
	lang := strings.TrimSpace(r.URL.Query().Get("lang"))
	if lang == "" {
		lang = strings.TrimSpace(req.Lang)
	}
	alerts, err := p3.RunSentinelCheck(r.Context(), lang)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("run sentinel check: %v", err))
		return
	}
	if alerts == nil {
		alerts = []model.SentinelAlert{}
	}
	writeJSON(w, http.StatusOK, alerts)
}

func (s *Server) handleSentinelAlerts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	p3, ok := s.phase3Backend(w)
	if !ok {
		return
	}
	limit := 200
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed <= 0 {
			writeJSONError(w, http.StatusBadRequest, "limit must be a positive integer")
			return
		}
		limit = parsed
	}
	alerts, err := p3.ListSentinelAlerts(limit)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("list sentinel alerts: %v", err))
		return
	}
	if alerts == nil {
		alerts = []model.SentinelAlert{}
	}
	writeJSON(w, http.StatusOK, alerts)
}

func (s *Server) handleSentinelAlertsClear(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	p3, ok := s.phase3Backend(w)
	if !ok {
		return
	}
	if err := p3.ClearSentinelAlerts(); err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("clear sentinel alerts: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func validateLoopbackListenAddr(raw string) (string, error) {
	addr := strings.TrimSpace(raw)
	if addr == "" {
		return defaultListenAddr, nil
	}

	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	if !isAllowedLoopbackHost(host) {
		return "", fmt.Errorf("non-loopback listen host %q is forbidden; only 127.0.0.1, ::1, or localhost is allowed", host)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return "", fmt.Errorf("invalid listen port %q", portStr)
	}
	return addr, nil
}

func isAllowedLoopbackHost(host string) bool {
	h := strings.TrimSpace(host)
	return h == "127.0.0.1" || h == "::1" || strings.EqualFold(h, "localhost")
}

func isLoopbackHostHeader(hostHeader string) bool {
	h := strings.TrimSpace(hostHeader)
	if h == "" || strings.ContainsAny(h, "/\\@ \t\r\n") {
		return false
	}

	if parsedHost, portStr, err := net.SplitHostPort(h); err == nil {
		port, pErr := strconv.Atoi(portStr)
		if pErr != nil || port < 1 || port > 65535 {
			return false
		}
		return isAllowedLoopbackHost(parsedHost)
	}

	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		inner := h[1 : len(h)-1]
		return inner == "::1"
	}

	return isAllowedLoopbackHost(h)
}

// isOwnOrigin accepts only the console's own page. A loopback address is not enough: cookies
// ignore ports, so a page on localhost:3000 would arrive with the console's session.
func isOwnOrigin(origin, host string) bool {
	return strings.EqualFold(origin, "http://"+strings.TrimSpace(host))
}

// isOwnFetchSite checks the header browsers add to every request, including reads without an
// Origin. It is empty for command line clients and "none" for an address typed by the user.
func isOwnFetchSite(site string) bool {
	switch strings.ToLower(strings.TrimSpace(site)) {
	case "", "same-origin", "none":
		return true
	default:
		return false
	}
}

func isJSONContentType(value string) bool {
	mediaType, _, err := mime.ParseMediaType(value)
	return err == nil && mediaType == "application/json"
}

func isStateChangingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func constantTimeEqual(a, b string) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func generateHexToken(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
