package persistence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"riskcontrol/internal/i18n"
	"riskcontrol/internal/model"
)

const scannerName = "persistence"

type cmdResult struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
	Err      error
}

type cmdRunner func(ctx context.Context, name string, args ...string) cmdResult

func defaultCmdRunner(ctx context.Context, name string, args ...string) cmdResult {
	cmd := exec.CommandContext(ctx, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
	}
	return cmdResult{
		Stdout:   stdout.Bytes(),
		Stderr:   stderr.Bytes(),
		ExitCode: exitCode,
		Err:      err,
	}
}

type signatureInfo struct {
	Checked bool
	Signed  bool
	Signer  string
}

// Scanner implements model.Scanner for persistence mechanisms and live network listeners.
type Scanner struct {
	runCmd cmdRunner

	sigMu    sync.Mutex
	sigCache map[string]signatureInfo
}

// NewScanner returns a new persistence scanner.
func NewScanner() model.Scanner {
	return newScannerWithRunner(defaultCmdRunner)
}

func newScannerWithRunner(runner cmdRunner) *Scanner {
	if runner == nil {
		runner = defaultCmdRunner
	}
	return &Scanner{
		runCmd:   runner,
		sigCache: make(map[string]signatureInfo),
	}
}

// Name returns the scanner identifier.
func (s *Scanner) Name() string {
	return scannerName
}

// Scan inspects LaunchAgents, LaunchDaemons, cron jobs, shell startup files,
// and (on live root scans) active TCP sockets and processes.
func (s *Scanner) Scan(ctx context.Context, opts model.ScanOptions) (model.ScanFragment, error) {
	if err := ctx.Err(); err != nil {
		return model.ScanFragment{}, err
	}

	lang := i18n.Normalize(opts.Language)
	var frag model.ScanFragment

	homeDir := opts.HomeDir
	if homeDir == "" {
		var err error
		homeDir, err = os.UserHomeDir()
		if err != nil {
			frag.Warnings = append(frag.Warnings, model.ScanWarning{
				Scanner: scannerName,
				Message: i18n.Pick(lang,
					fmt.Sprintf("无法解析用户主目录：%v", err),
					fmt.Sprintf("unable to resolve user home directory: %v", err),
				),
			})
		}
	}

	rootDir := opts.RootDir
	if rootDir == "" {
		rootDir = "/"
	} else {
		rootDir = filepath.Clean(rootDir)
	}
	isLive := rootDir == "/"

	s.scanLaunchd(ctx, homeDir, rootDir, lang, &frag)
	if err := ctx.Err(); err != nil {
		return frag, err
	}

	s.scanCronWithLang(ctx, rootDir, isLive, lang, &frag)
	if err := ctx.Err(); err != nil {
		return frag, err
	}

	s.scanShellRC(ctx, homeDir, rootDir, lang, &frag)
	if err := ctx.Err(); err != nil {
		return frag, err
	}

	if isLive {
		s.scanNetworkWithLang(ctx, lang, &frag)
	}

	return frag, nil
}

func (s *Scanner) checkSignature(ctx context.Context, path string) signatureInfo {
	if path == "" {
		return signatureInfo{}
	}
	s.sigMu.Lock()
	if cached, ok := s.sigCache[path]; ok {
		s.sigMu.Unlock()
		return cached
	}
	s.sigMu.Unlock()

	res := s.runCmd(ctx, "codesign", "-dv", "--verbose=2", path)
	combined := string(res.Stderr) + "\n" + string(res.Stdout)
	info := parseCodesignOutput(combined, res.Err)

	s.sigMu.Lock()
	s.sigCache[path] = info
	s.sigMu.Unlock()
	return info
}

func parseCodesignOutput(output string, runErr error) signatureInfo {
	if runErr != nil {
		if errors.Is(runErr, exec.ErrNotFound) {
			return signatureInfo{Checked: false}
		}
		// "code object is not signed at all" exits non-zero
		return signatureInfo{Checked: true, Signed: false}
	}

	var authority string
	var teamID string
	var identifier string
	var isAdhoc bool
	var hasPlatform bool

	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "Authority="):
			val := strings.TrimPrefix(line, "Authority=")
			if authority == "" && val != "(unavailable)" {
				authority = val
			}
		case strings.HasPrefix(line, "TeamIdentifier="):
			val := strings.TrimPrefix(line, "TeamIdentifier=")
			if val != "not set" && val != "" {
				teamID = val
			}
		case strings.HasPrefix(line, "Identifier="):
			identifier = strings.TrimPrefix(line, "Identifier=")
		case line == "Signature=adhoc" || strings.Contains(line, "(adhoc)"):
			isAdhoc = true
		case strings.HasPrefix(line, "Platform identifier="):
			hasPlatform = true
		}
	}

	if isAdhoc {
		return signatureInfo{
			Checked: true,
			Signed:  false,
			Signer:  "adhoc",
		}
	}

	if authority != "" {
		signer := authority
		if teamID != "" {
			signer = fmt.Sprintf("%s (%s)", authority, teamID)
		}
		return signatureInfo{
			Checked: true,
			Signed:  true,
			Signer:  signer,
		}
	}

	if hasPlatform {
		signer := "Apple Platform"
		if identifier != "" {
			signer = "Apple Platform (" + identifier + ")"
		}
		return signatureInfo{
			Checked: true,
			Signed:  true,
			Signer:  signer,
		}
	}

	return signatureInfo{Checked: true, Signed: false}
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func bytesSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:6])
}

func stableID(prefix, key string) string {
	return fmt.Sprintf("%s-%s", prefix, shortHash(key))
}

func isPermissionError(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, os.ErrPermission) || os.IsPermission(err)
}

func isCmdPermissionDenied(res cmdResult) bool {
	if res.Err == nil {
		return false
	}
	msg := strings.ToLower(string(res.Stderr))
	return strings.Contains(msg, "operation not permitted") ||
		strings.Contains(msg, "permission denied") ||
		errors.Is(res.Err, os.ErrPermission)
}

func appendWarning(frag *model.ScanFragment, path, msg string) {
	frag.Warnings = append(frag.Warnings, model.ScanWarning{
		Scanner: scannerName,
		Path:    path,
		Message: msg,
	})
}

func riskRank(level model.RiskLevel) int {
	switch level {
	case model.RiskCritical:
		return 5
	case model.RiskHigh:
		return 4
	case model.RiskMedium:
		return 3
	case model.RiskLow:
		return 2
	case model.RiskInfo:
		return 1
	default:
		return 0
	}
}

func maxRisk(a, b model.RiskLevel) model.RiskLevel {
	if riskRank(b) > riskRank(a) {
		return b
	}
	return a
}

// pathSuspicion inspects a binary/script path for risky staging or hidden directories.
func pathSuspicion(p string) (suspicious bool, reason string) {
	return pathSuspicionLang(i18n.LangEN, p)
}

func pathSuspicionLang(lang, p string) (suspicious bool, reason string) {
	if p == "" {
		return false, ""
	}
	clean := filepath.ToSlash(filepath.Clean(p))

	switch {
	case strings.HasPrefix(clean, "/tmp/") || clean == "/tmp":
		return true, i18n.Pick(lang, "从 /tmp 目录执行", "executes from /tmp")
	case strings.HasPrefix(clean, "/private/tmp/") || clean == "/private/tmp":
		return true, i18n.Pick(lang, "从 /private/tmp 目录执行", "executes from /private/tmp")
	case strings.HasPrefix(clean, "/var/tmp/") || clean == "/var/tmp":
		return true, i18n.Pick(lang, "从 /var/tmp 目录执行", "executes from /var/tmp")
	case strings.HasPrefix(clean, "/private/var/tmp/") || clean == "/private/var/tmp":
		return true, i18n.Pick(lang, "从 /private/var/tmp 目录执行", "executes from /private/var/tmp")
	case strings.HasPrefix(clean, "/Users/Shared/") || strings.Contains(clean, "/Users/Shared/"):
		return true, i18n.Pick(lang, "从 /Users/Shared 目录执行", "executes from /Users/Shared")
	case strings.Contains(clean, "/Downloads/"):
		return true, i18n.Pick(lang, "从下载目录执行", "executes from Downloads directory")
	}

	parts := strings.Split(clean, "/")
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		if strings.HasPrefix(seg, ".") {
			return true, i18n.Pick(lang,
				fmt.Sprintf("从隐藏目录 %s 执行", seg),
				fmt.Sprintf("executes from hidden directory (%s)", seg),
			)
		}
	}
	return false, ""
}
