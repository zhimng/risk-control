package credentials

import (
	"context"
	"errors"
	"fmt"
	"os"

	"riskcontrol/internal/i18n"
	"riskcontrol/internal/model"
)

const scannerName = "credentials"

type scanner struct {
	environ func() []string
	getenv  func(string) string
}

// NewScanner returns a Scanner that audits 1Password posture, plaintext credentials,
// and SSH key hygiene without ever storing or emitting raw secrets.
func NewScanner() model.Scanner {
	return &scanner{
		environ: os.Environ,
		getenv:  os.Getenv,
	}
}

func (s *scanner) Name() string {
	return scannerName
}

func (s *scanner) Scan(ctx context.Context, opts model.ScanOptions) (model.ScanFragment, error) {
	var frag model.ScanFragment
	if err := ctx.Err(); err != nil {
		return frag, err
	}

	homeDir := opts.HomeDir
	if homeDir == "" {
		var err error
		homeDir, err = os.UserHomeDir()
		if err != nil {
			return frag, fmt.Errorf("resolve home dir: %w", err)
		}
	}
	rootDir := opts.RootDir
	if rootDir == "" {
		rootDir = "/"
	}

	lang := i18n.Normalize(opts.Language)

	if err := s.scanOnePassword(ctx, homeDir, rootDir, lang, &frag); err != nil {
		return frag, err
	}
	if err := s.scanSecrets(ctx, homeDir, lang, &frag); err != nil {
		return frag, err
	}
	if err := s.scanSSH(ctx, homeDir, lang, &frag); err != nil {
		return frag, err
	}

	return frag, nil
}

func appendPathWarning(frag *model.ScanFragment, lang, path string, err error) {
	msg := err.Error()
	if errors.Is(err, os.ErrPermission) {
		msg = i18n.Pick(lang, "检查路径时权限被拒绝", "permission denied while inspecting path")
	}
	frag.Warnings = append(frag.Warnings, model.ScanWarning{
		Scanner: scannerName,
		Path:    path,
		Message: msg,
	})
}
