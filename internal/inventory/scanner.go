package inventory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"riskcontrol/internal/i18n"
	"riskcontrol/internal/model"
)

const (
	scannerName       = "inventory"
	staleAppThreshold = 180 * 24 * time.Hour
	maxAppStatEntries = 50000
	uvCacheWarnBytes  = 1 << 30 // 1 GiB
)

// Scanner discovers installed software ecosystems and AI client assets.
type Scanner struct {
	now              func() time.Time
	uvCacheWarnBytes int64
}

// NewScanner returns a model.Scanner for software and AI asset inventory.
func NewScanner() model.Scanner {
	return &Scanner{
		now:              time.Now,
		uvCacheWarnBytes: uvCacheWarnBytes,
	}
}

func (s *Scanner) Name() string {
	return scannerName
}

func (s *Scanner) Scan(ctx context.Context, opts model.ScanOptions) (model.ScanFragment, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return model.ScanFragment{}, err
	}

	homeDir := opts.HomeDir
	if homeDir == "" {
		var err error
		homeDir, err = os.UserHomeDir()
		if err != nil {
			homeDir = os.Getenv("HOME")
		}
	}
	rootDir := opts.RootDir
	if rootDir == "" {
		rootDir = "/"
	}

	lang := i18n.Normalize(opts.Language)

	var frag model.ScanFragment
	s.scanSoftware(ctx, lang, homeDir, rootDir, &frag)
	if err := ctx.Err(); err != nil {
		return frag, err
	}
	s.scanAIAssets(ctx, lang, homeDir, &frag)

	sortFragment(&frag)
	return frag, ctx.Err()
}

func (s *Scanner) currentTime() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func (s *Scanner) addWarningIfError(frag *model.ScanFragment, lang, path string, err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrNotExist) {
		return true
	}
	if errors.Is(err, os.ErrPermission) {
		frag.Warnings = append(frag.Warnings, model.ScanWarning{
			Scanner: scannerName,
			Path:    path,
			Message: i18n.Pick(lang, "权限不足，无法访问路径", err.Error()),
		})
		return true
	}
	frag.Warnings = append(frag.Warnings, model.ScanWarning{
		Scanner: scannerName,
		Path:    path,
		Message: i18n.Pick(lang, "读取路径失败", err.Error()),
	})
	return true
}

func stableID(prefix string, parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	sum := hex.EncodeToString(h.Sum(nil))[:12]
	return fmt.Sprintf("%s:%s", prefix, sum)
}

func joinRoot(rootDir, rel string) string {
	rel = strings.TrimPrefix(rel, "/")
	return filepath.Join(rootDir, rel)
}

// dirStats computes total regular-file bytes and the most recent modification time
// inside dir. If maxEntries > 0, traversal stops once that many entries are visited.
func dirStats(ctx context.Context, lang, dir string, maxEntries int, frag *model.ScanFragment) (int64, time.Time) {
	var total int64
	var latest time.Time
	visited := 0

	if info, err := os.Lstat(dir); err == nil {
		latest = info.ModTime()
	}

	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		if walkErr != nil {
			if errors.Is(walkErr, os.ErrPermission) && frag != nil {
				frag.Warnings = append(frag.Warnings, model.ScanWarning{
					Scanner: scannerName,
					Path:    path,
					Message: i18n.Pick(lang, "权限不足，无法访问路径", walkErr.Error()),
				})
				if d != nil && d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			return nil
		}
		visited++
		if maxEntries > 0 && visited > maxEntries {
			return fs.SkipAll
		}
		info, err := d.Info()
		if err != nil {
			if errors.Is(err, os.ErrPermission) && frag != nil {
				frag.Warnings = append(frag.Warnings, model.ScanWarning{
					Scanner: scannerName,
					Path:    path,
					Message: i18n.Pick(lang, "权限不足，无法访问路径", err.Error()),
				})
			}
			return nil
		}
		if info.ModTime().After(latest) {
			latest = info.ModTime()
		}
		if info.Mode().IsRegular() {
			total += info.Size()
		}
		return nil
	})
	if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		if errors.Is(err, os.ErrPermission) && frag != nil {
			frag.Warnings = append(frag.Warnings, model.ScanWarning{
				Scanner: scannerName,
				Path:    dir,
				Message: i18n.Pick(lang, "权限不足，无法访问路径", err.Error()),
			})
		}
	}
	return total, latest
}

func sortFragment(frag *model.ScanFragment) {
	sort.Slice(frag.SoftwareAssets, func(i, j int) bool {
		if frag.SoftwareAssets[i].Ecosystem != frag.SoftwareAssets[j].Ecosystem {
			return frag.SoftwareAssets[i].Ecosystem < frag.SoftwareAssets[j].Ecosystem
		}
		if frag.SoftwareAssets[i].Name != frag.SoftwareAssets[j].Name {
			return frag.SoftwareAssets[i].Name < frag.SoftwareAssets[j].Name
		}
		return frag.SoftwareAssets[i].Path < frag.SoftwareAssets[j].Path
	})
	sort.Slice(frag.AIAssets, func(i, j int) bool {
		if frag.AIAssets[i].Client != frag.AIAssets[j].Client {
			return frag.AIAssets[i].Client < frag.AIAssets[j].Client
		}
		if frag.AIAssets[i].AssetType != frag.AIAssets[j].AssetType {
			return frag.AIAssets[i].AssetType < frag.AIAssets[j].AssetType
		}
		if frag.AIAssets[i].Name != frag.AIAssets[j].Name {
			return frag.AIAssets[i].Name < frag.AIAssets[j].Name
		}
		return frag.AIAssets[i].ConfigPath < frag.AIAssets[j].ConfigPath
	})
	sort.Slice(frag.Findings, func(i, j int) bool {
		return frag.Findings[i].ID < frag.Findings[j].ID
	})
	sort.Slice(frag.Warnings, func(i, j int) bool {
		if frag.Warnings[i].Path != frag.Warnings[j].Path {
			return frag.Warnings[i].Path < frag.Warnings[j].Path
		}
		return frag.Warnings[i].Message < frag.Warnings[j].Message
	})
}
