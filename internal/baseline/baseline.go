package baseline

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"riskcontrol/internal/i18n"
	"riskcontrol/internal/model"
)

const baselinesSubdir = "baselines"

// Snapshot stores a persisted baseline metadata and full scan report.
type Snapshot struct {
	Meta   model.BaselineMeta `json:"meta"`
	Report model.ScanReport   `json:"report"`
}

// Store manages baseline snapshots under <StateDir>/baselines/.
type Store struct {
	mu  sync.Mutex
	dir string
}

// NewStore creates a baseline Store under <stateDir>/baselines.
func NewStore(stateDir string) (*Store, error) {
	if strings.TrimSpace(stateDir) == "" {
		return nil, errors.New("stateDir must not be empty")
	}
	dir := filepath.Join(stateDir, baselinesSubdir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create baselines dir %s: %w", dir, err)
	}
	return &Store{dir: dir}, nil
}

// Dir returns the directory where baseline snapshots are stored.
func (s *Store) Dir() string {
	return s.dir
}

// Save persists a timestamped baseline snapshot for the given report.
func (s *Store) Save(report *model.ScanReport) (*model.BaselineMeta, error) {
	if report == nil {
		return nil, errors.New("cannot save baseline for nil report")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return nil, fmt.Errorf("ensure baselines dir: %w", err)
	}

	now := time.Now().UTC()
	baseID := now.Format("20060102T150405.000000000Z")
	id := baseID
	for suffix := 1; ; suffix++ {
		target := filepath.Join(s.dir, id+".json")
		if _, err := os.Stat(target); errors.Is(err, os.ErrNotExist) {
			break
		}
		id = fmt.Sprintf("%s-%d", baseID, suffix)
	}

	itemCount := len(report.PersistenceItems) + len(report.SoftwareAssets) + len(report.AIAssets) + len(report.Findings)
	meta := model.BaselineMeta{
		ID:        id,
		CreatedAt: now,
		Score:     report.Summary.SecurityScore,
		ItemCount: itemCount,
	}

	snap := Snapshot{
		Meta:   meta,
		Report: *report,
	}

	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode baseline snapshot: %w", err)
	}
	data = append(data, '\n')

	target := filepath.Join(s.dir, id+".json")
	if err := writeFileAtomic(s.dir, target, data); err != nil {
		return nil, err
	}

	out := meta
	return &out, nil
}

// List returns all saved baselines ordered newest-first.
func (s *Store) List() ([]model.BaselineMeta, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	snaps, err := s.loadAllLocked()
	if err != nil {
		return nil, err
	}
	metas := make([]model.BaselineMeta, 0, len(snaps))
	for _, snap := range snaps {
		metas = append(metas, snap.Meta)
	}
	return metas, nil
}

// LoadLatest returns the newest saved baseline snapshot, or (nil, nil) if none exist.
func (s *Store) LoadLatest() (*Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	snaps, err := s.loadAllLocked()
	if err != nil {
		return nil, err
	}
	if len(snaps) == 0 {
		return nil, nil
	}
	latest := snaps[0]
	return &latest, nil
}

// Load reads a specific baseline snapshot by ID.
func (s *Store) Load(id string) (*Snapshot, error) {
	cleanID := filepath.Base(strings.TrimSpace(id))
	if cleanID == "" || cleanID == "." || cleanID == ".." || cleanID != id {
		return nil, fmt.Errorf("invalid baseline id %q", id)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	path := filepath.Join(s.dir, cleanID+".json")
	return readSnapshot(path)
}

func (s *Store) loadAllLocked() ([]Snapshot, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read baselines dir: %w", err)
	}

	snaps := make([]Snapshot, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		snap, err := readSnapshot(filepath.Join(s.dir, entry.Name()))
		if err != nil {
			return nil, err
		}
		snaps = append(snaps, *snap)
	}

	sort.Slice(snaps, func(i, j int) bool {
		if !snaps[i].Meta.CreatedAt.Equal(snaps[j].Meta.CreatedAt) {
			return snaps[i].Meta.CreatedAt.After(snaps[j].Meta.CreatedAt)
		}
		return snaps[i].Meta.ID > snaps[j].Meta.ID
	})
	return snaps, nil
}

func readSnapshot(path string) (*Snapshot, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read baseline %s: %w", path, err)
	}
	var snap Snapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return nil, fmt.Errorf("decode baseline %s: %w", path, err)
	}
	return &snap, nil
}

// ComputeDiff compares current against a baseline Snapshot across persistence, software, AI assets, and findings in English.
func ComputeDiff(base *Snapshot, current *model.ScanReport) model.BaselineDiff {
	return ComputeDiffWithLang(base, current, i18n.LangEN)
}

// ComputeDiffWithLang compares current against a baseline Snapshot and localizes DiffEntry.Detail in lang.
func ComputeDiffWithLang(base *Snapshot, current *model.ScanReport, lang string) model.BaselineDiff {
	if base == nil || current == nil {
		return model.BaselineDiff{HasBaseline: false}
	}

	lang = i18n.Normalize(lang)
	diff := model.BaselineDiff{
		BaselineID:   base.Meta.ID,
		BaselineTime: base.Meta.CreatedAt,
		HasBaseline:  true,
	}

	var entries []model.DiffEntry

	entries = append(entries, diffPersistence(base.Report.PersistenceItems, current.PersistenceItems, lang)...)
	entries = append(entries, diffSoftware(base.Report.SoftwareAssets, current.SoftwareAssets, lang)...)
	entries = append(entries, diffAIAssets(base.Report.AIAssets, current.AIAssets, lang)...)
	entries = append(entries, diffFindings(base.Report.Findings, current.Findings, lang)...)

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].ChangeType != entries[j].ChangeType {
			return entries[i].ChangeType < entries[j].ChangeType
		}
		if entries[i].Domain != entries[j].Domain {
			return entries[i].Domain < entries[j].Domain
		}
		if entries[i].ID != entries[j].ID {
			return entries[i].ID < entries[j].ID
		}
		return entries[i].Path < entries[j].Path
	})

	for _, e := range entries {
		switch e.ChangeType {
		case "added":
			diff.AddedCount++
		case "modified":
			diff.ModifiedCount++
		case "removed":
			diff.RemovedCount++
		}
	}
	diff.Entries = entries
	return diff
}

func diffPersistence(oldItems, newItems []model.PersistenceItem, lang string) []model.DiffEntry {
	oldMap := make(map[string]model.PersistenceItem, len(oldItems))
	for _, it := range oldItems {
		oldMap[it.ID] = it
	}
	newMap := make(map[string]model.PersistenceItem, len(newItems))
	for _, it := range newItems {
		newMap[it.ID] = it
	}

	var out []model.DiffEntry
	for id, cur := range newMap {
		prev, ok := oldMap[id]
		if !ok {
			out = append(out, model.DiffEntry{
				ChangeType: "added",
				Domain:     "persistence",
				ID:         id,
				Name:       cur.Name,
				Path:       cur.Path,
				Detail: i18n.Pick(lang,
					fmt.Sprintf("快照后新增（%s）", cur.Category),
					fmt.Sprintf("new %s item", cur.Category),
				),
			})
			continue
		}
		if prev.Hash != cur.Hash {
			out = append(out, model.DiffEntry{
				ChangeType: "modified",
				Domain:     "persistence",
				ID:         id,
				Name:       cur.Name,
				Path:       cur.Path,
				Detail: i18n.Pick(lang,
					fmt.Sprintf("哈希已变更 (%s -> %s)", shortVal(prev.Hash, lang), shortVal(cur.Hash, lang)),
					fmt.Sprintf("hash changed: %s -> %s", shortVal(prev.Hash, lang), shortVal(cur.Hash, lang)),
				),
			})
		} else if prev.Command != cur.Command || prev.Address != cur.Address || prev.RiskLevel != cur.RiskLevel {
			out = append(out, model.DiffEntry{
				ChangeType: "modified",
				Domain:     "persistence",
				ID:         id,
				Name:       cur.Name,
				Path:       cur.Path,
				Detail: i18n.Pick(lang,
					fmt.Sprintf("属性已变更（风险等级: %s -> %s）", prev.RiskLevel, cur.RiskLevel),
					fmt.Sprintf("attributes changed (risk: %s -> %s)", prev.RiskLevel, cur.RiskLevel),
				),
			})
		}
	}
	for id, prev := range oldMap {
		if _, ok := newMap[id]; !ok {
			out = append(out, model.DiffEntry{
				ChangeType: "removed",
				Domain:     "persistence",
				ID:         id,
				Name:       prev.Name,
				Path:       prev.Path,
				Detail: i18n.Pick(lang,
					fmt.Sprintf("自快照后已移除（%s）", prev.Category),
					fmt.Sprintf("removed %s item", prev.Category),
				),
			})
		}
	}
	return out
}

func diffSoftware(oldItems, newItems []model.SoftwareAsset, lang string) []model.DiffEntry {
	oldMap := make(map[string]model.SoftwareAsset, len(oldItems))
	for _, it := range oldItems {
		oldMap[it.ID] = it
	}
	newMap := make(map[string]model.SoftwareAsset, len(newItems))
	for _, it := range newItems {
		newMap[it.ID] = it
	}

	var out []model.DiffEntry
	for id, cur := range newMap {
		prev, ok := oldMap[id]
		if !ok {
			out = append(out, model.DiffEntry{
				ChangeType: "added",
				Domain:     "software",
				ID:         id,
				Name:       cur.Name,
				Path:       cur.Path,
				Detail: i18n.Pick(lang,
					fmt.Sprintf("快照后新增 %s (%s)", cur.Ecosystem, cur.Version),
					fmt.Sprintf("new %s (%s)", cur.Ecosystem, cur.Version),
				),
			})
			continue
		}
		if prev.Version != cur.Version {
			out = append(out, model.DiffEntry{
				ChangeType: "modified",
				Domain:     "software",
				ID:         id,
				Name:       cur.Name,
				Path:       cur.Path,
				Detail: i18n.Pick(lang,
					fmt.Sprintf("版本已变更 (%s -> %s)", prev.Version, cur.Version),
					fmt.Sprintf("version changed: %s -> %s", prev.Version, cur.Version),
				),
			})
		} else if prev.HasInstallHook != cur.HasInstallHook {
			out = append(out, model.DiffEntry{
				ChangeType: "modified",
				Domain:     "software",
				ID:         id,
				Name:       cur.Name,
				Path:       cur.Path,
				Detail: i18n.Pick(lang,
					fmt.Sprintf("安装钩子已变更 (%v -> %v)", prev.HasInstallHook, cur.HasInstallHook),
					fmt.Sprintf("install hook changed: %v -> %v", prev.HasInstallHook, cur.HasInstallHook),
				),
			})
		}
	}
	for id, prev := range oldMap {
		if _, ok := newMap[id]; !ok {
			out = append(out, model.DiffEntry{
				ChangeType: "removed",
				Domain:     "software",
				ID:         id,
				Name:       prev.Name,
				Path:       prev.Path,
				Detail: i18n.Pick(lang,
					fmt.Sprintf("自快照后已移除 %s (%s)", prev.Ecosystem, prev.Version),
					fmt.Sprintf("removed %s (%s)", prev.Ecosystem, prev.Version),
				),
			})
		}
	}
	return out
}

func diffAIAssets(oldItems, newItems []model.AIAsset, lang string) []model.DiffEntry {
	oldMap := make(map[string]model.AIAsset, len(oldItems))
	for _, it := range oldItems {
		oldMap[it.ID] = it
	}
	newMap := make(map[string]model.AIAsset, len(newItems))
	for _, it := range newItems {
		newMap[it.ID] = it
	}

	var out []model.DiffEntry
	for id, cur := range newMap {
		prev, ok := oldMap[id]
		if !ok {
			out = append(out, model.DiffEntry{
				ChangeType: "added",
				Domain:     "ai_asset",
				ID:         id,
				Name:       cur.Name,
				Path:       cur.ConfigPath,
				Detail: i18n.Pick(lang,
					fmt.Sprintf("快照后新增 %s %s", cur.Client, cur.AssetType),
					fmt.Sprintf("new %s %s", cur.Client, cur.AssetType),
				),
			})
			continue
		}
		if prev.Command != cur.Command || !stringSlicesEqual(prev.Args, cur.Args) || prev.Transport != cur.Transport {
			out = append(out, model.DiffEntry{
				ChangeType: "modified",
				Domain:     "ai_asset",
				ID:         id,
				Name:       cur.Name,
				Path:       cur.ConfigPath,
				Detail: i18n.Pick(lang,
					fmt.Sprintf("启动命令已变更 (%q -> %q)", prev.Command, cur.Command),
					fmt.Sprintf("command changed: %q -> %q", prev.Command, cur.Command),
				),
			})
		}
	}
	for id, prev := range oldMap {
		if _, ok := newMap[id]; !ok {
			out = append(out, model.DiffEntry{
				ChangeType: "removed",
				Domain:     "ai_asset",
				ID:         id,
				Name:       prev.Name,
				Path:       prev.ConfigPath,
				Detail: i18n.Pick(lang,
					fmt.Sprintf("自快照后已移除 %s %s", prev.Client, prev.AssetType),
					fmt.Sprintf("removed %s %s", prev.Client, prev.AssetType),
				),
			})
		}
	}
	return out
}

func diffFindings(oldItems, newItems []model.Finding, lang string) []model.DiffEntry {
	oldMap := make(map[string]model.Finding, len(oldItems))
	for _, it := range oldItems {
		oldMap[it.ID] = it
	}
	newMap := make(map[string]model.Finding, len(newItems))
	for _, it := range newItems {
		newMap[it.ID] = it
	}

	var out []model.DiffEntry
	for id, cur := range newMap {
		prev, ok := oldMap[id]
		if !ok {
			out = append(out, model.DiffEntry{
				ChangeType: "added",
				Domain:     "finding",
				ID:         id,
				Name:       cur.Title,
				Path:       cur.Path,
				Detail: i18n.Pick(lang,
					fmt.Sprintf("快照后新增风险发现（%s）", cur.RiskLevel),
					fmt.Sprintf("new %s finding", cur.RiskLevel),
				),
			})
			continue
		}
		if prev.RiskLevel != cur.RiskLevel || prev.Evidence != cur.Evidence {
			out = append(out, model.DiffEntry{
				ChangeType: "modified",
				Domain:     "finding",
				ID:         id,
				Name:       cur.Title,
				Path:       cur.Path,
				Detail: i18n.Pick(lang,
					fmt.Sprintf("风险发现已变更（风险等级: %s -> %s）", prev.RiskLevel, cur.RiskLevel),
					fmt.Sprintf("finding changed (risk: %s -> %s)", prev.RiskLevel, cur.RiskLevel),
				),
			})
		}
	}
	for id, prev := range oldMap {
		if _, ok := newMap[id]; !ok {
			out = append(out, model.DiffEntry{
				ChangeType: "removed",
				Domain:     "finding",
				ID:         id,
				Name:       prev.Title,
				Path:       prev.Path,
				Detail: i18n.Pick(lang,
					fmt.Sprintf("风险发现已解决（%s）", prev.RiskLevel),
					fmt.Sprintf("resolved %s finding", prev.RiskLevel),
				),
			})
		}
	}
	return out
}

func shortVal(s, lang string) string {
	if s == "" {
		return i18n.Pick(lang, "<空>", "<empty>")
	}
	if len(s) <= 12 {
		return s
	}
	return s[:12]
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func writeFileAtomic(dir, target string, data []byte) error {
	tmp, err := os.CreateTemp(dir, "baseline-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp baseline file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp baseline file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp baseline file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp baseline file: %w", err)
	}
	if err := os.Rename(tmpName, target); err != nil {
		return fmt.Errorf("rename baseline file: %w", err)
	}
	cleanup = false
	return nil
}
