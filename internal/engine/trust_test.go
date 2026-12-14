package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"riskcontrol/internal/i18n"
	"riskcontrol/internal/model"
)

func TestHashFileSHA256(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "tool")
	payload := []byte("riskcontrol-binary-payload-v1")
	if err := os.WriteFile(target, payload, 0o755); err != nil {
		t.Fatalf("WriteFile error = %v", err)
	}
	link := filepath.Join(dir, "tool-link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("Symlink error = %v", err)
	}

	sum := sha256.Sum256(payload)
	want := hex.EncodeToString(sum[:])

	gotTarget, err := HashFileSHA256(target)
	if err != nil {
		t.Fatalf("HashFileSHA256(target) error = %v", err)
	}
	if gotTarget != want {
		t.Fatalf("HashFileSHA256(target) = %q, want %q", gotTarget, want)
	}

	gotLink, err := HashFileSHA256(link)
	if err != nil {
		t.Fatalf("HashFileSHA256(link) error = %v", err)
	}
	if gotLink != want {
		t.Fatalf("HashFileSHA256(link) = %q, want %q", gotLink, want)
	}

	if _, err := HashFileSHA256(dir); err == nil {
		t.Fatal("expected error hashing directory, got nil")
	}
	if _, err := HashFileSHA256(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("expected error hashing missing file, got nil")
	}
}

func TestEngineTrustBinaryReconcileAndScoreRecovery(t *testing.T) {
	stateDir := t.TempDir()
	binDir := t.TempDir()

	realBin := filepath.Join(binDir, "Cellar", "cloudflared", "2026.1.0", "bin", "cloudflared")
	if err := os.MkdirAll(filepath.Dir(realBin), 0o755); err != nil {
		t.Fatalf("MkdirAll error = %v", err)
	}
	if err := os.WriteFile(realBin, []byte("cloudflared-v1"), 0o755); err != nil {
		t.Fatalf("WriteFile error = %v", err)
	}
	linkBin := filepath.Join(binDir, "cloudflared")
	if err := os.Symlink(realBin, linkBin); err != nil {
		t.Fatalf("Symlink error = %v", err)
	}

	scanner := &stubScanner{
		name: "persistence",
		frag: model.ScanFragment{
			PersistenceItems: []model.PersistenceItem{
				{
					ID:        "pers-net-1",
					Category:  "listening_port",
					Name:      "cloudflared",
					Path:      realBin,
					Command:   realBin,
					Signed:    false,
					Address:   "127.0.0.1:8080",
					RiskLevel: model.RiskMedium,
					Reason:    "network listener binary is unsigned",
				},
			},
			Findings: []model.Finding{
				{
					ID:          "find-net-1",
					Scanner:     "persistence",
					Category:    "listening_port",
					RiskLevel:   model.RiskMedium,
					Title:       "Suspicious listening port: cloudflared (127.0.0.1:8080)",
					Description: "network listener binary is unsigned",
					Path:        realBin,
					Evidence:    "pid=123 addr=127.0.0.1:8080 state=LISTEN comm=" + realBin,
				},
			},
		},
	}

	eng, err := New(Options{
		StateDir: stateDir,
		Scanners: []model.Scanner{scanner},
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	// 1. Untrusted baseline scan has medium finding and reduced score
	repBefore, err := eng.RunScanWithLang(context.Background(), i18n.LangEN)
	if err != nil {
		t.Fatalf("RunScanWithLang() error = %v", err)
	}
	if repBefore.Summary.SecurityScore >= 100 || repBefore.Summary.MediumCount != 1 {
		t.Fatalf("expected reduced score & 1 medium finding before trust, got score=%d med=%d", repBefore.Summary.SecurityScore, repBefore.Summary.MediumCount)
	}
	if repBefore.PersistenceItems[0].TrustStatus != "" {
		t.Fatalf("expected empty TrustStatus before trust, got %q", repBefore.PersistenceItems[0].TrustStatus)
	}

	// 2. Trust via symlink path; cached report updates immediately and score recovers to 100
	tb, err := eng.TrustBinary(linkBin, "")
	if err != nil {
		t.Fatalf("TrustBinary(linkBin) error = %v", err)
	}
	if tb.Name != "cloudflared" || len(tb.Hash) != 64 {
		t.Fatalf("unexpected TrustedBinary: %+v", tb)
	}

	cachedAfterTrust, err := eng.LatestReportWithLang(context.Background(), i18n.LangEN)
	if err != nil {
		t.Fatalf("LatestReportWithLang() after TrustBinary error = %v", err)
	}
	if cachedAfterTrust.Summary.SecurityScore != 100 || len(cachedAfterTrust.Findings) != 0 {
		t.Fatalf("expected cached score=100 and 0 findings after trust, got score=%d findings=%+v", cachedAfterTrust.Summary.SecurityScore, cachedAfterTrust.Findings)
	}
	if cachedAfterTrust.PersistenceItems[0].TrustStatus != "trusted" || cachedAfterTrust.PersistenceItems[0].RiskLevel != model.RiskInfo {
		t.Fatalf("expected trusted+info on cached item, got %+v", cachedAfterTrust.PersistenceItems[0])
	}

	// 3. Fresh scan matches symlink trust against realBin path
	repTrusted, err := eng.RunScanWithLang(context.Background(), i18n.LangEN)
	if err != nil {
		t.Fatalf("RunScanWithLang() after trust error = %v", err)
	}
	if repTrusted.Summary.SecurityScore != 100 || repTrusted.Summary.MediumCount != 0 || len(repTrusted.Findings) != 0 {
		t.Fatalf("expected score=100 and findings suppressed, got summary=%+v findings=%+v", repTrusted.Summary, repTrusted.Findings)
	}
	if repTrusted.PersistenceItems[0].TrustStatus != "trusted" || repTrusted.PersistenceItems[0].Hash != tb.Hash || repTrusted.PersistenceItems[0].RiskLevel != model.RiskInfo {
		t.Fatalf("unexpected PersistenceItem after trust: %+v", repTrusted.PersistenceItems[0])
	}

	// 4. Modify binary bytes -> triggers changed status + high-risk bilingual finding
	if err := os.WriteFile(realBin, []byte("cloudflared-v2-upgraded-or-tampered"), 0o755); err != nil {
		t.Fatalf("WriteFile(v2) error = %v", err)
	}
	newHash, err := HashFileSHA256(realBin)
	if err != nil {
		t.Fatalf("HashFileSHA256(v2) error = %v", err)
	}

	repChangedZh, err := eng.RunScanWithLang(context.Background(), i18n.LangZhHans)
	if err != nil {
		t.Fatalf("RunScanWithLang(zh-Hans) after change error = %v", err)
	}
	if repChangedZh.PersistenceItems[0].TrustStatus != "changed" ||
		repChangedZh.PersistenceItems[0].Hash != newHash ||
		repChangedZh.PersistenceItems[0].RiskLevel != model.RiskHigh {
		t.Fatalf("unexpected PersistenceItem after binary change: %+v", repChangedZh.PersistenceItems[0])
	}
	if repChangedZh.Summary.ByDimension["latent_risk"] >= 100 || repChangedZh.Summary.SecurityScore >= 100 {
		t.Fatalf("expected latent_risk and overall score reduced after change, got summary=%+v", repChangedZh.Summary)
	}

	var foundZhTrust bool
	for _, f := range repChangedZh.Findings {
		if f.Scanner == "trust" {
			foundZhTrust = true
			if f.Category != "latent_risk" || f.RiskLevel != model.RiskHigh {
				t.Fatalf("unexpected trust finding metadata: %+v", f)
			}
			if !strings.Contains(f.Title, "已信任程序指纹已变更：cloudflared") {
				t.Fatalf("unexpected zh-Hans trust finding title: %q", f.Title)
			}
		}
	}
	if !foundZhTrust {
		t.Fatalf("expected zh-Hans trust finding, got %+v", repChangedZh.Findings)
	}

	repChangedEn, err := eng.RunScanWithLang(context.Background(), i18n.LangEN)
	if err != nil {
		t.Fatalf("RunScanWithLang(en) after change error = %v", err)
	}
	var foundEnTrust bool
	for _, f := range repChangedEn.Findings {
		if f.Scanner == "trust" {
			foundEnTrust = true
			if !strings.Contains(f.Title, "Trusted binary fingerprint changed: cloudflared") {
				t.Fatalf("unexpected en trust finding title: %q", f.Title)
			}
		}
	}
	if !foundEnTrust {
		t.Fatalf("expected en trust finding, got %+v", repChangedEn.Findings)
	}

	// 5. Untrust removes entry and clears trust status on subsequent scan
	removed, err := eng.UntrustBinary(realBin)
	if err != nil || !removed {
		t.Fatalf("UntrustBinary() = (%v, %v), want (true, nil)", removed, err)
	}
	list, err := eng.ListTrustedBinaries()
	if err != nil || len(list) != 0 {
		t.Fatalf("expected empty trusted list after untrust, got %+v err=%v", list, err)
	}
	repAfterUntrust, err := eng.RunScanWithLang(context.Background(), i18n.LangEN)
	if err != nil {
		t.Fatalf("RunScanWithLang() after untrust error = %v", err)
	}
	if repAfterUntrust.PersistenceItems[0].TrustStatus != "" {
		t.Fatalf("expected empty TrustStatus after untrust, got %q", repAfterUntrust.PersistenceItems[0].TrustStatus)
	}
	for _, f := range repAfterUntrust.Findings {
		if f.Scanner == "trust" {
			t.Fatalf("unexpected trust finding after untrust: %+v", f)
		}
	}
}

func TestEngineTrustPreservesWildcardExposureRisk(t *testing.T) {
	stateDir := t.TempDir()
	binDir := t.TempDir()
	binPath := filepath.Join(binDir, "exposed-srv")
	if err := os.WriteFile(binPath, []byte("exposed-v1"), 0o755); err != nil {
		t.Fatalf("WriteFile error = %v", err)
	}

	scanner := &stubScanner{
		name: "persistence",
		frag: model.ScanFragment{
			PersistenceItems: []model.PersistenceItem{
				{
					ID:        "pers-net-wild",
					Category:  "listening_port",
					Name:      "exposed-srv",
					Path:      binPath,
					Signed:    false,
					Address:   "0.0.0.0:9090",
					RiskLevel: model.RiskHigh,
					Reason:    "network listener binary is unsigned",
				},
			},
			Findings: []model.Finding{
				{
					ID:          "find-net-wild",
					Scanner:     "persistence",
					Category:    "listening_port",
					RiskLevel:   model.RiskHigh,
					Title:       "Suspicious listening port: exposed-srv (0.0.0.0:9090)",
					Description: "network listener binary is unsigned",
					Path:        binPath,
					Evidence:    "pid=1 addr=0.0.0.0:9090 state=LISTEN comm=" + binPath,
				},
			},
		},
	}

	eng, err := New(Options{
		StateDir: stateDir,
		Scanners: []model.Scanner{scanner},
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	if _, err := eng.TrustBinary(binPath, ""); err != nil {
		t.Fatalf("TrustBinary() error = %v", err)
	}

	rep, err := eng.RunScanWithLang(context.Background(), i18n.LangEN)
	if err != nil {
		t.Fatalf("RunScanWithLang() error = %v", err)
	}
	if rep.PersistenceItems[0].TrustStatus != "trusted" {
		t.Fatalf("expected TrustStatus=trusted, got %q", rep.PersistenceItems[0].TrustStatus)
	}
	if rep.PersistenceItems[0].RiskLevel != model.RiskHigh {
		t.Fatalf("expected wildcard 0.0.0.0 exposure to retain RiskHigh, got %q", rep.PersistenceItems[0].RiskLevel)
	}
	if len(rep.Findings) != 1 || rep.Findings[0].ID != "find-net-wild" {
		t.Fatalf("expected wildcard finding preserved, got %+v", rep.Findings)
	}
}

func TestEngineTrustReusesProvidedSHA256HexHash(t *testing.T) {
	stateDir := t.TempDir()
	binDir := t.TempDir()
	binPath := filepath.Join(binDir, "agent-bin")
	if err := os.WriteFile(binPath, []byte("agent-v1"), 0o755); err != nil {
		t.Fatalf("WriteFile error = %v", err)
	}
	actualHash, err := HashFileSHA256(binPath)
	if err != nil {
		t.Fatalf("HashFileSHA256() error = %v", err)
	}

	scanner := &stubScanner{
		name: "persistence",
		frag: model.ScanFragment{
			PersistenceItems: []model.PersistenceItem{
				{
					ID:        "pers-1",
					Category:  "user_launch_agent",
					Name:      "agent-bin",
					Path:      binPath,
					Hash:      actualHash,
					Signed:    false,
					RiskLevel: model.RiskMedium,
				},
			},
		},
	}

	eng, err := New(Options{
		StateDir: stateDir,
		Scanners: []model.Scanner{scanner},
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if _, err := eng.TrustBinary(binPath, "agent-bin"); err != nil {
		t.Fatalf("TrustBinary() error = %v", err)
	}

	rep, err := eng.RunScanWithLang(context.Background(), i18n.LangEN)
	if err != nil {
		t.Fatalf("RunScanWithLang() error = %v", err)
	}
	if rep.PersistenceItems[0].TrustStatus != "trusted" {
		t.Fatalf("expected TrustStatus=trusted when 64-char hash matches, got %q", rep.PersistenceItems[0].TrustStatus)
	}

	// Simulate scanner reporting a different 64-char hash
	scanner.frag.PersistenceItems[0].Hash = strings.Repeat("f", 64)
	repMismatch, err := eng.RunScanWithLang(context.Background(), i18n.LangEN)
	if err != nil {
		t.Fatalf("RunScanWithLang() mismatch error = %v", err)
	}
	if repMismatch.PersistenceItems[0].TrustStatus != "changed" || repMismatch.PersistenceItems[0].RiskLevel != model.RiskHigh {
		t.Fatalf("expected TrustStatus=changed and RiskHigh on hash mismatch, got %+v", repMismatch.PersistenceItems[0])
	}
}
