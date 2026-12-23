package gateway

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"riskcontrol/internal/config"
)

func mustWrite(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// TestShimsWinInRealShells runs real zsh and bash processes, because the order in which
// startup files (and macOS path_helper) rewrite PATH cannot be checked by reading files.
func TestShimsWinInRealShells(t *testing.T) {
	cases := []struct {
		name  string
		shell string
		flag  string
		rc    string // user startup file that prepends a directory with a competing npm
	}{
		{"zsh non-login", "zsh", "-c", ""},
		{"zsh login", "zsh", "-lc", ".zprofile"},
		{"zsh interactive", "zsh", "-ic", ".zshrc"},
		{"zsh login interactive", "zsh", "-lic", ".zshrc"},
		{"bash login with bash_profile", "bash", "-lc", ".bash_profile"},
		{"bash login with bash_login", "bash", "-lc", ".bash_login"},
		{"bash login with profile", "bash", "-lc", ".profile"},
		{"bash login without startup files", "bash", "-lc", ""},
		{"bash interactive", "bash", "-ic", ".bashrc"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			shell, err := exec.LookPath(tc.shell)
			if err != nil {
				t.Skipf("%s not installed", tc.shell)
			}
			tmp := t.TempDir()
			home := filepath.Join(tmp, "home")
			rival := filepath.Join(tmp, "rival")
			mustWrite(t, filepath.Join(rival, "npm"), "#!/bin/sh\n", 0o755)
			if tc.rc != "" {
				mustWrite(t, filepath.Join(home, tc.rc), "export PATH=\""+rival+":$PATH\"\n", 0o644)
			}
			opts := ShimOptions{StateDir: filepath.Join(tmp, "state"), HomeDir: home, BinaryPath: "/bin/true"}
			st, err := EnableShims(opts, config.InterceptModeA)
			if err != nil {
				t.Fatalf("EnableShims: %v", err)
			}

			cmd := exec.Command(shell, tc.flag, "command -v npm")
			cmd.Env = []string{"HOME=" + home, "TERM=dumb", "PATH=" + rival + ":/usr/bin:/bin"}
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("run %s %s: %v", tc.shell, tc.flag, err)
			}
			lines := strings.Split(strings.TrimSpace(string(out)), "\n")
			if got, want := lines[len(lines)-1], filepath.Join(st.ShimDir, "npm"); got != want {
				t.Fatalf("npm resolves to %s, want shim %s", got, want)
			}
		})
	}
}

func TestEnableShimsKeepsBlockLastAndRestoresFiles(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	zshrc := filepath.Join(home, ".zshrc")
	profile := filepath.Join(home, ".profile")
	mustWrite(t, zshrc, "export EDITOR=vim\n", 0o600)
	mustWrite(t, profile, "export LANG=C\n", 0o644)
	opts := ShimOptions{StateDir: filepath.Join(tmp, "state"), HomeDir: home, BinaryPath: "/bin/true"}
	enable := func() {
		t.Helper()
		if st, err := EnableShims(opts, config.InterceptModeA); err != nil || !st.Enabled {
			t.Fatalf("EnableShims: enabled=%v err=%v", st.Enabled, err)
		}
	}

	enable()
	if _, err := os.Stat(filepath.Join(home, ".bash_profile")); !os.IsNotExist(err) {
		t.Fatalf(".bash_profile must not be created next to .profile (err=%v)", err)
	}

	// An installer appends to .zshrc; enabling again moves the block back to the end.
	mustWrite(t, zshrc, mustRead(t, zshrc)+"export PATH=\"/opt/x:$PATH\"\n", 0o600)
	enable()
	got := mustRead(t, zshrc)
	if strings.Count(got, shimGuardStart) != 1 || !strings.HasSuffix(got, shimGuardEnd+"\n") || !strings.Contains(got, "/opt/x") {
		t.Fatalf("block is not the single last entry:\n%s", got)
	}

	if _, err := DisableShims(opts, config.InterceptModeA); err != nil {
		t.Fatal(err)
	}
	if got := mustRead(t, profile); got != "export LANG=C\n" {
		t.Fatalf(".profile not restored: %q", got)
	}
	if info, err := os.Stat(zshrc); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf(".zshrc mode changed: %v %v", info, err)
	}
	for _, name := range []string{".zshenv", ".zprofile", ".bashrc"} {
		if _, err := os.Stat(filepath.Join(home, name)); !os.IsNotExist(err) {
			t.Fatalf("%s was created by enable and should be gone (err=%v)", name, err)
		}
	}
}

func TestShimsPreserveSymlinkedDotfiles(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	real := filepath.Join(tmp, "dotfiles", "zshrc")
	mustWrite(t, real, "export EDITOR=vim\n", 0o644)
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(home, ".zshrc")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	opts := ShimOptions{StateDir: filepath.Join(tmp, "state"), HomeDir: home, BinaryPath: "/bin/true"}
	if _, err := EnableShims(opts, config.InterceptModeA); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(mustRead(t, real), shimGuardStart) {
		t.Fatal("block missing from symlink target")
	}
	if _, err := DisableShims(opts, config.InterceptModeA); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink was replaced: %v %v", info, err)
	}
	if got := mustRead(t, real); got != "export EDITOR=vim\n" {
		t.Fatalf("target not restored: %q", got)
	}
}

func TestShimStatusReportsUncoveredFiles(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	opts := ShimOptions{StateDir: filepath.Join(tmp, "state"), HomeDir: home, BinaryPath: "/bin/true"}
	if _, err := EnableShims(opts, config.InterceptModeA); err != nil {
		t.Fatal(err)
	}
	zprofile := filepath.Join(home, ".zprofile")
	mustWrite(t, zprofile, "export LANG=C\n", 0o644)
	st, err := GetShimStatus(opts, config.InterceptModeA)
	if err != nil {
		t.Fatal(err)
	}
	if st.Enabled || len(st.MissingRCPaths) != 1 || st.MissingRCPaths[0] != zprofile {
		t.Fatalf("expected only %s to be uncovered: %+v", zprofile, st)
	}
}
