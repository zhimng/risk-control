package gateway

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"riskcontrol/internal/config"
)

// zdotHome builds a home directory whose ~/.zshenv moves the zsh configuration elsewhere and
// whose .zshrc puts a version manager's directory first, as "fnm env" does.
func zdotHome(t *testing.T) (opts ShimOptions, home, zdot, rival string) {
	t.Helper()
	tmp := t.TempDir()
	home, rival = filepath.Join(tmp, "home"), filepath.Join(tmp, "fnm")
	zdot = filepath.Join(home, ".config", "zsh")
	mustWrite(t, filepath.Join(rival, "npm"), "#!/bin/sh\n", 0o755)
	mustWrite(t, filepath.Join(home, ".zshenv"), "export XDG_CONFIG_HOME=\"$HOME/.config\"\nexport ZDOTDIR=\"$XDG_CONFIG_HOME/zsh\"\n", 0o644)
	mustWrite(t, filepath.Join(zdot, ".zshrc"), "export PATH=\""+rival+":$PATH\"\n", 0o644)
	return ShimOptions{StateDir: filepath.Join(tmp, "state"), HomeDir: home, BinaryPath: "/bin/true"}, home, zdot, rival
}

func TestShimsFollowZDotDir(t *testing.T) {
	zsh, err := exec.LookPath("zsh")
	if err != nil {
		t.Skip("zsh not installed")
	}
	opts, home, zdot, rival := zdotHome(t)
	st, err := EnableShims(opts, config.InterceptModeA)
	if err != nil {
		t.Fatal(err)
	}
	fresh := []string{"HOME=" + home, "TERM=dumb", "PATH=" + rival + ":/usr/bin:/bin"}
	for _, flag := range []string{"-c", "-lc", "-ic", "-lic"} {
		for name, env := range map[string][]string{
			"new terminal":         fresh,
			"started from a shell": append([]string{"ZDOTDIR=" + zdot}, fresh...),
		} {
			cmd := exec.Command(zsh, flag, "command -v npm")
			cmd.Env = env
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("zsh %s (%s): %v", flag, name, err)
			}
			if got, want := strings.TrimSpace(string(out)), filepath.Join(st.ShimDir, "npm"); got != want {
				t.Errorf("zsh %s (%s): npm resolves to %s, want %s", flag, name, got, want)
			}
		}
	}
}

// Earlier versions wrote to ~/.zprofile and ~/.zshrc even when zsh does not read them.
func TestEnableShimsRemovesBlocksFromUnusedFiles(t *testing.T) {
	opts, home, zdot, _ := zdotHome(t)
	block := renderManagedBlock(filepath.Join(opts.StateDir, "shims")) + "\n"
	created, edited := filepath.Join(home, ".zprofile"), filepath.Join(home, ".zshrc")
	mustWrite(t, created, block, 0o644)
	mustWrite(t, edited, "export OLD=1\n\n"+block, 0o644)
	mustWrite(t, rcBackupPath(edited), "export OLD=1\n", 0o644)

	if _, err := EnableShims(opts, config.InterceptModeA); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(created); !os.IsNotExist(err) {
		t.Errorf("%s should be gone (err=%v)", created, err)
	}
	if got := mustRead(t, edited); got != "export OLD=1\n" {
		t.Errorf("%s = %q", edited, got)
	}

	if _, err := DisableShims(opts, config.InterceptModeA); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(home, ".zshenv"), filepath.Join(zdot, ".zshrc")} {
		if strings.Contains(mustRead(t, p), shimGuardStart) {
			t.Errorf("block left in %s", p)
		}
	}
	if _, err := os.Stat(filepath.Join(zdot, ".zprofile")); !os.IsNotExist(err) {
		t.Errorf("created .zprofile should be gone (err=%v)", err)
	}
}

func TestVerifyShimsRunsRealShells(t *testing.T) {
	if _, err := exec.LookPath("zsh"); err != nil {
		t.Skip("zsh not installed")
	}
	opts, home, zdot, rival := zdotHome(t)
	t.Setenv("HOME", home)
	t.Setenv("ZDOTDIR", zdot)
	t.Setenv("PATH", rival+":/usr/bin:/bin:/usr/local/bin")
	if _, err := EnableShims(opts, config.InterceptModeA); err != nil {
		t.Fatal(err)
	}
	checks, err := VerifyShims(opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(checks) == 0 {
		t.Fatal("no shell was checked")
	}
	for _, c := range checks {
		if !c.OK {
			t.Errorf("%s: %+v", c.Shell, c)
		}
	}

	// .zlogin runs last and is not managed, so only a real shell reveals this.
	mustWrite(t, filepath.Join(zdot, ".zlogin"), "export PATH=\""+rival+":$PATH\"\n", 0o644)
	checks, err = VerifyShims(opts)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range checks {
		if c.Shell == "zsh -l" {
			found = !c.OK && len(c.Bypassed) == 1 && c.Bypassed[0] == "npm: "+filepath.Join(rival, "npm")
		}
	}
	if !found {
		t.Fatalf("bypass through .zlogin not reported: %+v", checks)
	}
}
