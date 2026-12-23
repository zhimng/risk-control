package sandbox

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	"riskcontrol/internal/model"
)

// TestSeatbeltEnforcesProfile runs real commands under sandbox-exec, so that a rule the
// kernel does not accept or reads differently fails here and not on a user's machine.
func TestSeatbeltEnforcesProfile(t *testing.T) {
	// Not t.TempDir(): temporary directories are writable in every profile.
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Skip(err)
	}
	home, err := os.MkdirTemp(cache, "riskctl-seatbelt-test-")
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(home) })

	for _, f := range []string{
		"code/app/main.go", "code/app/.env", "code/app/.env.example", "dotfiles/aws/credentials",
		".config/gh/hosts.yml", "Library/Application Support/Google/Chrome/Profile 1/Cookies",
		".npm/x", ".cache/npm/x", ".cache/uv/x", ".local/share/uv/tools/ruff/x",
	} {
		p := filepath.Join(home, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(home, "dotfiles", "aws"), filepath.Join(home, ".aws")); err != nil {
		t.Fatal(err)
	}

	project := filepath.Join(home, "code", "app")
	cases := []struct {
		workDir string
		cmd     string
		path    string
		allowed bool
	}{
		{"", "/bin/cat", "code/app/main.go", true},
		{"", "/bin/cat", "code/app/.env.example", true},
		{"", "/bin/cat", "code/app/.env", false},
		{project, "/bin/cat", "code/app/.env", false},
		{"", "/bin/cat", ".config/gh/hosts.yml", false},
		{"", "/bin/cat", ".aws/credentials", false},
		{"", "/bin/cat", "dotfiles/aws/credentials", false},
		{"", "/bin/cat", "Library/Application Support/Google/Chrome/Profile 1/Cookies", false},
		{"", "/usr/bin/touch", ".npm/new", true},
		{"", "/usr/bin/touch", ".cache/uv/new", true},
		{"", "/usr/bin/touch", ".cache/npm/new", true},
		{"", "/usr/bin/touch", ".local/share/uv/tools/.lock", true},
		{"", "/bin/mkdir", ".local/share/uv/tools/.tmpAb12", true},
		{"", "/usr/bin/touch", ".local/share/uv/tools/ruff/new", false},
		{"", "/usr/bin/touch", "code/app/new", false},
		{project, "/usr/bin/touch", "code/app/new", true},
	}
	for _, tc := range cases {
		spec := model.SandboxProfileSpec{Preset: PresetStandard, WorkDir: tc.workDir}
		code, err := RunSandboxed(context.Background(), spec, nil, home, tc.cmd,
			[]string{filepath.Join(home, tc.path)}, Streams{Stdout: io.Discard, Stderr: io.Discard})
		if err != nil {
			t.Fatal(err)
		}
		if (code == 0) != tc.allowed {
			t.Errorf("%s %s (workdir %q): exit %d, want allowed=%v", tc.cmd, tc.path, tc.workDir, code, tc.allowed)
		}
	}
}
