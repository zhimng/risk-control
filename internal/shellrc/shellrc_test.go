package shellrc

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestZshDir(t *testing.T) {
	cases := []struct{ name, zshenv, want string }{
		{"no ZDOTDIR", "export EDITOR=vim\n", ""},
		{"xdg assigned first", "export XDG_CONFIG_HOME=\"$HOME/.config\"\nexport ZDOTDIR=\"$XDG_CONFIG_HOME/zsh\"\n", ".config/zsh"},
		{"xdg not assigned", "export ZDOTDIR=\"$XDG_CONFIG_HOME/zsh\"\n", ".config/zsh"},
		{"fallback syntax", "ZDOTDIR=${XDG_CONFIG_HOME:-$HOME/.config}/zsh\n", ".config/zsh"},
		{"tilde", "export ZDOTDIR=~/.config/zsh # moved\n", ".config/zsh"},
		{"braces", "export ZDOTDIR=\"${HOME}/.config/zsh/\"\n", ".config/zsh"},
		{"default assignment", ": \"${ZDOTDIR:=$HOME/.config/zsh}\"\n", ".config/zsh"},
		{"conditional", "[[ -z $ZDOTDIR ]] && export ZDOTDIR=\"$HOME/.config/zsh\"\n", ".config/zsh"},
		{"typeset", "typeset -gx ZDOTDIR=$HOME/.config/zsh\n", ".config/zsh"},
		{"comment", "# export ZDOTDIR=~/.config/zsh\n", ""},
		{"similar name", "export MY_ZDOTDIR=~/.config/zsh\n", ""},
		{"needs a shell", "export ZDOTDIR=$(echo ~/.config/zsh)\n", ""},
		{"unknown variable", "export ZDOTDIR=$SOMEWHERE/zsh\n", ""},
		{"missing directory", "export ZDOTDIR=~/nowhere\n", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			if err := os.MkdirAll(filepath.Join(home, ".config", "zsh"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(home, ".zshenv"), []byte(tc.zshenv), 0o644); err != nil {
				t.Fatal(err)
			}
			if got, want := ZshDir(home), filepath.Join(home, tc.want); got != want {
				t.Fatalf("ZshDir = %s, want %s", got, want)
			}
		})
	}
}

func TestZshFiles(t *testing.T) {
	home := t.TempDir()
	at := func(parts ...string) string { return filepath.Join(append([]string{home}, parts...)...) }
	if got, want := ZshFiles(home), []string{at(".zshenv"), at(".zprofile"), at(".zshrc")}; !reflect.DeepEqual(got, want) {
		t.Fatalf("default: %v, want %v", got, want)
	}
	if err := os.MkdirAll(at("z"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(at(".zshenv"), []byte("ZDOTDIR=~/z\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	want := []string{at(".zshenv"), at("z", ".zshenv"), at("z", ".zprofile"), at("z", ".zshrc")}
	if got := ZshFiles(home); !reflect.DeepEqual(got, want) {
		t.Fatalf("with ZDOTDIR: %v, want %v", got, want)
	}
}
