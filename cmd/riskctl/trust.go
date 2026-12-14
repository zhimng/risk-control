package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"riskcontrol/internal/config"
	"riskcontrol/internal/i18n"
	"riskcontrol/internal/model"
)

func runTrustCmd(args []string, stdout, stderr io.Writer) error {
	sub, rest := splitSubcommand(args, "list")
	switch sub {
	case "list":
		return runTrustListCmd(rest, stdout, stderr)
	case "add":
		return runTrustAddCmd(rest, stdout, stderr)
	case "remove":
		return runTrustRemoveCmd(rest, stdout, stderr)
	default:
		return fmt.Errorf("unknown trust subcommand %q (expected list, add, or remove)", sub)
	}
}

func runTrustListCmd(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("trust list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output trusted binaries as JSON")
	langFlag := fs.String("lang", "", "output language (zh-Hans or en)")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return fmt.Errorf("unexpected argument %q", pos[0])
	}

	eng, err := newEngineFunc()
	if err != nil {
		return err
	}
	lang, err := resolveCLILang(*langFlag, eng)
	if err != nil {
		return err
	}

	items, err := eng.ListTrustedBinaries()
	if err != nil {
		return err
	}
	if items == nil {
		items = []model.TrustedBinary{}
	}

	if *jsonOut {
		return writeJSON(stdout, items)
	}
	printTrustedBinaries(stdout, items, lang)
	return nil
}

func runTrustAddCmd(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("trust add", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output saved trusted binary as JSON")
	langFlag := fs.String("lang", "", "output language (zh-Hans or en)")
	pathFlag := fs.String("path", "", "path to binary to trust")
	nameFlag := fs.String("name", "", "optional display name for trusted binary")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return fmt.Errorf("unexpected argument %q", pos[0])
	}

	eng, err := newEngineFunc()
	if err != nil {
		return err
	}
	lang, err := resolveCLILang(*langFlag, eng)
	if err != nil {
		return err
	}

	if strings.TrimSpace(*pathFlag) == "" {
		return errors.New(i18n.Pick(lang,
			"用法: riskctl trust add --path <二进制路径> [--name <名称>] [--lang <zh-Hans|en>] [--json]",
			"usage: riskctl trust add --path <path> [--name <name>] [--lang <zh-Hans|en>] [--json]",
		))
	}

	tb, err := eng.TrustBinary(*pathFlag, *nameFlag)
	if err != nil {
		return err
	}
	if *jsonOut {
		return writeJSON(stdout, tb)
	}

	fmt.Fprintln(stdout, i18n.Pick(lang,
		fmt.Sprintf("已信任程序指纹: %s\n  路径: %s\n  SHA-256: %s\n  时间: %s",
			tb.Name, tb.Path, tb.Hash, tb.TrustedAt.UTC().Format(time.RFC3339)),
		fmt.Sprintf("Trusted binary fingerprint pinned: %s\n  Path: %s\n  SHA-256: %s\n  Trusted at: %s",
			tb.Name, tb.Path, tb.Hash, tb.TrustedAt.UTC().Format(time.RFC3339)),
	))
	return nil
}

func runTrustRemoveCmd(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("trust remove", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output removal result as JSON")
	langFlag := fs.String("lang", "", "output language (zh-Hans or en)")
	pathFlag := fs.String("path", "", "path to trusted binary to remove")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return fmt.Errorf("unexpected argument %q", pos[0])
	}

	eng, err := newEngineFunc()
	if err != nil {
		return err
	}
	lang, err := resolveCLILang(*langFlag, eng)
	if err != nil {
		return err
	}

	normPath := config.NormalizeBinaryPath(*pathFlag)
	if normPath == "" {
		return errors.New(i18n.Pick(lang,
			"用法: riskctl trust remove --path <二进制路径> [--lang <zh-Hans|en>] [--json]",
			"usage: riskctl trust remove --path <path> [--lang <zh-Hans|en>] [--json]",
		))
	}

	removed, err := eng.UntrustBinary(normPath)
	if err != nil {
		return err
	}
	if *jsonOut {
		return writeJSON(stdout, struct {
			Removed bool   `json:"removed"`
			Path    string `json:"path"`
		}{
			Removed: removed,
			Path:    normPath,
		})
	}

	if removed {
		fmt.Fprintln(stdout, i18n.Pick(lang,
			fmt.Sprintf("已移除程序信任: %s", normPath),
			fmt.Sprintf("Removed trusted binary: %s", normPath),
		))
	} else {
		fmt.Fprintln(stdout, i18n.Pick(lang,
			fmt.Sprintf("未找到匹配的已信任程序: %s", normPath),
			fmt.Sprintf("No matching trusted binary found for: %s", normPath),
		))
	}
	return nil
}

func printTrustedBinaries(w io.Writer, items []model.TrustedBinary, lang string) {
	if len(items) == 0 {
		fmt.Fprintln(w, i18n.Pick(lang,
			"暂无已绑定 SHA-256 指纹的信任程序。请运行 `riskctl trust add --path <路径>` 添加。",
			"No hash-pinned trusted binaries yet. Run `riskctl trust add --path <path>` to pin one.",
		))
		return
	}
	fmt.Fprintf(w, "%-20s  %-16s  %-22s  %s\n",
		i18n.Pick(lang, "名称", "NAME"),
		"SHA-256",
		i18n.Pick(lang, "信任时间 (UTC)", "TRUSTED AT (UTC)"),
		i18n.Pick(lang, "路径", "PATH"),
	)
	for _, tb := range items {
		shortHash := tb.Hash
		if len(shortHash) > 12 {
			shortHash = shortHash[:12] + "..."
		}
		fmt.Fprintf(w, "%-20s  %-16s  %-22s  %s\n",
			tb.Name, shortHash, tb.TrustedAt.UTC().Format(time.RFC3339), tb.Path)
	}
}
