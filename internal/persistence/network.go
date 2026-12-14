package persistence

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"riskcontrol/internal/i18n"
	"riskcontrol/internal/model"
)

type psEntry struct {
	PID  int
	PPID int
	Comm string
}

type lsofSocket struct {
	Command  string
	PID      int
	Address  string
	State    string
	Category string // "listening_port" or "network_process"
}

func (s *Scanner) scanNetwork(ctx context.Context, frag *model.ScanFragment) {
	s.scanNetworkWithLang(ctx, i18n.LangEN, frag)
}

func (s *Scanner) scanNetworkWithLang(ctx context.Context, lang string, frag *model.ScanFragment) {
	psMap := s.readProcessTable(ctx, lang, frag)

	res := s.runCmd(ctx, "lsof", "-iTCP", "-n", "-P")
	if res.Err != nil {
		if isCmdPermissionDenied(res) {
			appendWarning(frag, "lsof", i18n.Pick(lang,
				fmt.Sprintf("执行 lsof 时权限不足：%s", strings.TrimSpace(string(res.Stderr))),
				fmt.Sprintf("permission denied running lsof: %s", strings.TrimSpace(string(res.Stderr))),
			))
		} else if len(res.Stdout) == 0 && res.ExitCode != 1 {
			appendWarning(frag, "lsof", i18n.Pick(lang,
				fmt.Sprintf("执行 lsof 失败：%v（%s）", res.Err, strings.TrimSpace(string(res.Stderr))),
				fmt.Sprintf("lsof failed: %v (%s)", res.Err, strings.TrimSpace(string(res.Stderr))),
			))
		}
	}
	if len(res.Stdout) == 0 {
		return
	}

	sockets := parseLsofOutput(string(res.Stdout))
	seen := make(map[string]bool)

	for _, sock := range sockets {
		if ctx.Err() != nil {
			return
		}

		dedupeKey := fmt.Sprintf("%s|%d|%s", sock.Category, sock.PID, sock.Address)
		if seen[dedupeKey] {
			continue
		}
		seen[dedupeKey] = true

		proc, hasProc := psMap[sock.PID]
		binPath := ""
		procName := sock.Command
		if hasProc && proc.Comm != "" {
			binPath = proc.Comm
			if base := filepath.Base(binPath); base != "" && base != "." {
				procName = base
			}
		}

		var sig signatureInfo
		if binPath != "" && strings.HasPrefix(binPath, "/") {
			if info, err := os.Stat(binPath); err == nil && !info.IsDir() {
				sig = s.checkSignature(ctx, binPath)
			}
		}

		risk, reasons := evaluateNetworkRisk(lang, sock, binPath, sig)
		reasonStr := i18n.JoinReasons(lang, reasons)

		itemPath := binPath
		if itemPath == "" {
			itemPath = sock.Command
		}
		// Use stable ID anchored on category + process + address (falling back to PID if needed)
		idKey := fmt.Sprintf("%s|%s|%s|%d", sock.Category, procName, sock.Address, sock.PID)
		item := model.PersistenceItem{
			ID:        stableID("pers-net", idKey),
			Category:  sock.Category,
			Name:      procName,
			Path:      itemPath,
			Command:   binPath,
			Signed:    sig.Signed,
			Signer:    sig.Signer,
			PID:       sock.PID,
			Address:   sock.Address,
			RiskLevel: risk,
			Reason:    reasonStr,
		}
		frag.PersistenceItems = append(frag.PersistenceItems, item)

		if risk != model.RiskInfo {
			title := i18n.Pick(lang,
				fmt.Sprintf("可疑的网络进程：%s（%s）", procName, sock.Address),
				fmt.Sprintf("Suspicious network process: %s (%s)", procName, sock.Address),
			)
			if sock.Category == "listening_port" {
				title = i18n.Pick(lang,
					fmt.Sprintf("可疑的监听端口：%s（%s）", procName, sock.Address),
					fmt.Sprintf("Suspicious listening port: %s (%s)", procName, sock.Address),
				)
			}
			frag.Findings = append(frag.Findings, model.Finding{
				ID:          stableID("find-net", idKey),
				Scanner:     scannerName,
				Category:    sock.Category,
				RiskLevel:   risk,
				Title:       title,
				Description: reasonStr,
				Path:        itemPath,
				Evidence: i18n.Pick(lang,
					fmt.Sprintf("PID=%d 地址=%s 状态=%s 命令=%s", sock.PID, sock.Address, sock.State, itemPath),
					fmt.Sprintf("pid=%d addr=%s state=%s comm=%s", sock.PID, sock.Address, sock.State, itemPath),
				),
				Remediation: i18n.Pick(lang,
					fmt.Sprintf("请检查进程 %d（%s），核实其二进制签名或终止未授权进程。", sock.PID, procName),
					fmt.Sprintf("Inspect process %d (%s) and terminate or verify its binary signature.", sock.PID, procName),
				),
			})
		}
	}
}

func (s *Scanner) readProcessTable(ctx context.Context, lang string, frag *model.ScanFragment) map[int]psEntry {
	res := s.runCmd(ctx, "ps", "-axo", "pid,ppid,comm")
	if res.Err != nil {
		if isCmdPermissionDenied(res) {
			appendWarning(frag, "ps", i18n.Pick(lang,
				fmt.Sprintf("执行 ps 时权限不足：%s", strings.TrimSpace(string(res.Stderr))),
				fmt.Sprintf("permission denied running ps: %s", strings.TrimSpace(string(res.Stderr))),
			))
		} else if len(res.Stdout) == 0 {
			appendWarning(frag, "ps", i18n.Pick(lang,
				fmt.Sprintf("执行 ps 失败：%v", res.Err),
				fmt.Sprintf("ps failed: %v", res.Err),
			))
		}
		return map[int]psEntry{}
	}
	return parsePsOutput(string(res.Stdout))
}

func parsePsOutput(output string) map[int]psEntry {
	entries := make(map[int]psEntry)
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "PID") {
			continue
		}
		pidEnd := strings.IndexAny(line, " \t")
		if pidEnd < 0 {
			continue
		}
		pid, err := strconv.Atoi(line[:pidEnd])
		if err != nil {
			continue
		}
		rest := strings.TrimSpace(line[pidEnd:])
		ppidEnd := strings.IndexAny(rest, " \t")
		if ppidEnd < 0 {
			continue
		}
		ppid, err := strconv.Atoi(rest[:ppidEnd])
		if err != nil {
			continue
		}
		comm := strings.TrimSpace(rest[ppidEnd:])
		entries[pid] = psEntry{
			PID:  pid,
			PPID: ppid,
			Comm: comm,
		}
	}
	return entries
}

func parseLsofOutput(output string) []lsofSocket {
	var sockets []lsofSocket
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "COMMAND") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 9 {
			continue
		}

		pid, err := strconv.Atoi(fields[1])
		if err != nil {
			continue
		}

		tcpIdx := -1
		for i := 4; i < len(fields)-1; i++ {
			if fields[i] == "TCP" {
				tcpIdx = i
				break
			}
		}
		if tcpIdx < 0 || tcpIdx+1 >= len(fields) {
			continue
		}

		addr := fields[tcpIdx+1]
		state := ""
		if tcpIdx+2 < len(fields) {
			last := fields[len(fields)-1]
			if strings.HasPrefix(last, "(") && strings.HasSuffix(last, ")") {
				state = strings.TrimSuffix(strings.TrimPrefix(last, "("), ")")
			}
		}

		if state == "CLOSED" {
			continue
		}

		cat := "network_process"
		if state == "LISTEN" {
			cat = "listening_port"
		}

		cmdName := strings.ReplaceAll(fields[0], `\x20`, " ")
		sockets = append(sockets, lsofSocket{
			Command:  cmdName,
			PID:      pid,
			Address:  addr,
			State:    state,
			Category: cat,
		})
	}
	return sockets
}

func evaluateNetworkRisk(lang string, sock lsofSocket, binPath string, sig signatureInfo) (model.RiskLevel, []string) {
	risk := model.RiskInfo
	var reasons []string

	if binPath != "" {
		if susp, reason := pathSuspicionLang(lang, binPath); susp {
			if sock.Category == "listening_port" {
				risk = maxRisk(risk, model.RiskCritical)
			} else {
				risk = maxRisk(risk, model.RiskHigh)
			}
			reasons = append(reasons, reason)
		}
	}

	if sock.Category == "listening_port" && sig.Checked && !sig.Signed {
		if isWildcardListenAddr(sock.Address) {
			risk = maxRisk(risk, model.RiskHigh)
		} else {
			risk = maxRisk(risk, model.RiskMedium)
		}
		if sig.Signer == "adhoc" {
			reasons = append(reasons, i18n.Pick(lang, "网络监听进程的可执行文件仅使用临时签名", "network listener binary is adhoc-signed"))
		} else {
			reasons = append(reasons, i18n.Pick(lang, "网络监听进程的可执行文件未签名", "network listener binary is unsigned"))
		}
	}

	return risk, reasons
}

func isWildcardListenAddr(addr string) bool {
	return strings.HasPrefix(addr, "*:") ||
		strings.HasPrefix(addr, "0.0.0.0:") ||
		strings.HasPrefix(addr, "[::]:") ||
		strings.HasPrefix(addr, ":::")
}
