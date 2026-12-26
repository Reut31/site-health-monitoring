package collectors

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type FailedLoginInfo struct {
	Count     int
	Status    string
	TimeRange string
}

type loginCommandRunner func(
	context.Context,
	bool,
	string,
	...string,
) ([]byte, []byte, error)

func GetFailedLoginInfo() (FailedLoginInfo, error) {
	return collectFailedLoginInfo(
		runtime.GOOS,
		exec.LookPath,
		runFailedLoginCommand,
	)
}

func runFailedLoginCommand(
	ctx context.Context,
	journalMode bool,
	name string,
	args ...string,
) ([]byte, []byte, error) {

	cmd := exec.CommandContext(ctx, name, args...)

	if !journalMode {
		result, err := cmd.Output()
		return result, nil, err
	}

	cmd.Env = append(os.Environ(), "LC_ALL=C")

	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	result, err := cmd.Output()

	return result, stderr.Bytes(), err
}

func collectFailedLoginInfo(
	goos string,
	lookPath func(string) (string, error),
	run loginCommandRunner,
) (FailedLoginInfo, error) {

	loginInfo := FailedLoginInfo{
		Status:    "Unavailable",
		TimeRange: "24h",
	}

	timeout := 30 * time.Second

	if goos == "darwin" {
		timeout = 120 * time.Second
	}

	ctx, cancel := context.WithTimeout(
		context.Background(), timeout,
	)
	defer cancel()

	switch goos {

	case "darwin":
		result, _, err := run(
			ctx,
			false,
			"log",
			"show",
			"--last", "24h",
			"--info",
			"--style", "compact",
			"--predicate", `eventMessage CONTAINS[c] "Authentication failed"`,
		)

		if err != nil {
			return loginInfo, err
		}

		loginInfo.Count = strings.Count(
			strings.ToLower(string(result)),
			"authentication failed for",
		)

	case "windows":
		script := `
$ErrorActionPreference = 'Stop'

try {
    $count = (Get-WinEvent -FilterHashtable @{
        LogName = 'Security'
        Id = 4625
        StartTime = (Get-Date).AddHours(-24)
    } -ErrorAction Stop | Measure-Object).Count

    $count
} catch {
    if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound,*') {
        0
    } else {
        throw
    }
}
`

		result, _, err := run(
			ctx,
			false,
			"powershell.exe",
			"-NoProfile",
			"-NonInteractive",
			"-Command",
			script,
		)

		if err != nil {
			return loginInfo, fmt.Errorf(
				"Windows Security log: %w", err,
			)
		}

		count, err := strconv.Atoi(
			strings.TrimSpace(string(result)),
		)

		if err != nil || count < 0 {
			return loginInfo, fmt.Errorf(
				"invalid Windows failed logon count",
			)
		}

		loginInfo.Count = count

	case "linux":
		path, err := lookPath("journalctl")

		if err != nil {
			return loginInfo, fmt.Errorf(
				"journalctl unavailable: %w", err,
			)
		}

		// Check journal accessibility
		probe, err := readLoginJournal(
			ctx, path, run, "--lines=1",
		)

		if err != nil {
			return loginInfo, err
		}

		if len(bytes.TrimSpace(probe)) == 0 ||
			strings.TrimSpace(string(probe)) == "-- No entries --" {

			return loginInfo, fmt.Errorf(
				"no readable system journal entries in the last 24h",
			)
		}

		// Collect authentication-related events
		result, err := readLoginJournal(
			ctx,
			path,
			run,
			"SYSLOG_FACILITY=4",
			"SYSLOG_FACILITY=10",
		)

		if err != nil {
			return loginInfo, err
		}

		count, err := countLinuxAuthFailures(result)

		if err != nil {
			return loginInfo, err
		}

		loginInfo.Count = count

	default:
		return loginInfo, nil
	}

	loginInfo.Status = "Available"

	return loginInfo, nil
}

func readLoginJournal(
	ctx context.Context,
	path string,
	run loginCommandRunner,
	extra ...string,
) ([]byte, error) {

	args := []string{
		"--system",
		"--since", "24 hours ago",
		"--no-pager",
		"--output=json",
	}

	args = append(args, extra...)

	result, stderr, err := run(
		ctx, true, path, args...,
	)

	if err != nil {
		return nil, fmt.Errorf(
			"journalctl: %w", err,
		)
	}

	if strings.TrimSpace(string(stderr)) != "" {
		return nil, fmt.Errorf(
			"journalctl reported warnings; log coverage cannot be verified",
		)
	}

	return result, nil
}

func countLinuxAuthFailures(result []byte) (int, error) {
	count := 0

	for _, line := range bytes.Split(result, []byte("\n")) {
		line = bytes.TrimSpace(line)

		if len(line) == 0 || string(line) == "-- No entries --" {
			continue
		}

		var entry struct {
			Message string `json:"MESSAGE"`
		}

		if err := json.Unmarshal(line, &entry); err != nil {
			return 0, fmt.Errorf(
				"invalid journal entry: %w", err,
			)
		}

		message := strings.ToLower(entry.Message)

		if strings.Contains(message, "failed password for ") ||
			strings.Contains(message, "authentication failure") ||
			strings.Contains(message, "authentication failed") {

			count++
		}
	}

	return count, nil
}
