package collectors

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/host"
)

type LoggedInUser struct {
	Username string
	Terminal string
	Host     string
}

func GetLoggedInUsers() ([]LoggedInUser, error) {
	return collectLoggedInUsers(
		runtime.GOOS,
		host.UsersWithContext,
		getWindowsLoggedInUsers,
	)
}

func collectLoggedInUsers(
	goos string,
	collect func(context.Context) ([]host.UserStat, error),
	windowsFallback func(context.Context) ([]LoggedInUser, error),
) ([]LoggedInUser, error) {

	ctx, cancel := context.WithTimeout(
		context.Background(), 10*time.Second,
	)
	defer cancel()

	result, err := collect(ctx)

	if err != nil {
		if goos == "windows" {
			return windowsFallback(ctx)
		}

		return nil, err
	}

	return normalizeLoggedInUsers(result), nil
}

func normalizeLoggedInUsers(
	result []host.UserStat,
) []LoggedInUser {

	users := make([]LoggedInUser, 0)
	seen := make(map[LoggedInUser]bool)

	for _, user := range result {
		newUser := LoggedInUser{
			Username: strings.TrimSpace(user.User),
			Terminal: strings.TrimSpace(user.Terminal),
			Host:     strings.TrimSpace(user.Host),
		}

		if newUser.Username == "" {
			continue
		}

		if seen[newUser] {
			continue
		}

		seen[newUser] = true
		users = append(users, newUser)
	}

	return users
}

func getWindowsLoggedInUsers(
	ctx context.Context,
) ([]LoggedInUser, error) {

	script := `
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)

$user = (Get-CimInstance -ClassName Win32_ComputerSystem).UserName

ConvertTo-Json -InputObject ([string]$user) -Compress
`

	cmd := exec.CommandContext(
		ctx,
		"powershell.exe",
		"-NoProfile",
		"-NonInteractive",
		"-Command",
		script,
	)

	return collectWindowsLoggedInUsers(cmd.Output)
}

func collectWindowsLoggedInUsers(
	run func() ([]byte, error),
) ([]LoggedInUser, error) {

	users := make([]LoggedInUser, 0)

	result, err := run()

	if err != nil {
		return nil, fmt.Errorf(
			"Windows user collection: %w", err,
		)
	}

	var username string

	if err := json.Unmarshal(result, &username); err != nil {
		return nil, fmt.Errorf(
			"Windows user parsing: %w", err,
		)
	}

	username = strings.TrimSpace(username)

	if username != "" {
		users = append(users, LoggedInUser{
			Username: username,
			Terminal: "console",
			Host:     "",
		})
	}

	return users, nil
}
