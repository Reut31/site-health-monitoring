package collectors

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"
)

// Integration Test
func TestGetFirewallInfo(t *testing.T) {
	result, err := GetFirewallInfo()

	if err != nil {
		t.Fatalf("Failed to collect firewall information: %v", err)
	}

	switch result.Status {
	case "Enabled",
		"Disabled",
		"PartiallyEnabled",
		"Unknown",
		"Unavailable":

		// Valid status

	default:
		t.Errorf("Invalid firewall status: %v", result.Status)
	}
}

// Mock Exit Error
type mockFirewallExitError struct {
	code int
}

func (e mockFirewallExitError) Error() string {
	return fmt.Sprintf("exit status %d", e.code)
}

func (e mockFirewallExitError) ExitCode() int {
	return e.code
}

// Test Helper
type firewallCommandCase struct {
	name   string
	args   []string
	output string
	err    error
}

// Table-Driven Unit Tests
func TestCollectFirewallInfo(t *testing.T) {

	commandError := errors.New("Command execution failed")
	ufwError := errors.New("UFW collection failed")
	firewalldError := errors.New("Firewalld collection failed")

	exit252 := mockFirewallExitError{code: 252}
	exit1 := mockFirewallExitError{code: 1}

	linuxTools := []string{"ufw", "firewall-cmd"}

	mac := func(output string, err error) firewallCommandCase {
		return firewallCommandCase{
			name:   "/usr/libexec/ApplicationFirewall/socketfilterfw",
			args:   []string{"--getglobalstate"},
			output: output,
			err:    err,
		}
	}

	windows := func(output string, err error) firewallCommandCase {
		return firewallCommandCase{
			name: "powershell.exe",
			args: []string{
				"-NoProfile",
				"-NonInteractive",
				"-Command",
				"Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop | Select-Object -ExpandProperty Enabled",
			},
			output: output,
			err:    err,
		}
	}

	ufw := func(output string, err error) firewallCommandCase {
		return firewallCommandCase{
			name:   "ufw",
			args:   []string{"status"},
			output: output,
			err:    err,
		}
	}

	firewalld := func(output string, err error) firewallCommandCase {
		return firewallCommandCase{
			name:   "firewall-cmd",
			args:   []string{"--state"},
			output: output,
			err:    err,
		}
	}

	tests := []struct {
		name        string
		goos        string
		available   []string
		wantLookups []string
		commands    []firewallCommandCase
		wantStatus  string
		wantErrs    []error
	}{
		// macOS Tests
		{
			name:       "macOS firewall enabled",
			goos:       "darwin",
			commands:   []firewallCommandCase{mac("Firewall is enabled. (State = 1)", nil)},
			wantStatus: "Enabled",
		},
		{
			name:       "macOS firewall disabled",
			goos:       "darwin",
			commands:   []firewallCommandCase{mac("Firewall is disabled. (State = 0)", nil)},
			wantStatus: "Disabled",
		},
		{
			name:       "macOS unknown output",
			goos:       "darwin",
			commands:   []firewallCommandCase{mac("Unexpected output", nil)},
			wantStatus: "Unknown",
		},
		{
			name:       "macOS command error",
			goos:       "darwin",
			commands:   []firewallCommandCase{mac("", commandError)},
			wantStatus: "Unavailable",
			wantErrs:   []error{commandError},
		},

		// Windows Tests
		{
			name:       "Windows all profiles enabled",
			goos:       "windows",
			commands:   []firewallCommandCase{windows("True\nTrue\nTrue\n", nil)},
			wantStatus: "Enabled",
		},
		{
			name:       "Windows all profiles disabled",
			goos:       "windows",
			commands:   []firewallCommandCase{windows("False\nFalse\nFalse\n", nil)},
			wantStatus: "Disabled",
		},
		{
			name:       "Windows two profiles enabled",
			goos:       "windows",
			commands:   []firewallCommandCase{windows("True\nFalse\nTrue\n", nil)},
			wantStatus: "PartiallyEnabled",
		},
		{
			name:       "Windows one profile enabled",
			goos:       "windows",
			commands:   []firewallCommandCase{windows("False\nTrue\nFalse\n", nil)},
			wantStatus: "PartiallyEnabled",
		},
		{
			name:       "Windows missing profile",
			goos:       "windows",
			commands:   []firewallCommandCase{windows("True\nFalse\n", nil)},
			wantStatus: "Unknown",
		},
		{
			name:       "Windows too many profiles",
			goos:       "windows",
			commands:   []firewallCommandCase{windows("True\nTrue\nTrue\nTrue\n", nil)},
			wantStatus: "Unknown",
		},
		{
			name:       "Windows invalid profile value",
			goos:       "windows",
			commands:   []firewallCommandCase{windows("True\nFalse\nInvalid\n", nil)},
			wantStatus: "Unknown",
		},
		{
			name:       "Windows empty output",
			goos:       "windows",
			commands:   []firewallCommandCase{windows("", nil)},
			wantStatus: "Unknown",
		},
		{
			name:       "Windows command error",
			goos:       "windows",
			commands:   []firewallCommandCase{windows("", commandError)},
			wantStatus: "Unavailable",
			wantErrs:   []error{commandError},
		},

		// Linux Tests
		{
			name:        "Linux no supported firewall",
			goos:        "linux",
			wantLookups: linuxTools,
			wantStatus:  "Unavailable",
		},
		{
			name:        "Linux UFW active",
			goos:        "linux",
			available:   linuxTools,
			wantLookups: []string{"ufw"},
			commands:    []firewallCommandCase{ufw("Status: active\n", nil)},
			wantStatus:  "Enabled",
		},
		{
			name:        "Linux UFW inactive",
			goos:        "linux",
			available:   []string{"ufw"},
			wantLookups: linuxTools,
			commands:    []firewallCommandCase{ufw("Status: inactive\n", nil)},
			wantStatus:  "Unknown",
		},
		{
			name:        "Linux UFW unknown output",
			goos:        "linux",
			available:   []string{"ufw"},
			wantLookups: linuxTools,
			commands:    []firewallCommandCase{ufw("Unexpected output", nil)},
			wantStatus:  "Unknown",
		},
		{
			name:        "Linux UFW command error",
			goos:        "linux",
			available:   []string{"ufw"},
			wantLookups: linuxTools,
			commands:    []firewallCommandCase{ufw("", ufwError)},
			wantStatus:  "Unavailable",
			wantErrs:    []error{ufwError},
		},
		{
			name:        "Linux firewalld running",
			goos:        "linux",
			available:   []string{"firewall-cmd"},
			wantLookups: linuxTools,
			commands:    []firewallCommandCase{firewalld("running\n", nil)},
			wantStatus:  "Enabled",
		},
		{
			name:        "Linux firewalld not running",
			goos:        "linux",
			available:   []string{"firewall-cmd"},
			wantLookups: linuxTools,
			commands:    []firewallCommandCase{firewalld("not running\n", nil)},
			wantStatus:  "Unknown",
		},
		{
			name:        "Linux firewalld exit code 252",
			goos:        "linux",
			available:   []string{"firewall-cmd"},
			wantLookups: linuxTools,
			commands:    []firewallCommandCase{firewalld("", exit252)},
			wantStatus:  "Unknown",
		},
		{
			name:        "Linux firewalld wrapped exit code 252",
			goos:        "linux",
			available:   []string{"firewall-cmd"},
			wantLookups: linuxTools,
			commands: []firewallCommandCase{
				firewalld("", fmt.Errorf("Wrapped error: %w", exit252)),
			},
			wantStatus: "Unknown",
		},
		{
			name:        "Linux firewalld unexpected exit code",
			goos:        "linux",
			available:   []string{"firewall-cmd"},
			wantLookups: linuxTools,
			commands:    []firewallCommandCase{firewalld("", exit1)},
			wantStatus:  "Unavailable",
			wantErrs:    []error{exit1},
		},
		{
			name:        "Linux firewalld command error",
			goos:        "linux",
			available:   []string{"firewall-cmd"},
			wantLookups: linuxTools,
			commands:    []firewallCommandCase{firewalld("", firewalldError)},
			wantStatus:  "Unavailable",
			wantErrs:    []error{firewalldError},
		},
		{
			name:        "Linux UFW inactive firewalld running",
			goos:        "linux",
			available:   linuxTools,
			wantLookups: linuxTools,
			commands: []firewallCommandCase{
				ufw("Status: inactive", nil),
				firewalld("running", nil),
			},
			wantStatus: "Enabled",
		},
		{
			name:        "Linux UFW error firewalld running",
			goos:        "linux",
			available:   linuxTools,
			wantLookups: linuxTools,
			commands: []firewallCommandCase{
				ufw("", ufwError),
				firewalld("running", nil),
			},
			wantStatus: "Enabled",
		},
		{
			name:        "Linux both firewalls inactive",
			goos:        "linux",
			available:   linuxTools,
			wantLookups: linuxTools,
			commands: []firewallCommandCase{
				ufw("Status: inactive", nil),
				firewalld("not running", nil),
			},
			wantStatus: "Unknown",
		},
		{
			name:        "Linux both commands fail",
			goos:        "linux",
			available:   linuxTools,
			wantLookups: linuxTools,
			commands: []firewallCommandCase{
				ufw("", ufwError),
				firewalld("", firewalldError),
			},
			wantStatus: "Unavailable",
			wantErrs:   []error{ufwError, firewalldError},
		},
		{
			name:        "Linux UFW error firewalld exit 252",
			goos:        "linux",
			available:   linuxTools,
			wantLookups: linuxTools,
			commands: []firewallCommandCase{
				ufw("", ufwError),
				firewalld("", exit252),
			},
			wantStatus: "Unavailable",
			wantErrs:   []error{ufwError},
		},
		{
			name:        "Linux UFW inactive firewalld error",
			goos:        "linux",
			available:   linuxTools,
			wantLookups: linuxTools,
			commands: []firewallCommandCase{
				ufw("Status: inactive", nil),
				firewalld("", firewalldError),
			},
			wantStatus: "Unavailable",
			wantErrs:   []error{firewalldError},
		},
		{
			name:        "Linux UFW error firewalld not running",
			goos:        "linux",
			available:   linuxTools,
			wantLookups: linuxTools,
			commands: []firewallCommandCase{
				ufw("", ufwError),
				firewalld("not running", nil),
			},
			wantStatus: "Unavailable",
			wantErrs:   []error{ufwError},
		},

		// Unsupported OS
		{
			name:       "Unsupported operating system",
			goos:       "unsupported",
			wantStatus: "Unavailable",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {

			var lookups []string
			runCalls := 0

			// Mock executable lookup
			mockLookPath := func(name string) (string, error) {
				lookups = append(lookups, name)

				for _, available := range tt.available {
					if name == available {
						return "/mock/" + name, nil
					}
				}

				return "", errors.New("Executable not found")
			}

			// Mock command execution
			mockRun := func(
				ctx context.Context,
				name string,
				args ...string,
			) ([]byte, error) {

				if runCalls >= len(tt.commands) {
					t.Fatalf("Unexpected command: %v", name)
				}

				expected := tt.commands[runCalls]
				runCalls++

				if name != expected.name {
					t.Errorf(
						"Expected command: %v, received: %v",
						expected.name,
						name,
					)
				}

				if !reflect.DeepEqual(args, expected.args) {
					t.Errorf(
						"Expected arguments: %v, received: %v",
						expected.args,
						args,
					)
				}

				if _, ok := ctx.Deadline(); !ok {
					t.Error("Expected context with a deadline")
				}

				return []byte(expected.output), expected.err
			}

			result, err := collectFirewallInfo(
				tt.goos,
				mockLookPath,
				mockRun,
			)

			// Verify firewall status
			if result.Status != tt.wantStatus {
				t.Errorf(
					"Expected status: %v, received: %v",
					tt.wantStatus,
					result.Status,
				)
			}

			// Verify error status
			wantErr := len(tt.wantErrs) > 0

			if (err != nil) != wantErr {
				t.Errorf(
					"Expected error: %v, received: %v",
					wantErr,
					err,
				)
			}

			// Verify original errors
			for _, expectedErr := range tt.wantErrs {
				if !errors.Is(err, expectedErr) {
					t.Errorf(
						"Expected original error: %v, received: %v",
						expectedErr,
						err,
					)
				}
			}

			// Verify executable lookup order
			if !reflect.DeepEqual(lookups, tt.wantLookups) {
				t.Errorf(
					"Expected lookups: %v, received: %v",
					tt.wantLookups,
					lookups,
				)
			}

			// Verify number of commands
			if runCalls != len(tt.commands) {
				t.Errorf(
					"Expected command calls: %v, received: %v",
					len(tt.commands),
					runCalls,
				)
			}
		})
	}
}
