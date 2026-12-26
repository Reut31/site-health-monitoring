package collectors

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Integration Test
func TestGetFailedLoginInfo(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping real log collection")
	}

	result, err := GetFailedLoginInfo()

	if result.TimeRange != "24h" || result.Count < 0 {
		t.Fatalf("Invalid login information: %+v", result)
	}

	if err != nil || result.Status == "Unavailable" {

		if result.Status != "Unavailable" || result.Count != 0 {
			t.Fatalf(
				"Invalid unavailable result: %+v, error: %v",
				result,
				err,
			)
		}

		t.Skipf("Real log collection unavailable: %v", err)
	}

	if result.Status != "Available" {
		t.Fatalf("Unexpected status: %s", result.Status)
	}
}

// Test Helper
type loginCommandCase struct {
	name        string
	args        []string
	journalMode bool
	stdout      string
	stderr      string
	err         error
}

// Table-Driven Collection Tests
func TestCollectFailedLoginInfo(t *testing.T) {

	commandErr := errors.New("command failed")
	lookupErr := errors.New("journalctl not found")

	const journalPath = "/mock/journalctl"

	mac := func(
		output string,
		err error,
	) loginCommandCase {

		return loginCommandCase{
			name: "log",
			args: []string{
				"show",
				"--last", "24h",
				"--info",
				"--style", "compact",
				"--predicate", `eventMessage CONTAINS[c] "Authentication failed"`,
			},
			stdout: output,
			err:    err,
		}
	}

	windows := func(
		output string,
		err error,
	) loginCommandCase {

		return loginCommandCase{
			name:   "powershell.exe",
			stdout: output,
			err:    err,
		}
	}

	journal := func(
		output string,
		warning string,
		err error,
		extra ...string,
	) loginCommandCase {

		args := []string{
			"--system",
			"--since", "24 hours ago",
			"--no-pager",
			"--output=json",
		}

		return loginCommandCase{
			name:        journalPath,
			args:        append(args, extra...),
			journalMode: true,
			stdout:      output,
			stderr:      warning,
			err:         err,
		}
	}

	probe := journal(
		`{"MESSAGE":"system started"}`,
		"",
		nil,
		"--lines=1",
	)

	auth := func(
		output string,
		warning string,
		err error,
	) loginCommandCase {

		return journal(
			output,
			warning,
			err,
			"SYSLOG_FACILITY=4",
			"SYSLOG_FACILITY=10",
		)
	}

	tests := []struct {
		name            string
		goos            string
		lookupErr       error
		commands        []loginCommandCase
		wantCount       int
		wantStatus      string
		wantErr         error
		wantErrorPrefix string
	}{
		// macOS Tests
		{
			name: "macOS multiple failures",
			goos: "darwin",
			commands: []loginCommandCase{
				mac(
					"Authentication failed for alice\n"+
						"AUTHENTICATION FAILED FOR bob\n"+
						"Authentication succeeded",
					nil,
				),
			},
			wantCount:  2,
			wantStatus: "Available",
		},
		{
			name: "macOS no failures",
			goos: "darwin",
			commands: []loginCommandCase{
				mac("Authentication succeeded", nil),
			},
			wantStatus: "Available",
		},
		{
			name: "macOS empty output",
			goos: "darwin",
			commands: []loginCommandCase{
				mac("", nil),
			},
			wantStatus: "Available",
		},
		{
			name: "macOS command error",
			goos: "darwin",
			commands: []loginCommandCase{
				mac("", commandErr),
			},
			wantStatus: "Unavailable",
			wantErr:    commandErr,
		},

		// Windows Tests
		{
			name: "Windows valid count",
			goos: "windows",
			commands: []loginCommandCase{
				windows(" 12\r\n", nil),
			},
			wantCount:  12,
			wantStatus: "Available",
		},
		{
			name: "Windows zero failures",
			goos: "windows",
			commands: []loginCommandCase{
				windows("0", nil),
			},
			wantStatus: "Available",
		},
		{
			name: "Windows negative count",
			goos: "windows",
			commands: []loginCommandCase{
				windows("-1", nil),
			},
			wantStatus:      "Unavailable",
			wantErrorPrefix: "invalid Windows failed logon count",
		},
		{
			name: "Windows invalid count",
			goos: "windows",
			commands: []loginCommandCase{
				windows("invalid", nil),
			},
			wantStatus:      "Unavailable",
			wantErrorPrefix: "invalid Windows failed logon count",
		},
		{
			name: "Windows empty output",
			goos: "windows",
			commands: []loginCommandCase{
				windows("", nil),
			},
			wantStatus:      "Unavailable",
			wantErrorPrefix: "invalid Windows failed logon count",
		},
		{
			name: "Windows command error",
			goos: "windows",
			commands: []loginCommandCase{
				windows("", commandErr),
			},
			wantStatus:      "Unavailable",
			wantErr:         commandErr,
			wantErrorPrefix: "Windows Security log:",
		},

		// Linux Tests
		{
			name:            "Linux journalctl missing",
			goos:            "linux",
			lookupErr:       lookupErr,
			wantStatus:      "Unavailable",
			wantErr:         lookupErr,
			wantErrorPrefix: "journalctl unavailable:",
		},
		{
			name: "Linux probe command error",
			goos: "linux",
			commands: []loginCommandCase{
				journal("", "", commandErr, "--lines=1"),
			},
			wantStatus:      "Unavailable",
			wantErr:         commandErr,
			wantErrorPrefix: "journalctl:",
		},
		{
			name: "Linux probe warning",
			goos: "linux",
			commands: []loginCommandCase{
				journal("{}", "Permission warning", nil, "--lines=1"),
			},
			wantStatus:      "Unavailable",
			wantErrorPrefix: "journalctl reported warnings",
		},
		{
			name: "Linux empty probe",
			goos: "linux",
			commands: []loginCommandCase{
				journal(" \n", "", nil, "--lines=1"),
			},
			wantStatus:      "Unavailable",
			wantErrorPrefix: "no readable system journal entries",
		},
		{
			name: "Linux no journal entries",
			goos: "linux",
			commands: []loginCommandCase{
				journal("-- No entries --\n", "", nil, "--lines=1"),
			},
			wantStatus:      "Unavailable",
			wantErrorPrefix: "no readable system journal entries",
		},
		{
			name: "Linux authentication collection error",
			goos: "linux",
			commands: []loginCommandCase{
				probe,
				auth("", "", commandErr),
			},
			wantStatus:      "Unavailable",
			wantErr:         commandErr,
			wantErrorPrefix: "journalctl:",
		},
		{
			name: "Linux authentication collection warning",
			goos: "linux",
			commands: []loginCommandCase{
				probe,
				auth("{}", "Permission warning", nil),
			},
			wantStatus:      "Unavailable",
			wantErrorPrefix: "journalctl reported warnings",
		},
		{
			name: "Linux malformed journal",
			goos: "linux",
			commands: []loginCommandCase{
				probe,
				auth("invalid JSON", "", nil),
			},
			wantStatus:      "Unavailable",
			wantErrorPrefix: "invalid journal entry:",
		},
		{
			name: "Linux successful collection",
			goos: "linux",
			commands: []loginCommandCase{
				probe,
				auth(
					"{\"MESSAGE\":\"Failed password for alice\"}\n"+
						"{\"MESSAGE\":\"Authentication failure\"}",
					"",
					nil,
				),
			},
			wantCount:  2,
			wantStatus: "Available",
		},
		{
			name: "Linux zero failures",
			goos: "linux",
			commands: []loginCommandCase{
				probe,
				auth(`{"MESSAGE":"Accepted password"}`, "", nil),
			},
			wantStatus: "Available",
		},
		{
			name: "Linux empty authentication journal",
			goos: "linux",
			commands: []loginCommandCase{
				probe,
				auth("-- No entries --\n", " \n", nil),
			},
			wantStatus: "Available",
		},

		// Unsupported OS
		{
			name:       "Unsupported OS",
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

				return journalPath, tt.lookupErr
			}

			// Mock command execution
			mockRun := func(
				ctx context.Context,
				journalMode bool,
				name string,
				args ...string,
			) ([]byte, []byte, error) {

				if runCalls >= len(tt.commands) {
					t.Fatalf("Unexpected command: %s", name)
				}

				expected := tt.commands[runCalls]

				runCalls++

				if name != expected.name ||
					journalMode != expected.journalMode {

					t.Errorf(
						"Unexpected command or journal mode: %s, %v",
						name,
						journalMode,
					)
				}

				if _, ok := ctx.Deadline(); !ok {
					t.Error("Expected context with deadline")
				}

				if expected.name == "powershell.exe" {

					if len(args) != 4 ||
						!reflect.DeepEqual(
							args[:3],
							[]string{
								"-NoProfile",
								"-NonInteractive",
								"-Command",
							},
						) ||
						!strings.Contains(args[3], "Id = 4625") ||
						!strings.Contains(args[3], "LogName = 'Security'") ||
						!strings.Contains(args[3], "AddHours(-24)") ||
						!strings.Contains(args[3], "NoMatchingEventsFound") {

						t.Errorf(
							"Unexpected PowerShell arguments: %v",
							args,
						)
					}

				} else if !reflect.DeepEqual(args, expected.args) {

					t.Errorf(
						"Expected arguments: %v, received: %v",
						expected.args,
						args,
					)
				}

				return []byte(expected.stdout),
					[]byte(expected.stderr),
					expected.err
			}

			result, err := collectFailedLoginInfo(
				tt.goos,
				mockLookPath,
				mockRun,
			)

			// Verify error status
			wantError := tt.wantErr != nil ||
				tt.wantErrorPrefix != ""

			if (err != nil) != wantError {
				t.Fatalf(
					"Expected error: %v, received: %v",
					wantError,
					err,
				)
			}

			// Verify original error
			if tt.wantErr != nil &&
				!errors.Is(err, tt.wantErr) {

				t.Errorf(
					"Expected original error: %v, received: %v",
					tt.wantErr,
					err,
				)
			}

			// Verify error message
			if tt.wantErrorPrefix != "" &&
				!strings.HasPrefix(err.Error(), tt.wantErrorPrefix) {

				t.Errorf("Unexpected error: %v", err)
			}

			// Verify returned information
			expected := FailedLoginInfo{
				Count:     tt.wantCount,
				Status:    tt.wantStatus,
				TimeRange: "24h",
			}

			if result != expected {
				t.Errorf(
					"Expected: %+v, received: %+v",
					expected,
					result,
				)
			}

			// Verify executable lookup
			var wantLookups []string

			if tt.goos == "linux" {
				wantLookups = []string{"journalctl"}
			}

			if !reflect.DeepEqual(lookups, wantLookups) {
				t.Errorf(
					"Expected lookups: %v, received: %v",
					wantLookups,
					lookups,
				)
			}

			// Verify number of commands
			if runCalls != len(tt.commands) {
				t.Errorf(
					"Expected %d commands, received %d",
					len(tt.commands),
					runCalls,
				)
			}
		})
	}
}

// Linux Journal Parsing Tests
func TestCountLinuxAuthFailures(t *testing.T) {

	tests := []struct {
		name    string
		input   string
		count   int
		wantErr bool
	}{
		{
			name:  "Failed password",
			input: `{"MESSAGE":"Failed password for alice"}`,
			count: 1,
		},
		{
			name:  "Authentication failure",
			input: `{"MESSAGE":"authentication failure"}`,
			count: 1,
		},
		{
			name:  "Authentication failed",
			input: `{"MESSAGE":"AUTHENTICATION FAILED"}`,
			count: 1,
		},
		{
			name:  "Successful login",
			input: `{"MESSAGE":"Accepted password"}`,
			count: 0,
		},
		{
			name: "Multiple records",
			input: "{\"MESSAGE\":\"Failed password for alice\"}\n" +
				"{\"MESSAGE\":\"Accepted password\"}\n" +
				"{\"MESSAGE\":\"authentication failure\"}",
			count: 2,
		},
		{
			name:  "Several matches in one record",
			input: `{"MESSAGE":"Failed password for alice; authentication failure; authentication failed"}`,
			count: 1,
		},
		{
			name: "Duplicate events counted separately",
			input: "{\"MESSAGE\":\"authentication failure\"}\n" +
				"{\"MESSAGE\":\"authentication failure\"}",
			count: 2,
		},
		{
			name:  "Blank lines and whitespace",
			input: "\n  {\"MESSAGE\":\"authentication failure\"} \r\n\t\n",
			count: 1,
		},
		{
			name:  "No entries marker",
			input: "-- No entries --\n",
			count: 0,
		},
		{
			name:  "Empty input",
			input: "",
			count: 0,
		},
		{
			name:  "Missing message",
			input: `{}`,
			count: 0,
		},
		{
			name:  "Null message",
			input: `{"MESSAGE":null}`,
			count: 0,
		},
		{
			name:    "Malformed JSON",
			input:   "invalid JSON",
			count:   0,
			wantErr: true,
		},
		{
			name:    "Invalid message type",
			input:   `{"MESSAGE":123}`,
			count:   0,
			wantErr: true,
		},
		{
			name: "Malformed entry after valid event",
			input: "{\"MESSAGE\":\"authentication failure\"}\n" +
				"invalid JSON",
			count:   0,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {

			count, err := countLinuxAuthFailures(
				[]byte(tt.input),
			)

			if (err != nil) != tt.wantErr {
				t.Fatalf(
					"Expected error: %v, received: %v",
					tt.wantErr,
					err,
				)
			}

			if tt.wantErr &&
				!strings.HasPrefix(err.Error(), "invalid journal entry:") {

				t.Errorf("Unexpected error: %v", err)
			}

			if count != tt.count {
				t.Errorf(
					"Expected count %d, received %d",
					tt.count,
					count,
				)
			}
		})
	}
}

// Helper Process
func TestFailedLoginCommandHelperProcess(t *testing.T) {

	if os.Getenv("SITE_HEALTH_LOGIN_TEST_HELPER") != "1" {
		return
	}

	fmt.Fprintln(
		os.Stdout,
		"stdout:"+os.Getenv("LC_ALL"),
	)

	fmt.Fprintln(
		os.Stderr,
		"stderr:example",
	)
}

// Real Command Execution Tests
func TestRunFailedLoginCommand(t *testing.T) {

	executable, err := os.Executable()

	if err != nil {
		t.Fatal(err)
	}

	t.Setenv("SITE_HEALTH_LOGIN_TEST_HELPER", "1")
	t.Setenv("LC_ALL", "test-locale")

	tests := []struct {
		name        string
		journalMode bool
		wantLocale  string
		wantStderr  bool
	}{
		{
			name:        "Standard output",
			journalMode: false,
			wantLocale:  "test-locale",
			wantStderr:  false,
		},
		{
			name:        "Journal output",
			journalMode: true,
			wantLocale:  "C",
			wantStderr:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {

			ctx, cancel := context.WithTimeout(
				context.Background(),
				10*time.Second,
			)
			defer cancel()

			stdout, stderr, err := runFailedLoginCommand(
				ctx,
				tt.journalMode,
				executable,
				"-test.run=^TestFailedLoginCommandHelperProcess$",
			)

			if err != nil {
				t.Fatal(err)
			}

			if !strings.Contains(
				string(stdout),
				"stdout:"+tt.wantLocale+"\n",
			) {
				t.Errorf(
					"Unexpected stdout: %q",
					stdout,
				)
			}

			if strings.Contains(
				string(stderr),
				"stderr:example",
			) != tt.wantStderr {

				t.Errorf(
					"Unexpected stderr: %q",
					stderr,
				)
			}
		})
	}
}
