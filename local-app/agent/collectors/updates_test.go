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
func TestGetSecurityUpdateInfo(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping system update collection")
	}

	result, err := GetSecurityUpdateInfo()

	switch result.Scope {
	case "SecurityUpdates", "GeneralUpdates", "Unknown":
	default:
		t.Errorf("Invalid update scope: %v", result.Scope)
	}

	if result.AvailableCount < 0 {
		t.Error("Update count cannot be negative")
	}

	switch result.Status {
	case "UpdatesAvailable":
		if result.AvailableCount == 0 {
			t.Error("Expected a positive update count")
		}

	case "UpToDate", "Unknown", "Unavailable":
		if result.AvailableCount != 0 {
			t.Error("Expected zero update count")
		}

	default:
		t.Errorf("Invalid update status: %v", result.Status)
	}

	if err != nil {
		if result.Status != "Unavailable" {
			t.Fatalf("Unexpected status on error: %+v", result)
		}

		t.Skipf("System update collection unavailable: %v", err)
	}

	if result.Status == "Unavailable" ||
		result.Status == "Unknown" {

		t.Skipf("Update information could not be determined: %+v", result)
	}
}

// Table-Driven Unit Tests
func TestCollectSecurityUpdateInfo(t *testing.T) {

	commandError := errors.New("Command execution failed")

	const aptCheck = "/usr/lib/update-notifier/apt-check"

	linuxTools := []string{
		aptCheck,
		"dnf5",
		"dnf",
		"apt",
	}

	tests := []struct {
		name            string
		goos            string
		tool            string
		additionalTools []string
		output          string
		runErr          error
		wantStatus      string
		wantScope       string
		wantCount       int
		wantErrorPrefix string
	}{
		// macOS Tests
		{
			name: "macOS updates available",
			goos: "darwin",
			output: "Software Update Tool\n" +
				"* Label: Update A\n" +
				"Title: Update A\n" +
				"* Label: Update B\n",
			wantStatus: "UpdatesAvailable",
			wantScope:  "GeneralUpdates",
			wantCount:  2,
		},
		{
			name:       "macOS uppercase and whitespace",
			goos:       "darwin",
			output:     "  * LABEL: Update A\n",
			wantStatus: "UpdatesAvailable",
			wantScope:  "GeneralUpdates",
			wantCount:  1,
		},
		{
			name:       "macOS no updates",
			goos:       "darwin",
			output:     "No new software available.\n",
			wantStatus: "UpToDate",
			wantScope:  "GeneralUpdates",
		},
		{
			name:       "macOS unexpected output",
			goos:       "darwin",
			output:     "Unexpected output",
			wantStatus: "Unknown",
			wantScope:  "GeneralUpdates",
		},
		{
			name:       "macOS empty output",
			goos:       "darwin",
			wantStatus: "Unknown",
			wantScope:  "GeneralUpdates",
		},
		{
			name:       "macOS command error",
			goos:       "darwin",
			runErr:     commandError,
			wantStatus: "Unavailable",
			wantScope:  "GeneralUpdates",
		},

		// Windows Tests
		{
			name:       "Windows security updates available",
			goos:       "windows",
			output:     " 5\r\n",
			wantStatus: "UpdatesAvailable",
			wantScope:  "SecurityUpdates",
			wantCount:  5,
		},
		{
			name:       "Windows no security updates",
			goos:       "windows",
			output:     "0\n",
			wantStatus: "UpToDate",
			wantScope:  "SecurityUpdates",
		},
		{
			name:            "Windows negative count",
			goos:            "windows",
			output:          "-1",
			wantStatus:      "Unavailable",
			wantScope:       "SecurityUpdates",
			wantErrorPrefix: "invalid Windows Update count",
		},
		{
			name:            "Windows invalid count",
			goos:            "windows",
			output:          "invalid",
			wantStatus:      "Unavailable",
			wantScope:       "SecurityUpdates",
			wantErrorPrefix: "invalid Windows Update count",
		},
		{
			name:            "Windows empty output",
			goos:            "windows",
			wantStatus:      "Unavailable",
			wantScope:       "SecurityUpdates",
			wantErrorPrefix: "invalid Windows Update count",
		},
		{
			name:            "Windows command error",
			goos:            "windows",
			runErr:          commandError,
			wantStatus:      "Unavailable",
			wantScope:       "SecurityUpdates",
			wantErrorPrefix: "Windows Update:",
		},

		// Linux apt-check Tests
		{
			name:            "Linux apt-check security updates",
			goos:            "linux",
			tool:            aptCheck,
			additionalTools: []string{"dnf5", "dnf", "apt"},
			output:          " 10;3\n",
			wantStatus:      "UpdatesAvailable",
			wantScope:       "SecurityUpdates",
			wantCount:       3,
		},
		{
			name:       "Linux apt-check only general updates",
			goos:       "linux",
			tool:       aptCheck,
			output:     "10;0",
			wantStatus: "UpToDate",
			wantScope:  "SecurityUpdates",
		},
		{
			name:       "Linux apt-check no updates",
			goos:       "linux",
			tool:       aptCheck,
			output:     "0;0",
			wantStatus: "UpToDate",
			wantScope:  "SecurityUpdates",
		},
		{
			name:       "Linux apt-check invalid separator",
			goos:       "linux",
			tool:       aptCheck,
			output:     "10,3",
			wantStatus: "Unknown",
			wantScope:  "SecurityUpdates",
		},
		{
			name:       "Linux apt-check invalid total",
			goos:       "linux",
			tool:       aptCheck,
			output:     "abc;3",
			wantStatus: "Unknown",
			wantScope:  "SecurityUpdates",
		},
		{
			name:       "Linux apt-check invalid security count",
			goos:       "linux",
			tool:       aptCheck,
			output:     "10;abc",
			wantStatus: "Unknown",
			wantScope:  "SecurityUpdates",
		},
		{
			name:       "Linux apt-check negative security count",
			goos:       "linux",
			tool:       aptCheck,
			output:     "10;-1",
			wantStatus: "Unknown",
			wantScope:  "SecurityUpdates",
		},
		{
			name:       "Linux apt-check security exceeds total",
			goos:       "linux",
			tool:       aptCheck,
			output:     "3;10",
			wantStatus: "Unknown",
			wantScope:  "SecurityUpdates",
		},
		{
			name:       "Linux apt-check negative total",
			goos:       "linux",
			tool:       aptCheck,
			output:     "-1;0",
			wantStatus: "Unknown",
			wantScope:  "SecurityUpdates",
		},
		{
			name:       "Linux apt-check command error",
			goos:       "linux",
			tool:       aptCheck,
			runErr:     commandError,
			wantStatus: "Unavailable",
			wantScope:  "SecurityUpdates",
		},

		// Linux DNF Tests
		{
			name:            "Linux dnf5 security updates",
			goos:            "linux",
			tool:            "dnf5",
			additionalTools: []string{"dnf", "apt"},
			output: "PACKAGE:curl.x86_64\n" +
				"PACKAGE:openssl.x86_64\n",
			wantStatus: "UpdatesAvailable",
			wantScope:  "SecurityUpdates",
			wantCount:  2,
		},
		{
			name: "Linux dnf fallback and duplicate packages",
			goos: "linux",
			tool: "dnf",
			output: "PACKAGE:curl.x86_64\n" +
				"PACKAGE:curl.x86_64\n" +
				"PACKAGE:openssl.x86_64\n",
			wantStatus: "UpdatesAvailable",
			wantScope:  "SecurityUpdates",
			wantCount:  2,
		},
		{
			name: "Linux dnf different architectures",
			goos: "linux",
			tool: "dnf",
			output: "PACKAGE:curl.x86_64\n" +
				"PACKAGE:curl.i686\n",
			wantStatus: "UpdatesAvailable",
			wantScope:  "SecurityUpdates",
			wantCount:  2,
		},
		{
			name:       "Linux dnf no updates",
			goos:       "linux",
			tool:       "dnf",
			output:     "\n\n",
			wantStatus: "UpToDate",
			wantScope:  "SecurityUpdates",
		},
		{
			name:       "Linux dnf invalid prefix",
			goos:       "linux",
			tool:       "dnf",
			output:     "Unexpected output\n",
			wantStatus: "Unknown",
			wantScope:  "SecurityUpdates",
		},
		{
			name:       "Linux dnf empty package name",
			goos:       "linux",
			tool:       "dnf",
			output:     "PACKAGE:\n",
			wantStatus: "Unknown",
			wantScope:  "SecurityUpdates",
		},
		{
			name: "Linux dnf invalid output after valid package",
			goos: "linux",
			tool: "dnf",
			output: "PACKAGE:curl.x86_64\n" +
				"Unexpected output\n",
			wantStatus: "Unknown",
			wantScope:  "SecurityUpdates",
		},
		{
			name:       "Linux dnf command error",
			goos:       "linux",
			tool:       "dnf",
			runErr:     commandError,
			wantStatus: "Unavailable",
			wantScope:  "SecurityUpdates",
		},

		// Linux APT Tests
		{
			name: "Linux apt general updates",
			goos: "linux",
			tool: "apt",
			output: "Listing... Done\n" +
				"curl/stable 8.0 [upgradable from: 7.0]\n" +
				"bash/stable 5.2 [upgradable from: 5.1]\n",
			wantStatus: "UpdatesAvailable",
			wantScope:  "GeneralUpdates",
			wantCount:  2,
		},
		{
			name:       "Linux apt no updates",
			goos:       "linux",
			tool:       "apt",
			output:     "Listing...\n",
			wantStatus: "UpToDate",
			wantScope:  "GeneralUpdates",
		},
		{
			name:       "Linux apt empty output",
			goos:       "linux",
			tool:       "apt",
			wantStatus: "UpToDate",
			wantScope:  "GeneralUpdates",
		},
		{
			name:       "Linux apt invalid output",
			goos:       "linux",
			tool:       "apt",
			output:     "Unexpected output",
			wantStatus: "Unknown",
			wantScope:  "GeneralUpdates",
		},
		{
			name: "Linux apt invalid output after valid package",
			goos: "linux",
			tool: "apt",
			output: "curl/stable 8.0 [upgradable from: 7.0]\n" +
				"Unexpected output\n",
			wantStatus: "Unknown",
			wantScope:  "GeneralUpdates",
		},
		{
			name:       "Linux apt command error",
			goos:       "linux",
			tool:       "apt",
			runErr:     commandError,
			wantStatus: "Unavailable",
			wantScope:  "GeneralUpdates",
		},
		{
			name:       "Linux no supported update manager",
			goos:       "linux",
			wantStatus: "Unavailable",
			wantScope:  "Unknown",
		},

		// Unsupported OS
		{
			name:       "Unsupported operating system",
			goos:       "unsupported",
			wantStatus: "Unavailable",
			wantScope:  "Unknown",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {

			var lookups []string
			runCalls := 0

			available := make(map[string]string)

			if tt.tool != "" {
				available[tt.tool] = tt.tool
			}

			for _, tool := range tt.additionalTools {
				available[tool] = tool
			}

			mockLookPath := func(name string) (string, error) {
				lookups = append(lookups, name)

				if path, exists := available[name]; exists {
					return path, nil
				}

				return "", errors.New("Executable not found")
			}

			var wantCommand string
			var wantArgs []string
			var wantOptions updateCommandOptions
			var wantLookups []string

			switch tt.goos {

			case "darwin":
				wantCommand = "softwareupdate"
				wantArgs = []string{"--list"}

				wantOptions = updateCommandOptions{
					combinedOutput: true,
				}

			case "windows":
				wantCommand = "powershell.exe"

			case "linux":
				for _, tool := range linuxTools {
					wantLookups = append(wantLookups, tool)

					if tool == tt.tool {
						break
					}
				}

				wantCommand = tt.tool

				switch tt.tool {

				case aptCheck:
					wantOptions = updateCommandOptions{
						combinedOutput: true,
						forceCLocale:   true,
					}

				case "dnf5", "dnf":
					wantOptions = updateCommandOptions{
						forceCLocale: true,
					}

					wantArgs = []string{
						"-q",
						"repoquery",
						"--upgrades",
						"--security",
						"--queryformat",
						`PACKAGE:%{name}.%{arch}\n`,
					}

				case "apt":
					wantOptions = updateCommandOptions{
						forceCLocale: true,
					}

					wantArgs = []string{
						"list",
						"--upgradable",
					}
				}
			}

			mockRun := func(
				ctx context.Context,
				options updateCommandOptions,
				name string,
				args ...string,
			) ([]byte, error) {

				runCalls++

				if name != wantCommand {
					t.Errorf(
						"Expected command: %v, received: %v",
						wantCommand,
						name,
					)
				}

				if options != wantOptions {
					t.Errorf(
						"Expected options: %+v, received: %+v",
						wantOptions,
						options,
					)
				}

				if _, ok := ctx.Deadline(); !ok {
					t.Error("Expected context with a deadline")
				}

				if name == "powershell.exe" {

					if len(args) != 4 ||
						!reflect.DeepEqual(
							args[:3],
							[]string{
								"-NoProfile",
								"-NonInteractive",
								"-Command",
							},
						) ||
						!strings.Contains(args[3], "Microsoft.Update.Session") ||
						!strings.Contains(args[3], "0FA1201D-4330-4FA8-8AE9-B877473B6441") ||
						!strings.Contains(args[3], "$result.Updates.Count") {

						t.Errorf("Unexpected PowerShell arguments: %v", args)
					}

				} else if !reflect.DeepEqual(args, wantArgs) {
					t.Errorf(
						"Expected arguments: %v, received: %v",
						wantArgs,
						args,
					)
				}

				return []byte(tt.output), tt.runErr
			}

			result, err := collectSecurityUpdateInfo(
				tt.goos,
				mockLookPath,
				mockRun,
			)

			// Verify errors
			expectedError := tt.runErr != nil ||
				tt.wantErrorPrefix != ""

			if (err != nil) != expectedError {
				t.Fatalf(
					"Expected error: %v, received: %v",
					expectedError,
					err,
				)
			}

			if tt.runErr != nil &&
				!errors.Is(err, tt.runErr) {

				t.Errorf(
					"Expected original error: %v, received: %v",
					tt.runErr,
					err,
				)
			}

			if tt.wantErrorPrefix != "" &&
				!strings.HasPrefix(err.Error(), tt.wantErrorPrefix) {

				t.Errorf("Unexpected error message: %v", err)
			}

			// Verify returned information
			expected := SecurityUpdateInfo{
				Status:         tt.wantStatus,
				AvailableCount: tt.wantCount,
				Scope:          tt.wantScope,
			}

			if result != expected {
				t.Errorf(
					"Expected updates: %+v, received: %+v",
					expected,
					result,
				)
			}

			// Verify lookup order
			if !reflect.DeepEqual(lookups, wantLookups) {
				t.Errorf(
					"Expected lookups: %v, received: %v",
					wantLookups,
					lookups,
				)
			}

			// Verify number of executed commands
			expectedRunCalls := 0

			if wantCommand != "" {
				expectedRunCalls = 1
			}

			if runCalls != expectedRunCalls {
				t.Errorf(
					"Expected command calls: %v, received: %v",
					expectedRunCalls,
					runCalls,
				)
			}
		})
	}
}

// Helper process for testing real command execution
func TestUpdateCommandHelperProcess(t *testing.T) {
	if os.Getenv("SITE_HEALTH_UPDATE_TEST_HELPER") != "1" {
		return
	}

	fmt.Fprintln(os.Stdout, "stdout:"+os.Getenv("LC_ALL"))
	fmt.Fprintln(os.Stderr, "stderr:example")
}

// Test command execution options
func TestRunUpdateCommand(t *testing.T) {

	executable, err := os.Executable()

	if err != nil {
		t.Fatalf("Cannot find test executable: %v", err)
	}

	t.Setenv("SITE_HEALTH_UPDATE_TEST_HELPER", "1")
	t.Setenv("LC_ALL", "test-locale")

	tests := []struct {
		name       string
		options    updateCommandOptions
		wantLocale string
		wantStderr bool
	}{
		{
			name:       "Standard output only",
			options:    updateCommandOptions{},
			wantLocale: "test-locale",
		},
		{
			name: "Combined output",
			options: updateCommandOptions{
				combinedOutput: true,
			},
			wantLocale: "test-locale",
			wantStderr: true,
		},
		{
			name: "Force C locale",
			options: updateCommandOptions{
				forceCLocale: true,
			},
			wantLocale: "C",
		},
		{
			name: "Combined output and C locale",
			options: updateCommandOptions{
				combinedOutput: true,
				forceCLocale:   true,
			},
			wantLocale: "C",
			wantStderr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {

			ctx, cancel := context.WithTimeout(
				context.Background(), 10*time.Second,
			)
			defer cancel()

			result, err := runUpdateCommand(
				ctx,
				tt.options,
				executable,
				"-test.run=^TestUpdateCommandHelperProcess$",
			)

			if err != nil {
				t.Fatalf("Command execution failed: %v", err)
			}

			output := string(result)

			if !strings.Contains(
				output,
				"stdout:"+tt.wantLocale+"\n",
			) {
				t.Errorf("Unexpected locale output: %q", output)
			}

			hasStderr := strings.Contains(
				output, "stderr:example",
			)

			if hasStderr != tt.wantStderr {
				t.Errorf(
					"Expected stderr: %v, received: %v",
					tt.wantStderr,
					hasStderr,
				)
			}
		})
	}
}
