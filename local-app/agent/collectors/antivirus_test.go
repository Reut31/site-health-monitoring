package collectors

import (
	"context"
	"errors"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// Integration Test
func TestGetAntivirusInfo(t *testing.T) {
	result, err := GetAntivirusInfo()

	if strings.TrimSpace(result.Name) == "" {
		t.Error("Antivirus name cannot be empty")
	}

	switch result.Status {
	case "Enabled",
		"Disabled",
		"PartiallyEnabled",
		"Unknown",
		"Unavailable":

		// Valid status

	default:
		t.Errorf("Invalid antivirus status: %v", result.Status)
	}

	if err != nil {
		if result.Status != "Unavailable" {
			t.Fatalf(
				"Expected Unavailable status on error: %v",
				err,
			)
		}

		if runtime.GOOS == "darwin" {
			t.Fatalf("Antivirus collection failed: %v", err)
		}

		t.Skipf("Antivirus collection unavailable: %v", err)
	}
}

// Table-Driven Unit Tests
func TestCollectAntivirusInfo(t *testing.T) {

	commandError := errors.New("Command execution failed")

	linuxTools := []string{
		"mdatp",
		"clamscan",
		"clamd",
		"clamonacc",
	}

	tests := []struct {
		name            string
		goos            string
		available       []string
		wantLookups     []string
		wantCommand     string
		output          string
		runErr          error
		wantName        string
		wantStatus      string
		wantErr         error
		wantErrorPrefix string
	}{
		// macOS Tests
		{
			name:        "macOS XProtect detected",
			goos:        "darwin",
			wantCommand: "pkgutil",
			output:      "com.apple.pkg.XProtectPayloads\n",
			wantName:    "XProtect",
			wantStatus:  "Unknown",
		},
		{
			name:        "macOS uppercase XProtect",
			goos:        "darwin",
			wantCommand: "pkgutil",
			output:      "COM.APPLE.PKG.XPROTECT",
			wantName:    "XProtect",
			wantStatus:  "Unknown",
		},
		{
			name:        "macOS XProtect not detected",
			goos:        "darwin",
			wantCommand: "pkgutil",
			output:      "com.apple.pkg.OtherPackage\n",
			wantName:    "Unknown",
			wantStatus:  "Unknown",
		},
		{
			name:        "macOS empty output",
			goos:        "darwin",
			wantCommand: "pkgutil",
			output:      "",
			wantName:    "Unknown",
			wantStatus:  "Unknown",
		},
		{
			name:        "macOS command error",
			goos:        "darwin",
			wantCommand: "pkgutil",
			runErr:      commandError,
			wantName:    "Unknown",
			wantStatus:  "Unavailable",
			wantErr:     commandError,
		},

		// Windows Tests
		{
			name:        "Windows Defender enabled",
			goos:        "windows",
			wantCommand: "powershell.exe",
			output:      `{"Name":"Microsoft Defender","Status":"Enabled"}`,
			wantName:    "Microsoft Defender",
			wantStatus:  "Enabled",
		},
		{
			name:        "Windows Defender disabled",
			goos:        "windows",
			wantCommand: "powershell.exe",
			output:      `{"Name":"Microsoft Defender","Status":"Disabled"}`,
			wantName:    "Microsoft Defender",
			wantStatus:  "Disabled",
		},
		{
			name:        "Windows Defender partially enabled",
			goos:        "windows",
			wantCommand: "powershell.exe",
			output:      `{"Name":"Microsoft Defender","Status":"PartiallyEnabled"}`,
			wantName:    "Microsoft Defender",
			wantStatus:  "PartiallyEnabled",
		},
		{
			name:        "Windows unknown antivirus status",
			goos:        "windows",
			wantCommand: "powershell.exe",
			output:      `{"Name":"Third-party Antivirus","Status":"Unknown"}`,
			wantName:    "Third-party Antivirus",
			wantStatus:  "Unknown",
		},
		{
			name:        "Windows multiple antivirus products",
			goos:        "windows",
			wantCommand: "powershell.exe",
			output:      `{"Name":"Antivirus A, Antivirus B","Status":"Unknown"}`,
			wantName:    "Antivirus A, Antivirus B",
			wantStatus:  "Unknown",
		},
		{
			name:        "Windows whitespace removal",
			goos:        "windows",
			wantCommand: "powershell.exe",
			output:      `{"Name":" Microsoft Defender ","Status":" Enabled "}`,
			wantName:    "Microsoft Defender",
			wantStatus:  "Enabled",
		},
		{
			name:            "Windows invalid JSON",
			goos:            "windows",
			wantCommand:     "powershell.exe",
			output:          `invalid JSON`,
			wantName:        "Unknown",
			wantStatus:      "Unavailable",
			wantErrorPrefix: "Windows antivirus parsing:",
		},
		{
			name:            "Windows invalid JSON type",
			goos:            "windows",
			wantCommand:     "powershell.exe",
			output:          `123`,
			wantName:        "Unknown",
			wantStatus:      "Unavailable",
			wantErrorPrefix: "Windows antivirus parsing:",
		},
		{
			name:            "Windows null result",
			goos:            "windows",
			wantCommand:     "powershell.exe",
			output:          `null`,
			wantName:        "Unknown",
			wantStatus:      "Unavailable",
			wantErrorPrefix: "Windows antivirus parsing:",
		},
		{
			name:            "Windows missing antivirus name",
			goos:            "windows",
			wantCommand:     "powershell.exe",
			output:          `{"Status":"Enabled"}`,
			wantName:        "Unknown",
			wantStatus:      "Unavailable",
			wantErrorPrefix: "Windows antivirus parsing:",
		},
		{
			name:            "Windows missing antivirus status",
			goos:            "windows",
			wantCommand:     "powershell.exe",
			output:          `{"Name":"Microsoft Defender"}`,
			wantName:        "Unknown",
			wantStatus:      "Unavailable",
			wantErrorPrefix: "Windows antivirus parsing:",
		},
		{
			name:            "Windows invalid antivirus status",
			goos:            "windows",
			wantCommand:     "powershell.exe",
			output:          `{"Name":"Microsoft Defender","Status":"Invalid"}`,
			wantName:        "Unknown",
			wantStatus:      "Unavailable",
			wantErrorPrefix: "Windows antivirus parsing:",
		},
		{
			name:            "Windows command error",
			goos:            "windows",
			wantCommand:     "powershell.exe",
			runErr:          commandError,
			wantName:        "Unknown",
			wantStatus:      "Unavailable",
			wantErr:         commandError,
			wantErrorPrefix: "Windows antivirus collection:",
		},

		// Linux Tests
		{
			name:        "Linux Defender enabled",
			goos:        "linux",
			available:   linuxTools,
			wantLookups: []string{"mdatp"},
			wantCommand: "/mock/mdatp",
			output:      " True\n",
			wantName:    "Microsoft Defender for Endpoint",
			wantStatus:  "Enabled",
		},
		{
			name:        "Linux Defender partially enabled",
			goos:        "linux",
			available:   []string{"mdatp"},
			wantLookups: []string{"mdatp"},
			wantCommand: "/mock/mdatp",
			output:      "false\n",
			wantName:    "Microsoft Defender for Endpoint",
			wantStatus:  "PartiallyEnabled",
		},
		{
			name:        "Linux Defender unknown output",
			goos:        "linux",
			available:   []string{"mdatp"},
			wantLookups: []string{"mdatp"},
			wantCommand: "/mock/mdatp",
			output:      "Unexpected output",
			wantName:    "Microsoft Defender for Endpoint",
			wantStatus:  "Unknown",
		},
		{
			name:        "Linux Defender empty output",
			goos:        "linux",
			available:   []string{"mdatp"},
			wantLookups: []string{"mdatp"},
			wantCommand: "/mock/mdatp",
			output:      "",
			wantName:    "Microsoft Defender for Endpoint",
			wantStatus:  "Unknown",
		},
		{
			name:        "Linux Defender command error",
			goos:        "linux",
			available:   linuxTools,
			wantLookups: []string{"mdatp"},
			wantCommand: "/mock/mdatp",
			runErr:      commandError,
			wantName:    "Microsoft Defender for Endpoint",
			wantStatus:  "Unavailable",
			wantErr:     commandError,
		},
		{
			name:        "Linux clamscan detected",
			goos:        "linux",
			available:   []string{"clamscan", "clamd", "clamonacc"},
			wantLookups: []string{"mdatp", "clamscan"},
			wantName:    "ClamAV",
			wantStatus:  "Unknown",
		},
		{
			name:        "Linux clamd detected",
			goos:        "linux",
			available:   []string{"clamd"},
			wantLookups: []string{"mdatp", "clamscan", "clamd"},
			wantName:    "ClamAV",
			wantStatus:  "Unknown",
		},
		{
			name:        "Linux clamonacc detected",
			goos:        "linux",
			available:   []string{"clamonacc"},
			wantLookups: linuxTools,
			wantName:    "ClamAV",
			wantStatus:  "Unknown",
		},
		{
			name:        "Linux no supported antivirus",
			goos:        "linux",
			wantLookups: linuxTools,
			wantName:    "Unknown",
			wantStatus:  "Unavailable",
		},

		// Unsupported OS
		{
			name:       "Unsupported operating system",
			goos:       "unsupported",
			wantName:   "Unknown",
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

				runCalls++

				if name != tt.wantCommand {
					t.Errorf(
						"Expected command: %v, received: %v",
						tt.wantCommand,
						name,
					)
				}

				if _, ok := ctx.Deadline(); !ok {
					t.Error("Expected context with a deadline")
				}

				switch name {

				case "pkgutil":
					expectedArgs := []string{"--pkgs"}

					if !reflect.DeepEqual(args, expectedArgs) {
						t.Errorf("Unexpected pkgutil arguments: %v", args)
					}

				case "powershell.exe":
					if len(args) != 4 ||
						!reflect.DeepEqual(
							args[:3],
							[]string{
								"-NoProfile",
								"-NonInteractive",
								"-Command",
							},
						) ||
						!strings.Contains(args[3], "Get-MpComputerStatus") ||
						!strings.Contains(args[3], "AntivirusProduct") ||
						!strings.Contains(args[3], "ConvertTo-Json") {

						t.Errorf("Unexpected PowerShell arguments: %v", args)
					}

				case "/mock/mdatp":
					expectedArgs := []string{
						"health",
						"--field",
						"real_time_protection_enabled",
					}

					if !reflect.DeepEqual(args, expectedArgs) {
						t.Errorf("Unexpected Defender arguments: %v", args)
					}
				}

				return []byte(tt.output), tt.runErr
			}

			result, err := collectAntivirusInfo(
				tt.goos,
				mockLookPath,
				mockRun,
			)

			// Verify error status
			expectedError := tt.wantErr != nil ||
				tt.wantErrorPrefix != ""

			if (err != nil) != expectedError {
				t.Fatalf(
					"Expected error: %v, received: %v",
					expectedError,
					err,
				)
			}

			// Verify original error
			if tt.wantErr != nil &&
				!errors.Is(err, tt.wantErr) {

				t.Errorf(
					"Expected error: %v, received: %v",
					tt.wantErr,
					err,
				)
			}

			// Verify error message
			if tt.wantErrorPrefix != "" &&
				!strings.HasPrefix(err.Error(), tt.wantErrorPrefix) {

				t.Errorf("Unexpected error message: %v", err)
			}

			// Verify antivirus information
			expected := AntivirusInfo{
				Name:   tt.wantName,
				Status: tt.wantStatus,
			}

			if result != expected {
				t.Errorf(
					"Expected antivirus: %+v, received: %+v",
					expected,
					result,
				)
			}

			// Verify executable lookup order
			if !reflect.DeepEqual(lookups, tt.wantLookups) {
				t.Errorf(
					"Expected lookups: %v, received: %v",
					tt.wantLookups,
					lookups,
				)
			}

			// Verify number of command executions
			expectedRunCalls := 0

			if tt.wantCommand != "" {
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
