package collectors

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
)

// Integration Test
func TestGetInstalledApplications(t *testing.T) {
	result, err := GetInstalledApplications()

	if err != nil {
		t.Fatalf("Failed to collect installed applications: %v", err)
	}

	if result == nil {
		t.Fatal("Expected a non-nil applications slice")
	}

	seen := make(map[string]bool)

	for i, application := range result {

		if strings.TrimSpace(application.Name) == "" {
			t.Error("Application name cannot be empty")
		}

		if application.Name != strings.TrimSpace(application.Name) {
			t.Errorf("Unexpected whitespace: %v", application.Name)
		}

		if seen[application.Name] {
			t.Errorf("Duplicate application: %v", application.Name)
		}

		seen[application.Name] = true

		if i > 0 && result[i-1].Name > application.Name {
			t.Error("Applications are not sorted correctly")
		}
	}
}

// Table-Driven Normalization Tests
func TestNormalizeInstalledApplications(t *testing.T) {
	tests := []struct {
		name     string
		input    []string
		expected []InstalledApplication
	}{
		{
			name:  "Normal application",
			input: []string{"Chrome"},
			expected: []InstalledApplication{
				{Name: "Chrome"},
			},
		},
		{
			name:  "Whitespace removal",
			input: []string{" Chrome "},
			expected: []InstalledApplication{
				{Name: "Chrome"},
			},
		},
		{
			name:  "Duplicate applications",
			input: []string{"Chrome", "Chrome"},
			expected: []InstalledApplication{
				{Name: "Chrome"},
			},
		},
		{
			name:  "Duplicates after trimming",
			input: []string{"Chrome", " Chrome "},
			expected: []InstalledApplication{
				{Name: "Chrome"},
			},
		},
		{
			name:     "Empty names",
			input:    []string{"", "   ", "\t"},
			expected: []InstalledApplication{},
		},
		{
			name:  "Sorting applications",
			input: []string{"Safari", "Chrome", "Firefox"},
			expected: []InstalledApplication{
				{Name: "Chrome"},
				{Name: "Firefox"},
				{Name: "Safari"},
			},
		},
		{
			name:  "Case sensitive names",
			input: []string{"chrome", "Chrome"},
			expected: []InstalledApplication{
				{Name: "Chrome"},
				{Name: "chrome"},
			},
		},
		{
			name:     "Empty slice",
			input:    []string{},
			expected: []InstalledApplication{},
		},
		{
			name:     "Nil slice",
			input:    nil,
			expected: []InstalledApplication{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {

			result := normalizeInstalledApplications(tt.input)

			if !reflect.DeepEqual(result, tt.expected) {
				t.Errorf(
					"Expected: %+v, received: %+v",
					tt.expected,
					result,
				)
			}
		})
	}
}

// Table-Driven Collection Tests
func TestCollectInstalledApplications(t *testing.T) {

	readError := errors.New("Directory read failed")
	commandError := errors.New("Command execution failed")

	dpkgPaths := map[string]string{
		"dpkg-query": "/mock/dpkg-query",
	}

	rpmPaths := map[string]string{
		"rpm": "/mock/rpm",
	}

	tests := []struct {
		name            string
		goos            string
		macFS           fstest.MapFS
		readErr         error
		availablePaths  map[string]string
		output          string
		runErr          error
		wantReadDir     bool
		wantLookups     []string
		wantCommand     string
		expected        []InstalledApplication
		wantErr         error
		wantErrorPrefix string
	}{
		// macOS Tests
		{
			name: "macOS successful collection",
			goos: "darwin",
			macFS: fstest.MapFS{
				"Safari.app": {
					Mode: fs.ModeDir,
				},
				"Chrome.app": {
					Mode: fs.ModeDir,
				},
				"Documents": {
					Mode: fs.ModeDir,
				},
				"notes.txt": {
					Data: []byte("example"),
				},
				"fake.app": {
					Data: []byte("not a directory"),
				},
			},
			wantReadDir: true,
			expected: []InstalledApplication{
				{Name: "Chrome.app"},
				{Name: "Safari.app"},
			},
		},
		{
			name:        "macOS empty directory",
			goos:        "darwin",
			macFS:       fstest.MapFS{},
			wantReadDir: true,
			expected:    []InstalledApplication{},
		},
		{
			name:        "macOS read error",
			goos:        "darwin",
			readErr:     readError,
			wantReadDir: true,
			wantErr:     readError,
		},

		// Windows Tests
		{
			name:        "Windows successful collection",
			goos:        "windows",
			output:      `["Firefox"," Chrome ","Chrome",""]`,
			wantCommand: "powershell.exe",
			expected: []InstalledApplication{
				{Name: "Chrome"},
				{Name: "Firefox"},
			},
		},
		{
			name:        "Windows empty array",
			goos:        "windows",
			output:      `[]`,
			wantCommand: "powershell.exe",
			expected:    []InstalledApplication{},
		},
		{
			name:        "Windows null result",
			goos:        "windows",
			output:      `null`,
			wantCommand: "powershell.exe",
			expected:    []InstalledApplication{},
		},
		{
			name:            "Windows invalid JSON",
			goos:            "windows",
			output:          `invalid JSON`,
			wantCommand:     "powershell.exe",
			wantErrorPrefix: "Windows application parsing:",
		},
		{
			name:            "Windows invalid JSON type",
			goos:            "windows",
			output:          `123`,
			wantCommand:     "powershell.exe",
			wantErrorPrefix: "Windows application parsing:",
		},
		{
			name:            "Windows command error",
			goos:            "windows",
			runErr:          commandError,
			wantCommand:     "powershell.exe",
			wantErr:         commandError,
			wantErrorPrefix: "Windows application collection:",
		},

		// Linux dpkg Tests
		{
			name:           "Linux dpkg successful collection",
			goos:           "linux",
			availablePaths: dpkgPaths,
			output: "installed\tcurl\n" +
				"installed\tbash\n" +
				"config-files\told-package\n" +
				"not-installed\tother-package\n" +
				"installed\tcurl\n" +
				"invalid line\n",
			wantLookups: []string{"dpkg-query"},
			wantCommand: "/mock/dpkg-query",
			expected: []InstalledApplication{
				{Name: "bash"},
				{Name: "curl"},
			},
		},
		{
			name:           "Linux dpkg empty output",
			goos:           "linux",
			availablePaths: dpkgPaths,
			output:         "",
			wantLookups:    []string{"dpkg-query"},
			wantCommand:    "/mock/dpkg-query",
			expected:       []InstalledApplication{},
		},
		{
			name:            "Linux dpkg command error",
			goos:            "linux",
			availablePaths:  dpkgPaths,
			runErr:          commandError,
			wantLookups:     []string{"dpkg-query"},
			wantCommand:     "/mock/dpkg-query",
			wantErr:         commandError,
			wantErrorPrefix: "dpkg-query:",
		},

		// Linux rpm Tests
		{
			name:           "Linux rpm successful collection",
			goos:           "linux",
			availablePaths: rpmPaths,
			output:         "curl\nbash\ncurl\n  git  \n",
			wantLookups:    []string{"dpkg-query", "rpm"},
			wantCommand:    "/mock/rpm",
			expected: []InstalledApplication{
				{Name: "bash"},
				{Name: "curl"},
				{Name: "git"},
			},
		},
		{
			name:           "Linux rpm empty output",
			goos:           "linux",
			availablePaths: rpmPaths,
			output:         "",
			wantLookups:    []string{"dpkg-query", "rpm"},
			wantCommand:    "/mock/rpm",
			expected:       []InstalledApplication{},
		},
		{
			name:            "Linux rpm command error",
			goos:            "linux",
			availablePaths:  rpmPaths,
			runErr:          commandError,
			wantLookups:     []string{"dpkg-query", "rpm"},
			wantCommand:     "/mock/rpm",
			wantErr:         commandError,
			wantErrorPrefix: "rpm:",
		},
		{
			name:            "Linux no supported package manager",
			goos:            "linux",
			wantLookups:     []string{"dpkg-query", "rpm"},
			wantErrorPrefix: "no supported Linux package manager found",
		},

		// Unsupported OS
		{
			name:            "Unsupported operating system",
			goos:            "unsupported",
			wantErrorPrefix: "installed application collection unsupported on unsupported",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {

			readDirCalls := 0
			runCalls := 0
			var lookups []string

			// Mock directory reading
			mockReadDir := func(
				path string,
			) ([]os.DirEntry, error) {

				readDirCalls++

				if path != "/Applications" {
					t.Errorf(
						"Unexpected directory: %v",
						path,
					)
				}

				if tt.readErr != nil {
					return nil, tt.readErr
				}

				return fs.ReadDir(tt.macFS, ".")
			}

			// Mock executable lookup
			mockLookPath := func(
				name string,
			) (string, error) {

				lookups = append(lookups, name)

				if path, exists := tt.availablePaths[name]; exists {
					return path, nil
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
						!strings.Contains(args[3], "ConvertTo-Json") {

						t.Errorf("Unexpected PowerShell arguments: %v", args)
					}

				case "/mock/dpkg-query":
					expectedArgs := []string{
						"-W",
						`-f=${db:Status-Status}\t${binary:Package}\n`,
					}

					if !reflect.DeepEqual(args, expectedArgs) {
						t.Errorf("Unexpected dpkg arguments: %v", args)
					}

				case "/mock/rpm":
					expectedArgs := []string{
						"-qa",
						"--queryformat",
						`%{NAME}\n`,
					}

					if !reflect.DeepEqual(args, expectedArgs) {
						t.Errorf("Unexpected rpm arguments: %v", args)
					}
				}

				return []byte(tt.output), tt.runErr
			}

			result, err := collectInstalledApplications(
				tt.goos,
				mockReadDir,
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

			// Verify directory reading
			expectedReadCalls := 0

			if tt.wantReadDir {
				expectedReadCalls = 1
			}

			if readDirCalls != expectedReadCalls {
				t.Errorf(
					"Expected directory reads: %v, received: %v",
					expectedReadCalls,
					readDirCalls,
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

			// Verify command execution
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

			// Verify returned applications
			if !reflect.DeepEqual(result, tt.expected) {
				t.Errorf(
					"Expected applications: %+v, received: %+v",
					tt.expected,
					result,
				)
			}
		})
	}
}
