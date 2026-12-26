package collectors

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/shirou/gopsutil/v4/host"
)

// Integration Test
func TestGetLoggedInUsers(t *testing.T) {
	result, err := GetLoggedInUsers()

	if err != nil {
		t.Fatalf("Failed to collect logged-in users: %v", err)
	}

	if result == nil {
		t.Fatal("Expected a non-nil users slice")
	}

	seen := make(map[LoggedInUser]bool)

	for _, user := range result {
		if strings.TrimSpace(user.Username) == "" {
			t.Error("Username cannot be empty")
		}

		if user.Username != strings.TrimSpace(user.Username) ||
			user.Terminal != strings.TrimSpace(user.Terminal) ||
			user.Host != strings.TrimSpace(user.Host) {

			t.Errorf("Unexpected whitespace: %+v", user)
		}

		if seen[user] {
			t.Errorf("Duplicate user: %+v", user)
		}

		seen[user] = true
	}
}

// Table-Driven Unit Tests - Normalization
func TestNormalizeLoggedInUsers(t *testing.T) {
	tests := []struct {
		name     string
		input    []host.UserStat
		expected []LoggedInUser
	}{
		{
			name: "Normal user",
			input: []host.UserStat{
				{User: "alice", Terminal: "console", Host: "localhost"},
			},
			expected: []LoggedInUser{
				{Username: "alice", Terminal: "console", Host: "localhost"},
			},
		},
		{
			name: "Whitespace removal",
			input: []host.UserStat{
				{User: " alice ", Terminal: " console ", Host: " localhost "},
			},
			expected: []LoggedInUser{
				{Username: "alice", Terminal: "console", Host: "localhost"},
			},
		},
		{
			name: "Empty username",
			input: []host.UserStat{
				{User: "", Terminal: "console"},
			},
			expected: []LoggedInUser{},
		},
		{
			name: "Whitespace username",
			input: []host.UserStat{
				{User: "   ", Terminal: "console"},
			},
			expected: []LoggedInUser{},
		},
		{
			name: "Duplicate users",
			input: []host.UserStat{
				{User: "alice", Terminal: "console"},
				{User: "alice", Terminal: "console"},
			},
			expected: []LoggedInUser{
				{Username: "alice", Terminal: "console"},
			},
		},
		{
			name: "Duplicates after trimming",
			input: []host.UserStat{
				{User: "alice", Terminal: "console"},
				{User: " alice ", Terminal: " console "},
			},
			expected: []LoggedInUser{
				{Username: "alice", Terminal: "console"},
			},
		},
		{
			name: "Same username different terminals",
			input: []host.UserStat{
				{User: "alice", Terminal: "console"},
				{User: "alice", Terminal: "tty1"},
			},
			expected: []LoggedInUser{
				{Username: "alice", Terminal: "console"},
				{Username: "alice", Terminal: "tty1"},
			},
		},
		{
			name: "Same username different hosts",
			input: []host.UserStat{
				{User: "alice", Terminal: "tty1", Host: "host1"},
				{User: "alice", Terminal: "tty1", Host: "host2"},
			},
			expected: []LoggedInUser{
				{Username: "alice", Terminal: "tty1", Host: "host1"},
				{Username: "alice", Terminal: "tty1", Host: "host2"},
			},
		},
		{
			name: "Multiple users",
			input: []host.UserStat{
				{User: "alice"},
				{User: "bob"},
			},
			expected: []LoggedInUser{
				{Username: "alice"},
				{Username: "bob"},
			},
		},
		{
			name:     "Empty slice",
			input:    []host.UserStat{},
			expected: []LoggedInUser{},
		},
		{
			name:     "Nil slice",
			input:    nil,
			expected: []LoggedInUser{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := normalizeLoggedInUsers(tt.input)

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

// Table-Driven Unit Tests - Collection
func TestCollectLoggedInUsers(t *testing.T) {
	collectionError := errors.New("User collection failed")
	fallbackError := errors.New("Windows fallback failed")

	tests := []struct {
		name         string
		goos         string
		input        []host.UserStat
		collectErr   error
		fallbackErr  error
		wantFallback bool
		expected     []LoggedInUser
		wantErr      error
	}{
		{
			name: "Successful collection",
			goos: "darwin",
			input: []host.UserStat{
				{User: " alice ", Terminal: "console"},
			},
			expected: []LoggedInUser{
				{Username: "alice", Terminal: "console"},
			},
		},
		{
			name:     "Empty collection",
			goos:     "linux",
			expected: []LoggedInUser{},
		},
		{
			name:       "Linux collection error",
			goos:       "linux",
			collectErr: collectionError,
			wantErr:    collectionError,
		},
		{
			name:       "Mac collection error",
			goos:       "darwin",
			collectErr: collectionError,
			wantErr:    collectionError,
		},
		{
			name: "Windows successful collection",
			goos: "windows",
			input: []host.UserStat{
				{User: "alice", Terminal: "console"},
			},
			expected: []LoggedInUser{
				{Username: "alice", Terminal: "console"},
			},
		},
		{
			name:         "Windows fallback success",
			goos:         "windows",
			collectErr:   collectionError,
			wantFallback: true,
			expected: []LoggedInUser{
				{Username: "windows-user", Terminal: "console"},
			},
		},
		{
			name:         "Windows fallback error",
			goos:         "windows",
			collectErr:   collectionError,
			fallbackErr:  fallbackError,
			wantFallback: true,
			wantErr:      fallbackError,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fallbackCalled := false

			mockCollect := func(
				context.Context,
			) ([]host.UserStat, error) {
				return tt.input, tt.collectErr
			}

			mockFallback := func(
				context.Context,
			) ([]LoggedInUser, error) {

				fallbackCalled = true

				if tt.fallbackErr != nil {
					return nil, tt.fallbackErr
				}

				return []LoggedInUser{
					{
						Username: "windows-user",
						Terminal: "console",
					},
				}, nil
			}

			result, err := collectLoggedInUsers(
				tt.goos,
				mockCollect,
				mockFallback,
			)

			if !errors.Is(err, tt.wantErr) {
				t.Errorf(
					"Expected error: %v, received: %v",
					tt.wantErr,
					err,
				)
			}

			if fallbackCalled != tt.wantFallback {
				t.Errorf(
					"Expected fallback call: %v, received: %v",
					tt.wantFallback,
					fallbackCalled,
				)
			}

			if !reflect.DeepEqual(result, tt.expected) {
				t.Errorf(
					"Expected users: %+v, received: %+v",
					tt.expected,
					result,
				)
			}
		})
	}
}

// Table-Driven Unit Tests - Windows Output
func TestCollectWindowsLoggedInUsers(t *testing.T) {
	commandError := errors.New("PowerShell failed")

	tests := []struct {
		name           string
		output         string
		runErr         error
		expected       []LoggedInUser
		wantErr        bool
		wantErrMessage string
	}{
		{
			name:   "Valid username",
			output: `"alice"`,
			expected: []LoggedInUser{
				{Username: "alice", Terminal: "console"},
			},
		},
		{
			name:   "Domain username",
			output: `"DOMAIN\\alice"`,
			expected: []LoggedInUser{
				{Username: `DOMAIN\alice`, Terminal: "console"},
			},
		},
		{
			name:   "Username with spaces",
			output: `" alice "`,
			expected: []LoggedInUser{
				{Username: "alice", Terminal: "console"},
			},
		},
		{
			name:     "Empty username",
			output:   `""`,
			expected: []LoggedInUser{},
		},
		{
			name:     "Whitespace username",
			output:   `"   "`,
			expected: []LoggedInUser{},
		},
		{
			name:     "Null username",
			output:   `null`,
			expected: []LoggedInUser{},
		},
		{
			name:           "Invalid JSON",
			output:         `invalid JSON`,
			wantErr:        true,
			wantErrMessage: "Windows user parsing:",
		},
		{
			name:           "Invalid JSON type",
			output:         `123`,
			wantErr:        true,
			wantErrMessage: "Windows user parsing:",
		},
		{
			name:           "PowerShell error",
			runErr:         commandError,
			wantErr:        true,
			wantErrMessage: "Windows user collection:",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockRun := func() ([]byte, error) {
				return []byte(tt.output), tt.runErr
			}

			result, err := collectWindowsLoggedInUsers(mockRun)

			if (err != nil) != tt.wantErr {
				t.Fatalf(
					"Expected error: %v, received: %v",
					tt.wantErr,
					err,
				)
			}

			if err != nil {
				if !strings.HasPrefix(
					err.Error(),
					tt.wantErrMessage,
				) {
					t.Errorf("Unexpected error: %v", err)
				}
			}

			if tt.runErr != nil && !errors.Is(err, tt.runErr) {
				t.Errorf("Expected wrapped error: %v", tt.runErr)
			}

			if !reflect.DeepEqual(result, tt.expected) {
				t.Errorf(
					"Expected users: %+v, received: %+v",
					tt.expected,
					result,
				)
			}
		})
	}
}
