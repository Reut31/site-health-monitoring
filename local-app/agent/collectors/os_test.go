package collectors

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"
)

// Integration Test
func TestGetOSInfo(t *testing.T) {
	result, err := GetOSInfo()

	if err != nil {
		t.Fatalf("Failed to collect OS information: %v", err)
	}

	if result.OS != runtime.GOOS {
		t.Errorf(
			"Expected OS: %v, received: %v",
			runtime.GOOS,
			result.OS,
		)
	}

	if result.Architecture != runtime.GOARCH {
		t.Errorf(
			"Expected architecture: %v, received: %v",
			runtime.GOARCH,
			result.Architecture,
		)
	}

	if strings.TrimSpace(result.Version) == "" {
		t.Error("OS version cannot be empty")
	}
}

// Mock Functions
func mockOSSuccess(context.Context) (string, string, string, error) {
	return "TestOS", "TestFamily", "1.0.0", nil
}

func mockOSEmptyVersion(context.Context) (string, string, string, error) {
	return "TestOS", "TestFamily", "", nil
}

func mockOSWhitespaceVersion(context.Context) (string, string, string, error) {
	return "TestOS", "TestFamily", "   ", nil
}

func mockOSVersionWithSpaces(context.Context) (string, string, string, error) {
	return "TestOS", "TestFamily", "  1.0.0  ", nil
}

func mockOSError(context.Context) (string, string, string, error) {
	return "", "", "", errors.New("OS collection failed")
}

// Table-Driven Unit Tests
func TestCollectOSInfo(t *testing.T) {
	tests := []struct {
		name           string
		collect        func(context.Context) (string, string, string, error)
		wantVersion    string
		wantErr        bool
		wantErrMessage string
	}{
		{
			"Successful collection",
			mockOSSuccess,
			"1.0.0",
			false,
			"",
		},
		{
			"Empty version",
			mockOSEmptyVersion,
			"Unknown",
			false,
			"",
		},
		{
			"Whitespace version",
			mockOSWhitespaceVersion,
			"Unknown",
			false,
			"",
		},
		{
			"Version with spaces",
			mockOSVersionWithSpaces,
			"1.0.0",
			false,
			"",
		},
		{
			"Collection error",
			mockOSError,
			"Unknown",
			true,
			"OS collection failed",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := collectOSInfo(tt.collect)

			if (err != nil) != tt.wantErr {
				t.Fatalf(
					"Expected error: %v, received: %v",
					tt.wantErr,
					err,
				)
			}

			if err != nil {
				if err.Error() != tt.wantErrMessage {
					t.Errorf(
						"Expected error message: %v, received: %v",
						tt.wantErrMessage,
						err.Error(),
					)
				}
			}

			expected := OSInfo{
				OS:           runtime.GOOS,
				Architecture: runtime.GOARCH,
				Version:      tt.wantVersion,
			}

			if result != expected {
				t.Errorf(
					"Expected OS information: %+v, received: %+v",
					expected,
					result,
				)
			}
		})
	}
}
