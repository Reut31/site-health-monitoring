package collectors

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"
)

func TestGetCPUInfo(t *testing.T) {
	result, err := GetCPUInfo()

	if err != nil {
		t.Fatalf("Failed to collect CPU information: %v", err)
	}

	if math.IsNaN(result.UsagePercent) ||
		math.IsInf(result.UsagePercent, 0) ||
		result.UsagePercent < 0 ||
		result.UsagePercent > 100 {

		t.Errorf("Invalid CPU usage: %v", result.UsagePercent)
	}
}

// Unit Tests
func TestValidateCPUUsage(t *testing.T) {
	tests := []struct {
		name    string
		values  []float64
		wantErr bool
	}{
		{"Zero usage", []float64{0}, false},
		{"Normal usage", []float64{50}, false},
		{"Maximum usage", []float64{100}, false},
		{"Negative usage", []float64{-5}, true},
		{"Above maximum", []float64{105}, true},
		{"Empty slice", []float64{}, true},
		{"Multiple values", []float64{20, 30}, true},
		{"NaN", []float64{math.NaN()}, true},
		{"Positive infinity", []float64{math.Inf(1)}, true},
		{"Negative infinity", []float64{math.Inf(-1)}, true},
		{"Nil slice", nil, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := validateCPUUsage(tt.values)

			if (err != nil) != tt.wantErr {
				t.Fatalf(
					"Expected error: %v, received: %v",
					tt.wantErr,
					err,
				)
			}

			if !tt.wantErr {
				if result.UsagePercent != tt.values[0] {
					t.Errorf(
						"Expected usage: %v, received: %v",
						tt.values[0],
						result.UsagePercent,
					)
				}
			}
		})
	}
}
func mockCPUError(context.Context, time.Duration, bool) ([]float64, error) {
	return nil, errors.New("CPU collection failed")
}
func TestCollectCPUInfoError(t *testing.T) {
	_, err := collectCPUInfo(mockCPUError)
	if err == nil {
		t.Fatal("Expected an error, but received nil")
	}
	if "CPU collection failed" != err.Error() {
		t.Error("Unexpected error message")
	}
}
