package collectors

import (
	"context"
	"errors"
	"math"
	"testing"

	"github.com/shirou/gopsutil/v4/mem"
)

// Integration Test
func TestGetMemoryInfo(t *testing.T) {
	result, err := GetMemoryInfo()

	if err != nil {
		t.Fatalf("Failed to collect memory information: %v", err)
	}

	if result.Total == 0 {
		t.Error("Total memory cannot be zero")
	}

	if result.Used > result.Total {
		t.Error("Used memory exceeds total memory")
	}

	if math.IsNaN(result.UsedPercent) ||
		math.IsInf(result.UsedPercent, 0) ||
		result.UsedPercent < 0 ||
		result.UsedPercent > 100 {

		t.Errorf("Invalid memory usage: %v", result.UsedPercent)
	}
}

// Table-Driven Unit Tests
func TestValidateMemoryInfo(t *testing.T) {
	tests := []struct {
		name    string
		vm      *mem.VirtualMemoryStat
		wantErr bool
	}{
		{
			"Normal memory",
			&mem.VirtualMemoryStat{
				Total: 1000, Used: 500, UsedPercent: 50,
			},
			false,
		},
		{
			"Zero usage",
			&mem.VirtualMemoryStat{
				Total: 1000, Used: 0, UsedPercent: 0,
			},
			false,
		},
		{
			"Maximum usage",
			&mem.VirtualMemoryStat{
				Total: 1000, Used: 1000, UsedPercent: 100,
			},
			false,
		},
		{
			"Zero total",
			&mem.VirtualMemoryStat{
				Total: 0, Used: 0, UsedPercent: 0,
			},
			true,
		},
		{
			"Excessive usage",
			&mem.VirtualMemoryStat{
				Total: 1000, Used: 1500, UsedPercent: 50,
			},
			true,
		},
		{
			"Negative percentage",
			&mem.VirtualMemoryStat{
				Total: 1000, Used: 500, UsedPercent: -5,
			},
			true,
		},
		{
			"Above maximum",
			&mem.VirtualMemoryStat{
				Total: 1000, Used: 500, UsedPercent: 120,
			},
			true,
		},
		{
			"NaN",
			&mem.VirtualMemoryStat{
				Total: 1000, Used: 500, UsedPercent: math.NaN(),
			},
			true,
		},
		{
			"Positive infinity",
			&mem.VirtualMemoryStat{
				Total: 1000, Used: 500, UsedPercent: math.Inf(1),
			},
			true,
		},
		{
			"Negative infinity",
			&mem.VirtualMemoryStat{
				Total: 1000, Used: 500, UsedPercent: math.Inf(-1),
			},
			true,
		},
		{
			"Nil pointer",
			nil,
			true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := validateMemoryInfo(tt.vm)

			if (err != nil) != tt.wantErr {
				t.Fatalf(
					"Expected error: %v, received: %v",
					tt.wantErr,
					err,
				)
			}

			if tt.wantErr {
				if result != (MemoryInfo{}) {
					t.Errorf("Expected empty MemoryInfo, got: %+v", result)
				}
				return
			}

			if result.Total != tt.vm.Total {
				t.Errorf(
					"Expected total: %v, received: %v",
					tt.vm.Total,
					result.Total,
				)
			}

			if result.Used != tt.vm.Used {
				t.Errorf(
					"Expected used: %v, received: %v",
					tt.vm.Used,
					result.Used,
				)
			}

			if result.UsedPercent != tt.vm.UsedPercent {
				t.Errorf(
					"Expected usage: %v, received: %v",
					tt.vm.UsedPercent,
					result.UsedPercent,
				)
			}
		})
	}
}

// Mock Functions
func mockMemoryError(context.Context) (*mem.VirtualMemoryStat, error) {
	return nil, errors.New("Memory collection failed")
}

func mockMemorySuccess(context.Context) (*mem.VirtualMemoryStat, error) {
	return &mem.VirtualMemoryStat{
		Total:       1000,
		Used:        500,
		UsedPercent: 50,
	}, nil
}

// Unit Test - Collection Error
func TestCollectMemoryInfoError(t *testing.T) {
	result, err := collectMemoryInfo(mockMemoryError)

	if err == nil {
		t.Fatal("Expected an error, but received nil")
	}

	if err.Error() != "Memory collection failed" {
		t.Errorf("Unexpected error message: %v", err)
	}

	if result != (MemoryInfo{}) {
		t.Errorf("Expected empty MemoryInfo, got: %+v", result)
	}
}

// Unit Test - Successful Collection
func TestCollectMemoryInfoSuccess(t *testing.T) {
	result, err := collectMemoryInfo(mockMemorySuccess)

	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	expected := MemoryInfo{
		Total:       1000,
		Used:        500,
		UsedPercent: 50,
	}

	if result != expected {
		t.Errorf(
			"Expected memory information: %+v, received: %+v",
			expected,
			result,
		)
	}
}
