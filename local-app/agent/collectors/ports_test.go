package collectors

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"github.com/shirou/gopsutil/v4/net"
)

// Integration Test
func TestGetOpenPorts(t *testing.T) {
	result, err := GetOpenPorts()

	if err != nil {
		t.Fatalf("Failed to collect open ports: %v", err)
	}

	if result == nil {
		t.Fatal("Expected a non-nil ports slice")
	}

	seen := make(map[OpenPort]bool)

	for _, port := range result {
		if port.Port == 0 || port.Port > 65535 {
			t.Errorf("Invalid port number: %v", port.Port)
		}

		if port.Protocol != "TCP" && port.Protocol != "UDP" {
			t.Errorf("Invalid protocol: %v", port.Protocol)
		}

		if port.Family != "IPv4" && port.Family != "IPv6" {
			t.Errorf("Invalid IP family: %v", port.Family)
		}

		if port.Ip != strings.TrimSpace(port.Ip) {
			t.Errorf("Unexpected whitespace: %v", port.Ip)
		}

		if seen[port] {
			t.Errorf("Duplicate port: %+v", port)
		}

		seen[port] = true
	}
}

// Test Helper
func testPortConnection(
	socketType uint32,
	family uint32,
	port uint32,
	ip string,
	pid int32,
	status string,
) net.ConnectionStat {

	return net.ConnectionStat{
		Type:   socketType,
		Family: family,
		Laddr: net.Addr{
			Port: port,
			IP:   ip,
		},
		Pid:    pid,
		Status: status,
	}
}

// Table-Driven Unit Tests
func TestNormalizeOpenPorts(t *testing.T) {
	tests := []struct {
		name     string
		input    []net.ConnectionStat
		expected []OpenPort
	}{
		{
			name: "TCP listening IPv4",
			input: []net.ConnectionStat{
				testPortConnection(
					syscall.SOCK_STREAM,
					syscall.AF_INET,
					80, "127.0.0.1", 100, "LISTEN",
				),
			},
			expected: []OpenPort{
				{
					Port: 80, Ip: "127.0.0.1", PID: 100,
					Protocol: "TCP", Family: "IPv4",
				},
			},
		},
		{
			name: "TCP listening IPv6",
			input: []net.ConnectionStat{
				testPortConnection(
					syscall.SOCK_STREAM,
					syscall.AF_INET6,
					443, "::1", 200, "LISTEN",
				),
			},
			expected: []OpenPort{
				{
					Port: 443, Ip: "::1", PID: 200,
					Protocol: "TCP", Family: "IPv6",
				},
			},
		},
		{
			name: "UDP IPv4",
			input: []net.ConnectionStat{
				testPortConnection(
					syscall.SOCK_DGRAM,
					syscall.AF_INET,
					53, "0.0.0.0", 300, "",
				),
			},
			expected: []OpenPort{
				{
					Port: 53, Ip: "0.0.0.0", PID: 300,
					Protocol: "UDP", Family: "IPv4",
				},
			},
		},
		{
			name: "UDP IPv6",
			input: []net.ConnectionStat{
				testPortConnection(
					syscall.SOCK_DGRAM,
					syscall.AF_INET6,
					53, "::", 300, "",
				),
			},
			expected: []OpenPort{
				{
					Port: 53, Ip: "::", PID: 300,
					Protocol: "UDP", Family: "IPv6",
				},
			},
		},
		{
			name: "TCP established connection",
			input: []net.ConnectionStat{
				testPortConnection(
					syscall.SOCK_STREAM,
					syscall.AF_INET,
					8080, "127.0.0.1", 100, "ESTABLISHED",
				),
			},
			expected: []OpenPort{},
		},
		{
			name: "TCP closed connection",
			input: []net.ConnectionStat{
				testPortConnection(
					syscall.SOCK_STREAM,
					syscall.AF_INET,
					8080, "127.0.0.1", 100, "CLOSE",
				),
			},
			expected: []OpenPort{},
		},
		{
			name: "Unsupported socket type",
			input: []net.ConnectionStat{
				testPortConnection(
					999,
					syscall.AF_INET,
					80, "127.0.0.1", 100, "LISTEN",
				),
			},
			expected: []OpenPort{},
		},
		{
			name: "Unsupported address family",
			input: []net.ConnectionStat{
				testPortConnection(
					syscall.SOCK_STREAM,
					999,
					80, "127.0.0.1", 100, "LISTEN",
				),
			},
			expected: []OpenPort{},
		},
		{
			name: "Zero port",
			input: []net.ConnectionStat{
				testPortConnection(
					syscall.SOCK_STREAM,
					syscall.AF_INET,
					0, "127.0.0.1", 100, "LISTEN",
				),
			},
			expected: []OpenPort{},
		},
		{
			name: "Port above maximum",
			input: []net.ConnectionStat{
				testPortConnection(
					syscall.SOCK_STREAM,
					syscall.AF_INET,
					65536, "127.0.0.1", 100, "LISTEN",
				),
			},
			expected: []OpenPort{},
		},
		{
			name: "Minimum valid port",
			input: []net.ConnectionStat{
				testPortConnection(
					syscall.SOCK_STREAM,
					syscall.AF_INET,
					1, "127.0.0.1", 100, "LISTEN",
				),
			},
			expected: []OpenPort{
				{
					Port: 1, Ip: "127.0.0.1", PID: 100,
					Protocol: "TCP", Family: "IPv4",
				},
			},
		},
		{
			name: "Maximum valid port",
			input: []net.ConnectionStat{
				testPortConnection(
					syscall.SOCK_STREAM,
					syscall.AF_INET,
					65535, "127.0.0.1", 100, "LISTEN",
				),
			},
			expected: []OpenPort{
				{
					Port: 65535, Ip: "127.0.0.1", PID: 100,
					Protocol: "TCP", Family: "IPv4",
				},
			},
		},
		{
			name: "IP whitespace removal",
			input: []net.ConnectionStat{
				testPortConnection(
					syscall.SOCK_STREAM,
					syscall.AF_INET,
					80, " 127.0.0.1 ", 100, "LISTEN",
				),
			},
			expected: []OpenPort{
				{
					Port: 80, Ip: "127.0.0.1", PID: 100,
					Protocol: "TCP", Family: "IPv4",
				},
			},
		},
		{
			name: "Duplicate ports",
			input: []net.ConnectionStat{
				testPortConnection(
					syscall.SOCK_STREAM, syscall.AF_INET,
					80, "127.0.0.1", 100, "LISTEN",
				),
				testPortConnection(
					syscall.SOCK_STREAM, syscall.AF_INET,
					80, "127.0.0.1", 100, "LISTEN",
				),
			},
			expected: []OpenPort{
				{
					Port: 80, Ip: "127.0.0.1", PID: 100,
					Protocol: "TCP", Family: "IPv4",
				},
			},
		},
		{
			name: "Duplicates after trimming",
			input: []net.ConnectionStat{
				testPortConnection(
					syscall.SOCK_STREAM, syscall.AF_INET,
					80, "127.0.0.1", 100, "LISTEN",
				),
				testPortConnection(
					syscall.SOCK_STREAM, syscall.AF_INET,
					80, " 127.0.0.1 ", 100, "LISTEN",
				),
			},
			expected: []OpenPort{
				{
					Port: 80, Ip: "127.0.0.1", PID: 100,
					Protocol: "TCP", Family: "IPv4",
				},
			},
		},
		{
			name:     "Empty slice",
			input:    []net.ConnectionStat{},
			expected: []OpenPort{},
		},
		{
			name:     "Nil slice",
			input:    nil,
			expected: []OpenPort{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := normalizeOpenPorts(tt.input)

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

// Table-Driven Sorting Tests
func TestNormalizeOpenPortsSorting(t *testing.T) {
	tests := []struct {
		name     string
		input    []net.ConnectionStat
		expected []OpenPort
	}{
		{
			name: "Sort by port number",
			input: []net.ConnectionStat{
				testPortConnection(
					syscall.SOCK_STREAM, syscall.AF_INET,
					443, "127.0.0.1", 100, "LISTEN",
				),
				testPortConnection(
					syscall.SOCK_STREAM, syscall.AF_INET,
					80, "127.0.0.1", 100, "LISTEN",
				),
			},
			expected: []OpenPort{
				{80, "127.0.0.1", 100, "TCP", "IPv4"},
				{443, "127.0.0.1", 100, "TCP", "IPv4"},
			},
		},
		{
			name: "Sort by protocol",
			input: []net.ConnectionStat{
				testPortConnection(
					syscall.SOCK_DGRAM, syscall.AF_INET,
					53, "127.0.0.1", 100, "",
				),
				testPortConnection(
					syscall.SOCK_STREAM, syscall.AF_INET,
					53, "127.0.0.1", 100, "LISTEN",
				),
			},
			expected: []OpenPort{
				{53, "127.0.0.1", 100, "TCP", "IPv4"},
				{53, "127.0.0.1", 100, "UDP", "IPv4"},
			},
		},
		{
			name: "Sort by IP family",
			input: []net.ConnectionStat{
				testPortConnection(
					syscall.SOCK_STREAM, syscall.AF_INET6,
					80, "::1", 100, "LISTEN",
				),
				testPortConnection(
					syscall.SOCK_STREAM, syscall.AF_INET,
					80, "127.0.0.1", 100, "LISTEN",
				),
			},
			expected: []OpenPort{
				{80, "127.0.0.1", 100, "TCP", "IPv4"},
				{80, "::1", 100, "TCP", "IPv6"},
			},
		},
		{
			name: "Sort by IP address",
			input: []net.ConnectionStat{
				testPortConnection(
					syscall.SOCK_STREAM, syscall.AF_INET,
					80, "192.168.1.2", 100, "LISTEN",
				),
				testPortConnection(
					syscall.SOCK_STREAM, syscall.AF_INET,
					80, "192.168.1.1", 100, "LISTEN",
				),
			},
			expected: []OpenPort{
				{80, "192.168.1.1", 100, "TCP", "IPv4"},
				{80, "192.168.1.2", 100, "TCP", "IPv4"},
			},
		},
		{
			name: "Sort by PID",
			input: []net.ConnectionStat{
				testPortConnection(
					syscall.SOCK_STREAM, syscall.AF_INET,
					80, "127.0.0.1", 200, "LISTEN",
				),
				testPortConnection(
					syscall.SOCK_STREAM, syscall.AF_INET,
					80, "127.0.0.1", 100, "LISTEN",
				),
			},
			expected: []OpenPort{
				{80, "127.0.0.1", 100, "TCP", "IPv4"},
				{80, "127.0.0.1", 200, "TCP", "IPv4"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := normalizeOpenPorts(tt.input)

			if !reflect.DeepEqual(result, tt.expected) {
				t.Errorf(
					"Expected sorted ports: %+v, received: %+v",
					tt.expected,
					result,
				)
			}
		})
	}
}

// Table-Driven Collection Tests
func TestCollectOpenPorts(t *testing.T) {
	collectionError := errors.New("Port collection failed")

	tests := []struct {
		name       string
		input      []net.ConnectionStat
		collectErr error
		expected   []OpenPort
		wantErr    error
	}{
		{
			name: "Successful collection",
			input: []net.ConnectionStat{
				testPortConnection(
					syscall.SOCK_STREAM, syscall.AF_INET,
					80, "127.0.0.1", 100, "LISTEN",
				),
			},
			expected: []OpenPort{
				{
					Port: 80, Ip: "127.0.0.1", PID: 100,
					Protocol: "TCP", Family: "IPv4",
				},
			},
		},
		{
			name:     "Empty collection",
			input:    []net.ConnectionStat{},
			expected: []OpenPort{},
		},
		{
			name:       "Collection error",
			collectErr: collectionError,
			wantErr:    collectionError,
			expected:   nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockCollect := func(
				ctx context.Context,
				kind string,
			) ([]net.ConnectionStat, error) {

				if kind != "inet" {
					t.Errorf(
						"Expected kind inet, received: %v",
						kind,
					)
				}

				if _, ok := ctx.Deadline(); !ok {
					t.Error("Expected context with a deadline")
				}

				return tt.input, tt.collectErr
			}

			result, err := collectOpenPorts(mockCollect)

			if !errors.Is(err, tt.wantErr) {
				t.Errorf(
					"Expected error: %v, received: %v",
					tt.wantErr,
					err,
				)
			}

			if err != nil &&
				!strings.HasPrefix(err.Error(), "network port collection:") {

				t.Errorf("Unexpected error message: %v", err)
			}

			if !reflect.DeepEqual(result, tt.expected) {
				t.Errorf(
					"Expected ports: %+v, received: %+v",
					tt.expected,
					result,
				)
			}
		})
	}
}
