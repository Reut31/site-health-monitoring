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
func TestGetActiveConnections(t *testing.T) {
	result, err := GetActiveConnections()

	if err != nil {
		t.Fatalf("Failed to collect active connections: %v", err)
	}

	if result == nil {
		t.Fatal("Expected a non-nil connections slice")
	}

	seen := make(map[ActiveConnection]bool)

	for _, connection := range result {

		if connection.Status != "ESTABLISHED" {
			t.Errorf("Invalid status: %v", connection.Status)
		}

		if connection.Protocol != "TCP" {
			t.Errorf("Invalid protocol: %v", connection.Protocol)
		}

		if connection.Family != "IPv4" &&
			connection.Family != "IPv6" {

			t.Errorf("Invalid family: %v", connection.Family)
		}

		if connection.LocalPort == 0 ||
			connection.LocalPort > 65535 {

			t.Errorf("Invalid local port: %v", connection.LocalPort)
		}

		if connection.RemotePort == 0 ||
			connection.RemotePort > 65535 {

			t.Errorf("Invalid remote port: %v", connection.RemotePort)
		}

		if strings.TrimSpace(connection.LocalIP) == "" {
			t.Error("Local IP cannot be empty")
		}

		if strings.TrimSpace(connection.RemoteIP) == "" {
			t.Error("Remote IP cannot be empty")
		}

		if connection.LocalIP != strings.TrimSpace(connection.LocalIP) ||
			connection.RemoteIP != strings.TrimSpace(connection.RemoteIP) {

			t.Errorf("Unexpected whitespace: %+v", connection)
		}

		if seen[connection] {
			t.Errorf("Duplicate connection: %+v", connection)
		}

		seen[connection] = true
	}
}

// Test Helper
func testActiveConnection(
	family uint32,
	localIP string,
	localPort uint32,
	remoteIP string,
	remotePort uint32,
	pid int32,
	status string,
) net.ConnectionStat {

	return net.ConnectionStat{
		Type:   syscall.SOCK_STREAM,
		Family: family,

		Laddr: net.Addr{
			IP:   localIP,
			Port: localPort,
		},

		Raddr: net.Addr{
			IP:   remoteIP,
			Port: remotePort,
		},

		Pid:    pid,
		Status: status,
	}
}

// Table-Driven Unit Tests
func TestNormalizeActiveConnections(t *testing.T) {

	valid := ActiveConnection{
		LocalIP:    "127.0.0.1",
		LocalPort:  8080,
		RemoteIP:   "192.168.1.1",
		RemotePort: 443,
		Status:     "ESTABLISHED",
		PID:        100,
		Protocol:   "TCP",
		Family:     "IPv4",
	}

	validInput := testActiveConnection(
		syscall.AF_INET,
		"127.0.0.1", 8080,
		"192.168.1.1", 443,
		100, "ESTABLISHED",
	)

	tests := []struct {
		name     string
		input    []net.ConnectionStat
		expected []ActiveConnection
	}{
		{
			name:     "Valid IPv4 connection",
			input:    []net.ConnectionStat{validInput},
			expected: []ActiveConnection{valid},
		},
		{
			name: "Valid IPv6 connection",
			input: []net.ConnectionStat{
				testActiveConnection(
					syscall.AF_INET6,
					"::1", 8080,
					"2001:db8::1", 443,
					100, "ESTABLISHED",
				),
			},
			expected: []ActiveConnection{
				{
					LocalIP:    "::1",
					LocalPort:  8080,
					RemoteIP:   "2001:db8::1",
					RemotePort: 443,
					Status:     "ESTABLISHED",
					PID:        100,
					Protocol:   "TCP",
					Family:     "IPv6",
				},
			},
		},
		{
			name: "Listening connection",
			input: []net.ConnectionStat{
				testActiveConnection(
					syscall.AF_INET,
					"127.0.0.1", 8080,
					"192.168.1.1", 443,
					100, "LISTEN",
				),
			},
			expected: []ActiveConnection{},
		},
		{
			name: "Closed connection",
			input: []net.ConnectionStat{
				testActiveConnection(
					syscall.AF_INET,
					"127.0.0.1", 8080,
					"192.168.1.1", 443,
					100, "CLOSE",
				),
			},
			expected: []ActiveConnection{},
		},
		{
			name: "Unsupported address family",
			input: []net.ConnectionStat{
				testActiveConnection(
					999,
					"127.0.0.1", 8080,
					"192.168.1.1", 443,
					100, "ESTABLISHED",
				),
			},
			expected: []ActiveConnection{},
		},
		{
			name: "Zero local port",
			input: []net.ConnectionStat{
				testActiveConnection(
					syscall.AF_INET,
					"127.0.0.1", 0,
					"192.168.1.1", 443,
					100, "ESTABLISHED",
				),
			},
			expected: []ActiveConnection{},
		},
		{
			name: "Local port above maximum",
			input: []net.ConnectionStat{
				testActiveConnection(
					syscall.AF_INET,
					"127.0.0.1", 65536,
					"192.168.1.1", 443,
					100, "ESTABLISHED",
				),
			},
			expected: []ActiveConnection{},
		},
		{
			name: "Zero remote port",
			input: []net.ConnectionStat{
				testActiveConnection(
					syscall.AF_INET,
					"127.0.0.1", 8080,
					"192.168.1.1", 0,
					100, "ESTABLISHED",
				),
			},
			expected: []ActiveConnection{},
		},
		{
			name: "Remote port above maximum",
			input: []net.ConnectionStat{
				testActiveConnection(
					syscall.AF_INET,
					"127.0.0.1", 8080,
					"192.168.1.1", 65536,
					100, "ESTABLISHED",
				),
			},
			expected: []ActiveConnection{},
		},
		{
			name: "Minimum valid ports",
			input: []net.ConnectionStat{
				testActiveConnection(
					syscall.AF_INET,
					"127.0.0.1", 1,
					"192.168.1.1", 1,
					100, "ESTABLISHED",
				),
			},
			expected: []ActiveConnection{
				{
					LocalIP: "127.0.0.1", LocalPort: 1,
					RemoteIP: "192.168.1.1", RemotePort: 1,
					Status: "ESTABLISHED", PID: 100,
					Protocol: "TCP", Family: "IPv4",
				},
			},
		},
		{
			name: "Maximum valid ports",
			input: []net.ConnectionStat{
				testActiveConnection(
					syscall.AF_INET,
					"127.0.0.1", 65535,
					"192.168.1.1", 65535,
					100, "ESTABLISHED",
				),
			},
			expected: []ActiveConnection{
				{
					LocalIP: "127.0.0.1", LocalPort: 65535,
					RemoteIP: "192.168.1.1", RemotePort: 65535,
					Status: "ESTABLISHED", PID: 100,
					Protocol: "TCP", Family: "IPv4",
				},
			},
		},
		{
			name: "Empty local IP",
			input: []net.ConnectionStat{
				testActiveConnection(
					syscall.AF_INET,
					"", 8080,
					"192.168.1.1", 443,
					100, "ESTABLISHED",
				),
			},
			expected: []ActiveConnection{},
		},
		{
			name: "Whitespace local IP",
			input: []net.ConnectionStat{
				testActiveConnection(
					syscall.AF_INET,
					"   ", 8080,
					"192.168.1.1", 443,
					100, "ESTABLISHED",
				),
			},
			expected: []ActiveConnection{},
		},
		{
			name: "Empty remote IP",
			input: []net.ConnectionStat{
				testActiveConnection(
					syscall.AF_INET,
					"127.0.0.1", 8080,
					"", 443,
					100, "ESTABLISHED",
				),
			},
			expected: []ActiveConnection{},
		},
		{
			name: "Whitespace remote IP",
			input: []net.ConnectionStat{
				testActiveConnection(
					syscall.AF_INET,
					"127.0.0.1", 8080,
					"   ", 443,
					100, "ESTABLISHED",
				),
			},
			expected: []ActiveConnection{},
		},
		{
			name: "IP whitespace removal",
			input: []net.ConnectionStat{
				testActiveConnection(
					syscall.AF_INET,
					" 127.0.0.1 ", 8080,
					" 192.168.1.1 ", 443,
					100, "ESTABLISHED",
				),
			},
			expected: []ActiveConnection{valid},
		},
		{
			name: "Duplicate connections",
			input: []net.ConnectionStat{
				validInput,
				validInput,
			},
			expected: []ActiveConnection{valid},
		},
		{
			name: "Duplicates after trimming",
			input: []net.ConnectionStat{
				validInput,
				testActiveConnection(
					syscall.AF_INET,
					" 127.0.0.1 ", 8080,
					" 192.168.1.1 ", 443,
					100, "ESTABLISHED",
				),
			},
			expected: []ActiveConnection{valid},
		},
		{
			name:     "Empty slice",
			input:    []net.ConnectionStat{},
			expected: []ActiveConnection{},
		},
		{
			name:     "Nil slice",
			input:    nil,
			expected: []ActiveConnection{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {

			result := normalizeActiveConnections(tt.input)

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

// Sorting Tests
func TestNormalizeActiveConnectionsSorting(t *testing.T) {

	baseInput := testActiveConnection(
		syscall.AF_INET,
		"127.0.0.1", 8080,
		"192.168.1.1", 443,
		100, "ESTABLISHED",
	)

	baseExpected := ActiveConnection{
		LocalIP:    "127.0.0.1",
		LocalPort:  8080,
		RemoteIP:   "192.168.1.1",
		RemotePort: 443,
		Status:     "ESTABLISHED",
		PID:        100,
		Protocol:   "TCP",
		Family:     "IPv4",
	}

	// Different PID
	pidInput := baseInput
	pidInput.Pid = 200

	pidExpected := baseExpected
	pidExpected.PID = 200

	// Different address family
	familyInput := baseInput
	familyInput.Family = syscall.AF_INET6
	familyInput.Laddr.IP = "::1"
	familyInput.Raddr.IP = "2001:db8::1"

	familyExpected := baseExpected
	familyExpected.Family = "IPv6"
	familyExpected.LocalIP = "::1"
	familyExpected.RemoteIP = "2001:db8::1"

	// Different local IP
	localIPInput := baseInput
	localIPInput.Laddr.IP = "127.0.0.2"

	localIPExpected := baseExpected
	localIPExpected.LocalIP = "127.0.0.2"

	// Different local port
	localPortInput := baseInput
	localPortInput.Laddr.Port = 9090

	localPortExpected := baseExpected
	localPortExpected.LocalPort = 9090

	// Different remote IP
	remoteIPInput := baseInput
	remoteIPInput.Raddr.IP = "192.168.1.2"

	remoteIPExpected := baseExpected
	remoteIPExpected.RemoteIP = "192.168.1.2"

	// Different remote port
	remotePortInput := baseInput
	remotePortInput.Raddr.Port = 444

	remotePortExpected := baseExpected
	remotePortExpected.RemotePort = 444

	tests := []struct {
		name     string
		input    []net.ConnectionStat
		expected []ActiveConnection
	}{
		{
			name: "Sort by PID",
			input: []net.ConnectionStat{
				pidInput, baseInput,
			},
			expected: []ActiveConnection{
				baseExpected, pidExpected,
			},
		},
		{
			name: "Sort by family",
			input: []net.ConnectionStat{
				familyInput, baseInput,
			},
			expected: []ActiveConnection{
				baseExpected, familyExpected,
			},
		},
		{
			name: "Sort by local IP",
			input: []net.ConnectionStat{
				localIPInput, baseInput,
			},
			expected: []ActiveConnection{
				baseExpected, localIPExpected,
			},
		},
		{
			name: "Sort by local port",
			input: []net.ConnectionStat{
				localPortInput, baseInput,
			},
			expected: []ActiveConnection{
				baseExpected, localPortExpected,
			},
		},
		{
			name: "Sort by remote IP",
			input: []net.ConnectionStat{
				remoteIPInput, baseInput,
			},
			expected: []ActiveConnection{
				baseExpected, remoteIPExpected,
			},
		},
		{
			name: "Sort by remote port",
			input: []net.ConnectionStat{
				remotePortInput, baseInput,
			},
			expected: []ActiveConnection{
				baseExpected, remotePortExpected,
			},
		},
		{
			name: "Combined sorting",
			input: []net.ConnectionStat{
				pidInput,
				familyInput,
				localIPInput,
				localPortInput,
				remoteIPInput,
				remotePortInput,
				baseInput,
			},
			expected: []ActiveConnection{
				baseExpected,
				remotePortExpected,
				remoteIPExpected,
				localPortExpected,
				localIPExpected,
				familyExpected,
				pidExpected,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {

			result := normalizeActiveConnections(tt.input)

			if !reflect.DeepEqual(result, tt.expected) {
				t.Errorf(
					"Expected sorted connections: %+v, received: %+v",
					tt.expected,
					result,
				)
			}
		})
	}
}

// Collection Tests
func TestCollectActiveConnections(t *testing.T) {

	collectionError := errors.New("Connection collection failed")

	tests := []struct {
		name       string
		input      []net.ConnectionStat
		collectErr error
		expected   []ActiveConnection
		wantErr    error
	}{
		{
			name: "Successful collection",
			input: []net.ConnectionStat{
				testActiveConnection(
					syscall.AF_INET,
					"127.0.0.1", 8080,
					"192.168.1.1", 443,
					100, "ESTABLISHED",
				),
			},
			expected: []ActiveConnection{
				{
					LocalIP:    "127.0.0.1",
					LocalPort:  8080,
					RemoteIP:   "192.168.1.1",
					RemotePort: 443,
					Status:     "ESTABLISHED",
					PID:        100,
					Protocol:   "TCP",
					Family:     "IPv4",
				},
			},
		},
		{
			name:     "Empty collection",
			input:    []net.ConnectionStat{},
			expected: []ActiveConnection{},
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

				if kind != "tcp" {
					t.Errorf(
						"Expected kind tcp, received: %v",
						kind,
					)
				}

				if _, ok := ctx.Deadline(); !ok {
					t.Error("Expected context with a deadline")
				}

				return tt.input, tt.collectErr
			}

			result, err := collectActiveConnections(mockCollect)

			if !errors.Is(err, tt.wantErr) {
				t.Errorf(
					"Expected error: %v, received: %v",
					tt.wantErr,
					err,
				)
			}

			if err != nil &&
				!strings.HasPrefix(
					err.Error(),
					"active connection collection:",
				) {

				t.Errorf("Unexpected error message: %v", err)
			}

			if !reflect.DeepEqual(result, tt.expected) {
				t.Errorf(
					"Expected connections: %+v, received: %+v",
					tt.expected,
					result,
				)
			}
		})
	}
}
