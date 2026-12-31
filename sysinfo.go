package main

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

type SystemTelemetry struct {
	CPUPercent  float64 `json:"cpuPercent"`
	MemUsedMB   float64 `json:"memUsedMB"`
	MemTotalMB  float64 `json:"memTotalMB"`
	DiskPercent float64 `json:"diskPercent"`
	NetRxBytes  uint64  `json:"netRxBytes"`
	NetTxBytes  uint64  `json:"netTxBytes"`
	OS          string  `json:"os"`
}

var (
	lastCPUIdle  uint64
	lastCPUTotal uint64
)

func ReadSystemTelemetry() SystemTelemetry {
	t := SystemTelemetry{
		OS: runtime.GOOS + "/" + runtime.GOARCH,
	}
	if runtime.GOOS != "linux" {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		t.MemUsedMB = float64(m.Alloc) / 1024.0 / 1024.0
		t.MemTotalMB = 1024
		return t
	}

	// RAM from /proc/meminfo
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		var totalKB, availKB uint64
		for _, line := range strings.Split(string(b), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			val, _ := strconv.ParseUint(fields[1], 10, 64)
			if fields[0] == "MemTotal:" {
				totalKB = val
			} else if fields[0] == "MemAvailable:" {
				availKB = val
			}
		}
		if totalKB > 0 {
			t.MemTotalMB = float64(totalKB) / 1024.0
			t.MemUsedMB = float64(totalKB-availKB) / 1024.0
		}
	}

	// CPU from /proc/stat
	if b, err := os.ReadFile("/proc/stat"); err == nil {
		lines := strings.Split(string(b), "\n")
		if len(lines) > 0 && strings.HasPrefix(lines[0], "cpu ") {
			fields := strings.Fields(lines[0])[1:]
			var total, idle uint64
			for i, f := range fields {
				v, _ := strconv.ParseUint(f, 10, 64)
				total += v
				if i == 3 || i == 4 {
					idle += v
				}
			}
			if lastCPUTotal > 0 && total > lastCPUTotal {
				dTotal := float64(total - lastCPUTotal)
				dIdle := float64(idle - lastCPUIdle)
				t.CPUPercent = ((dTotal - dIdle) / dTotal) * 100.0
			}
			lastCPUTotal = total
			lastCPUIdle = idle
		}
	}

	// Disk from statfs("/")
	var st syscall.Statfs_t
	if err := syscall.Statfs("/", &st); err == nil && st.Blocks > 0 {
		used := st.Blocks - st.Bfree
		t.DiskPercent = (float64(used) / float64(st.Blocks)) * 100.0
	}

	// Network RX/TX from /proc/net/dev
	if b, err := os.ReadFile("/proc/net/dev"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if !strings.Contains(line, ":") {
				continue
			}
			parts := strings.SplitN(line, ":", 2)
			iface := strings.TrimSpace(parts[0])
			if iface == "lo" {
				continue
			}
			fields := strings.Fields(parts[1])
			if len(fields) >= 9 {
				rx, _ := strconv.ParseUint(fields[0], 10, 64)
				tx, _ := strconv.ParseUint(fields[8], 10, 64)
				t.NetRxBytes += rx
				t.NetTxBytes += tx
			}
		}
	}

	return t
}

func FormatBytesGo(b int64) string {
	if b <= 0 {
		return "0 B"
	}
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(b)/float64(div), "KMGTPE"[exp])
}
