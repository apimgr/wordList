package email

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

var ErrNoRelayDetected = errors.New("no SMTP relay detected")

// DetectSMTP probes the PART 17 relay hosts in priority order using the same TLS policy as delivery.
func DetectSMTP(ctx context.Context, config Config, fqdn string) (string, int, error) {
	hosts := SMTPDetectionHosts(fqdn)
	for _, host := range hosts {
		for _, port := range []int{25, 465, 587} {
			candidate := config
			candidate.Host = host
			candidate.Port = port
			candidate.TLS = TLSAuto
			candidate.Timeout = 2 * time.Second
			checkContext, cancel := context.WithTimeout(ctx, candidate.Timeout)
			err := TestEHLO(checkContext, candidate)
			cancel()
			if err == nil {
				return host, port, nil
			}
		}
	}
	return "", 0, ErrNoRelayDetected
}

// SMTPDetectionHosts returns relay candidates in PART 17 priority order.
func SMTPDetectionHosts(fqdn string) []string {
	addresses := []string{"127.0.0.1", "172.17.0.1"}
	if gateway := defaultGatewayIPv4(); gateway != "" {
		addresses = append(addresses, gateway)
	}
	if fqdn == "" {
		fqdn = detectedFQDN()
	}
	if fqdn != "" {
		addresses = append(addresses, fqdn)
	}
	if address := globalIPv4(); address != "" {
		addresses = append(addresses, address)
	}
	if fqdn != "" {
		addresses = append(addresses, "mail."+fqdn, "smtp."+fqdn)
	}
	seen := make(map[string]bool, len(addresses))
	result := make([]string, 0, len(addresses))
	for _, address := range addresses {
		address = strings.TrimSpace(strings.TrimSuffix(strings.ToLower(address), "."))
		if address != "" && !seen[address] {
			seen[address] = true
			result = append(result, address)
		}
	}
	return result
}

func detectedFQDN() string {
	hostname, err := os.Hostname()
	if err != nil {
		return ""
	}
	hostname = strings.TrimSuffix(strings.TrimSpace(hostname), ".")
	if strings.Contains(hostname, ".") {
		return hostname
	}
	contextValue, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	canonical, err := net.DefaultResolver.LookupCNAME(contextValue, hostname)
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(canonical, ".")
}

func globalIPv4() string {
	interfaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, networkInterface := range interfaces {
		addresses, err := networkInterface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			prefix, err := netip.ParsePrefix(address.String())
			if err != nil {
				continue
			}
			ip := prefix.Addr().Unmap()
			if ip.Is4() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified() {
				return ip.String()
			}
		}
	}
	return ""
}

func defaultGatewayIPv4() string {
	if runtime.GOOS == "linux" {
		data, err := os.ReadFile("/proc/net/route")
		if err != nil {
			return ""
		}
		return parseLinuxDefaultGateway(string(data))
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var command string
	var args []string
	switch runtime.GOOS {
	case "darwin", "freebsd":
		// BSD route reports the active gateway through `route -n get default`.
		command, args = "route", []string{"-n", "get", "default"}
	case "windows":
		// Windows prints active IPv4 routes with `route.exe print -4`.
		command, args = "route.exe", []string{"print", "-4"}
	default:
		return ""
	}
	output, err := exec.CommandContext(ctx, command, args...).Output()
	if err != nil {
		return ""
	}
	if runtime.GOOS == "windows" {
		return parseWindowsDefaultGateway(string(output))
	}
	return parseRouteDefaultGateway(string(output))
}

func parseLinuxDefaultGateway(output string) string {
	lines := strings.Split(output, "\n")
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[1] != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(fields[3], 16, 32)
		if err != nil || flags&1 == 0 {
			continue
		}
		value, err := strconv.ParseUint(fields[2], 16, 32)
		if err != nil {
			continue
		}
		address := netip.AddrFrom4([4]byte{byte(value), byte(value >> 8), byte(value >> 16), byte(value >> 24)})
		return address.String()
	}
	return ""
}

func parseRouteDefaultGateway(output string) string {
	for _, line := range strings.Split(output, "\n") {
		fields := strings.SplitN(strings.TrimSpace(line), ":", 2)
		if len(fields) != 2 || !strings.EqualFold(strings.TrimSpace(fields[0]), "gateway") {
			continue
		}
		address, err := netip.ParseAddr(strings.TrimSpace(fields[1]))
		if err == nil && address.Is4() && !address.IsUnspecified() {
			return address.String()
		}
	}
	return ""
}

func parseWindowsDefaultGateway(output string) string {
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != "0.0.0.0" || fields[1] != "0.0.0.0" {
			continue
		}
		address, err := netip.ParseAddr(fields[2])
		if err == nil && address.Is4() && !address.IsUnspecified() {
			return address.String()
		}
	}
	return ""
}
