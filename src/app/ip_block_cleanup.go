package app

import (
	"context"
	"net/netip"
	"time"

	"github.com/apimgr/wordList/src/audit"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
	"github.com/apimgr/wordList/src/server"
)

func cleanupIPBlocks(ctx context.Context, store *database.Store, allowlist []config.IPListEntry, now time.Time) (int64, error) {
	blocks, err := store.ListIPBlocks(ctx)
	if err != nil {
		return 0, err
	}
	type removedBlock struct {
		ip     string
		reason string
	}
	removed := make([]removedBlock, 0)
	for _, block := range blocks {
		if block.ExpiresAt == nil || !block.ExpiresAt.After(now) {
			removed = append(removed, removedBlock{ip: block.IP, reason: "temporary block duration expired"})
		} else if ipInAllowlist(block.IP, allowlist) {
			removed = append(removed, removedBlock{ip: block.IP, reason: "IP added to configured allowlist"})
		}
	}
	ips := make([]string, 0, len(removed))
	for _, block := range removed {
		ips = append(ips, block.ip)
	}
	deleted, err := store.DeleteIPBlocks(ctx, ips)
	if err != nil {
		return 0, err
	}
	for _, block := range removed {
		server.RecordAudit(audit.Event{
			Event: "security.ip_unblocked", Category: "security", Severity: "info",
			Actor: audit.Actor{Type: "system"}, Result: "success", Source: "scheduler",
			Target:  &audit.Target{Type: "ip_block", ID: block.ip},
			Details: map[string]any{"ip": block.ip, "reason": block.reason}, Reason: block.reason,
		})
	}
	return deleted, nil
}

func ipInAllowlist(value string, entries []config.IPListEntry) bool {
	address, err := netip.ParseAddr(value)
	if err != nil {
		return false
	}
	address = address.Unmap()
	for _, entry := range entries {
		prefix, err := netip.ParsePrefix(entry.CIDR)
		if err != nil {
			allowed, parseErr := netip.ParseAddr(entry.CIDR)
			if parseErr != nil {
				continue
			}
			prefix = netip.PrefixFrom(allowed, allowed.BitLen())
		}
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}
