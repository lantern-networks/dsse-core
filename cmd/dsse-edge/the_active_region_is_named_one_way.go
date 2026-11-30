package main

import (
	"net"
	"net/url"
	"strings"
)

// activeRegionName is the name the Console shows for the region a device reports it is using.
//
// 0.5.0 integration walk: the devices list read "multi-region · region-a" for the Mac and "multi-region ·
// agents.region-a.int.lab050.test" for the Windows machine beside it, on the same region. The macOS agent reports the
// region's id; the Windows agent reports the host of the door it is using. Both are true, and an operator reading one
// list should not have to know which agent says which. The report is mapped to the region id where this deployment's
// region map names that door; anything else — a region this node does not know, the macOS seed before its first
// signed list — is kept as reported, because a device's report is evidence and is not rewritten into a guess.
func activeRegionName(catalog *regionEndpointCatalog, reported string) string {
	reported = strings.TrimSpace(reported)
	if catalog == nil || reported == "" {
		return reported
	}
	for _, region := range catalog.order {
		if strings.EqualFold(region, reported) {
			return region
		}
	}
	host := reportedRegionHost(reported)
	if host == "" {
		return reported
	}
	for _, region := range catalog.order {
		for _, endpoint := range catalog.byRegion[region] {
			if u, err := url.Parse(endpoint); err == nil && strings.EqualFold(u.Hostname(), host) {
				return region
			}
		}
	}
	return reported
}

// reportedRegionHost is the host in what an agent reported: a bare host, host:port, or a URL.
func reportedRegionHost(reported string) string {
	if strings.Contains(reported, "://") {
		if u, err := url.Parse(reported); err == nil {
			return u.Hostname()
		}
		return ""
	}
	if h, _, err := net.SplitHostPort(reported); err == nil {
		return h
	}
	return reported
}
