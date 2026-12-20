package assetcatalog

import (
	"net"
	"strings"
)

// endpointMatchesRule reports whether an endpoint satisfies a group's dynamic membership rule. A nil/zero
// field is "any"; every set field must match (AND).
//
// An enrolled entry that is not a device matches no rule. It was kept as a steered device, so "steered devices"
// counted a device changed into a service, while the same ledger read afresh listed it nowhere (review R7-4 of
// 0.5.2); counting it as not steered would move it among the servers instead.
//
// ★ THE MARK IS THE LEDGER'S WORD, NOT AN ADMINISTRATOR'S (review R8-4 of 0.5.2). It was read whatever the entry was,
// and an endpoint added by hand could be saved with it — and leave every group of servers, by tag and by address
// range, out of the deny that named them. It is read of an enrolled entry only; one added by hand is refused it
// (UpsertEndpointContext), and one stored with it anyway is counted as it is.
func endpointMatchesRule(e Endpoint, r MembershipRule) bool {
	if e.NotADevice && e.Source == SourceEnrolled {
		return false
	}
	if r.Platform != nil && !strings.EqualFold(strings.TrimSpace(e.Platform), strings.TrimSpace(*r.Platform)) {
		return false
	}
	if r.Steered != nil && e.Steered != *r.Steered {
		return false
	}
	if r.Tag != "" && !hasTag(e.Tags, r.Tag) {
		return false
	}
	if r.Subnet != "" && !addressInSubnet(e.Address, r.Subnet) {
		return false
	}
	return true
}

func hasTag(tags []string, tag string) bool {
	tag = strings.TrimSpace(tag)
	for _, t := range tags {
		if strings.EqualFold(strings.TrimSpace(t), tag) {
			return true
		}
	}
	return false
}

// addressInSubnet reports whether the endpoint's address (an IP, optionally with a /prefix) falls within
// the given CIDR. A non-IP address (e.g. an FQDN) never matches a subnet rule.
func addressInSubnet(address, cidr string) bool {
	_, ipnet, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil {
		return false
	}
	host := strings.TrimSpace(address)
	if i := strings.IndexByte(host, '/'); i >= 0 {
		host = host[:i]
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ipnet.Contains(ip)
}
