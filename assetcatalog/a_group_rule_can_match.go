package assetcatalog

import (
	"fmt"
	"net"
	"strings"
)

// A group's automatic membership was stored as it was given, and two kinds of rule in it could never include
// anything. An address range that is not one is read by the matcher as matching nothing (addressInSubnet). An
// OS together with an address range matches nothing either, because every condition must hold and the two
// belong to different endpoints: an OS is known for an enrolled device, which has no address, and an address
// for a network destination, which has no OS. Both were saved, and the group stayed empty without saying why.
//
// They are refused when the group is saved, with the field and the value, and nothing is rewritten: a range is
// not trimmed or completed into one.

// Codes a refused group rule answers with.
const (
	GroupRuleInvalidAddressRange     = "invalid_address_range"
	GroupRulePlatformAndAddressRange = "platform_with_address_range"
	// GroupRuleSteeringStateConflict: a steering state that contradicts the other condition. Steered is an enrolled
	// device, which has no address, so steered with an address range includes nothing; not steered is a network
	// destination, which has no OS, so not steered with an OS includes nothing.
	GroupRuleSteeringStateConflict = "steering_state_conflict"
	// GroupRuleTagWithDeviceCondition: a tag together with steered devices or an OS (review R6-5 of 0.5.2). Tags
	// are given to servers; an enrolled device carries none, so the two together include nothing.
	GroupRuleTagWithDeviceCondition = "tag_with_device_condition"
)

// GroupRuleError refuses a group whose automatic membership cannot include anything.
type GroupRuleError struct {
	Code  string
	Field string
	Value string
}

func (e GroupRuleError) Error() string {
	if e.Code == GroupRulePlatformAndAddressRange {
		return "a group's automatic membership cannot name both an OS and an address range: an OS is a device's and a range is a network destination's, so together they include nothing; choose one"
	}
	if e.Code == GroupRuleTagWithDeviceCondition {
		return "tags are a server condition: enrolled devices carry no tags, so a tag together with steered devices or an OS includes nothing; choose one"
	}
	if e.Code == GroupRuleSteeringStateConflict {
		return "a group's automatic membership cannot name a steering state that contradicts its other condition: steered devices have no address range, and destinations that are not steered have no OS, so together they include nothing"
	}
	return fmt.Sprintf("%q is not an address range: give a network range such as 10.0.0.0/24", e.Value)
}

// refuseGroupRuleThatMatchesNothing checks the automatic membership a group is about to be saved with.
func refuseGroupRuleThatMatchesNothing(g Group) error {
	rule := g.Dynamic
	if rule == nil {
		return nil
	}
	// An empty OS matches endpoints that have none, which network destinations are, so only a named OS conflicts with
	// "not steered".
	if rule.Steered != nil && !*rule.Steered && rule.Platform != nil && strings.TrimSpace(*rule.Platform) != "" {
		return GroupRuleError{Code: GroupRuleSteeringStateConflict, Field: "dynamic"}
	}
	// A group saved this way before is kept as it is; it is refused when it is saved again.
	if strings.TrimSpace(rule.Tag) != "" && ((rule.Steered != nil && *rule.Steered) || (rule.Platform != nil && strings.TrimSpace(*rule.Platform) != "")) {
		return GroupRuleError{Code: GroupRuleTagWithDeviceCondition, Field: "dynamic.tag"}
	}
	if rule.Subnet == "" {
		return nil
	}
	// The matcher's own reading of the range, with nothing trimmed.
	if _, _, err := net.ParseCIDR(rule.Subnet); err != nil || strings.TrimSpace(rule.Subnet) != rule.Subnet {
		return GroupRuleError{Code: GroupRuleInvalidAddressRange, Field: "dynamic.subnet", Value: rule.Subnet}
	}
	// An empty OS matches endpoints that have none, which network destinations are, so only a named OS is refused.
	if rule.Platform != nil && strings.TrimSpace(*rule.Platform) != "" {
		return GroupRuleError{Code: GroupRulePlatformAndAddressRange, Field: "dynamic"}
	}
	if rule.Steered != nil && *rule.Steered {
		return GroupRuleError{Code: GroupRuleSteeringStateConflict, Field: "dynamic"}
	}
	return nil
}
