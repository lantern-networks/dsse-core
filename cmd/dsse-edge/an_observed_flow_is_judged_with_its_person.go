package main

import (
	"github.com/lantern-networks/dsse-core/eastwestobserve"
	"github.com/lantern-networks/dsse-core/model"
)

// an_observed_flow_is_judged_with_its_person.go — whether a rule already decides an observed lateral flow.
//
// ★ THE INVENTORY DID NOT SEE RULES THAT NAME PEOPLE (0.5.2, parked item A1). Coverage asked the rules about the
// flow's device, destination and service only. A flow a rule naming a person or an IdP group already decided was
// listed as uncovered, counted against full enforcement, and offered "Adopt", which writes an allow for Any: one
// click widened access past the rule written for those people. The inventory now records the person the decision
// saw on the flow (the one assigned to the device's OS account, see the_person_at_a_steered_device.go), and the
// coverage question is asked with that person, as the decision asks it.

// observedFlowPerson is the person a steered flow's decision request carries, as the inventory records it.
func observedFlowPerson(req model.DecisionRequest) eastwestobserve.FlowPerson {
	return eastwestobserve.FlowPerson{
		Subject: req.SteeredPersonSubject,
		Source:  req.SteeredPersonSource,
		Groups:  req.UserGroups,
		Unknown: req.SteeredPersonUnknown,
	}
}

// observedFlowRequest is the decision request an observed flow stands for when the inventory asks whether a rule
// already decides it. A flow recorded with a person carries that person, their source and their groups; a flow
// recorded with an unknown person is marked so, which a deny or a sign-in rule naming people decides and an allow
// naming people does not. A row recorded before the person was kept carries neither.
func observedFlowRequest(o eastwestobserve.FlowObservation) model.DecisionRequest {
	req := model.DecisionRequest{Destination: o.Destination, ServiceFamily: o.ServiceFamily, Protocol: "tcp", DestinationPort: o.Port}
	if o.Source != eastwestobserve.SourceAny {
		req.DeviceID = o.Source
	}
	switch {
	case o.PersonSubject != "":
		req.SteeredPersonSubject = o.PersonSubject
		req.SteeredPersonSource = o.PersonSource
		req.UserGroups = append([]string(nil), o.PersonGroups...)
	case o.PersonUnknown:
		req.SteeredPersonUnknown = true
	}
	return req
}
