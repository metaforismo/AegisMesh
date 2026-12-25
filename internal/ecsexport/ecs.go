// Package ecsexport maps native AegisMesh evidence to a stable ECS-compatible
// document while preserving the complete native envelope.
package ecsexport

import (
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/peeraddr"
	"github.com/metaforismo/aegismesh/internal/rulecatalog"
)

const (
	// MappingVersion names the field mapping. v2 only adds fields to v1.
	MappingVersion   = "aegismesh.ecs/v2"
	TargetECSVersion = "9.4.0"
)

type document struct {
	Timestamp   time.Time          `json:"@timestamp"`
	ECS         ecsFields          `json:"ecs"`
	Event       eventFields        `json:"event"`
	Source      *sourceFields      `json:"source,omitempty"`
	Destination *destinationFields `json:"destination,omitempty"`
	Related     *relatedFields     `json:"related,omitempty"`
	Rule        *ruleFields        `json:"rule,omitempty"`
	Log         *logFields         `json:"log,omitempty"`
	Observer    observerFields     `json:"observer"`
	Service     serviceFields      `json:"service"`
	Network     *networkFields     `json:"network,omitempty"`
	Native      nativeFields       `json:"aegismesh"`
}

// nodeDocument is document with the node that recorded the event. Its fields are
// in the order of their names.
type nodeDocument struct {
	Timestamp   time.Time          `json:"@timestamp"`
	Native      nativeFields       `json:"aegismesh"`
	NodeID      string             `json:"aegismesh.node_id"`
	Destination *destinationFields `json:"destination,omitempty"`
	ECS         ecsFields          `json:"ecs"`
	Event       eventFields        `json:"event"`
	Log         *logFields         `json:"log,omitempty"`
	Network     *networkFields     `json:"network,omitempty"`
	Observer    observerFields     `json:"observer"`
	Related     *relatedFields     `json:"related,omitempty"`
	Rule        *ruleFields        `json:"rule,omitempty"`
	Service     serviceFields      `json:"service"`
	Source      *sourceFields      `json:"source,omitempty"`
}

// sourceFields keeps the raw source key in address, as ECS asks, and copies
// it to ip only when it is one. Sensors do not record the peer's port.
type sourceFields struct {
	Address string `json:"address"`
	IP      string `json:"ip,omitempty"`
}

type destinationFields struct {
	Port int `json:"port"`
}

type relatedFields struct {
	IP []string `json:"ip"`
}

// ruleFields names the most severe rule; aegismesh.rule_ids has every one.
type ruleFields struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Category string `json:"category"`
}

type logFields struct {
	Level string `json:"level"`
}

type ecsFields struct {
	Version string `json:"version"`
}

type eventFields struct {
	Action   string `json:"action"`
	Dataset  string `json:"dataset"`
	Hash     string `json:"hash"`
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Module   string `json:"module"`
	Severity int    `json:"severity"`
	Sequence uint64 `json:"sequence"`
}

type observerFields struct {
	Name    string `json:"name"`
	Product string `json:"product"`
	Type    string `json:"type"`
	Vendor  string `json:"vendor"`
}

type serviceFields struct {
	Address string `json:"address,omitempty"`
	Name    string `json:"name"`
	Type    string `json:"type"`
}

type networkFields struct {
	Protocol  string `json:"protocol"`
	Transport string `json:"transport"`
}

type nativeFields struct {
	MappingVersion string         `json:"mapping_version"`
	RuleIDs        []string       `json:"rule_ids,omitempty"`
	Action         string         `json:"detection_action,omitempty"`
	Envelope       event.Envelope `json:"envelope"`
}

// Severity is the numeric severity this tool publishes, on the CEF 0..10
// scale, for a catalog severity label; unknown labels are 0.
func Severity(label string) int {
	switch label {
	case "critical":
		return 10
	case "high":
		return 7
	case "medium":
		return 4
	case "low":
		return 1
	}
	return 0
}

// PrimaryRule returns the most severe of the given catalog rules, the first
// one among equals.
func PrimaryRule(ids []string) (rulecatalog.Entry, bool) {
	best, found := rulecatalog.Entry{}, false
	for _, id := range ids {
		if rule, ok := rulecatalog.Lookup(id); ok && (!found || evidenceindex.Rank(rule.Severity) > evidenceindex.Rank(best.Severity)) {
			best, found = rule, true
		}
	}
	return best, found
}

// ListenPort returns the decoy's port from its listen authority, or 0 when
// it is unknown or was chosen by the operating system.
func ListenPort(listen string) int {
	_, value, err := net.SplitHostPort(listen)
	if err != nil {
		return 0
	}
	port, err := strconv.ParseUint(value, 10, 16)
	if err != nil {
		return 0
	}
	return int(port)
}

// Marshal validates and maps one native envelope. It performs no I/O. The
// source, rules, severity and action come from the bounded projection every
// reader shares; no other observation field is interpreted.
func Marshal(e event.Envelope) ([]byte, error) {
	if err := e.Validate(); err != nil {
		return nil, fmt.Errorf("map ECS-compatible evidence: %w", err)
	}
	summary, _, _ := evidenceindex.Project(e)
	return json.Marshal(mapped(e, summary))
}

// MarshalNode maps an envelope that was already validated and projected, and
// names the node that recorded it.
func MarshalNode(e event.Envelope, summary evidenceindex.Summary, node string) ([]byte, error) {
	d := mapped(e, summary)
	return json.Marshal(nodeDocument{
		Timestamp: d.Timestamp, Native: d.Native, NodeID: node, Destination: d.Destination, ECS: d.ECS, Event: d.Event, Log: d.Log,
		Network: d.Network, Observer: d.Observer, Related: d.Related, Rule: d.Rule, Service: d.Service, Source: d.Source,
	})
}

func mapped(e event.Envelope, summary evidenceindex.Summary) document {
	doc := document{
		Timestamp: e.Time,
		ECS:       ecsFields{Version: TargetECSVersion},
		Event: eventFields{
			Action:   e.Classification,
			Dataset:  "aegismesh.evidence",
			Hash:     e.Integrity.PayloadSHA256,
			ID:       e.ID,
			Kind:     "event",
			Module:   "aegismesh",
			Severity: Severity(summary.Severity),
			Sequence: e.Seq,
		},
		Observer: observerFields{Name: e.Instance, Product: "AegisMesh", Type: "sensor", Vendor: "AegisMesh"},
		Service:  serviceFields{Address: e.Sensor.Listen, Name: e.Sensor.ID, Type: e.Sensor.Kind},
		Native:   nativeFields{MappingVersion: MappingVersion, RuleIDs: summary.RuleIDs, Action: summary.Action, Envelope: e},
	}
	if summary.Source != "" {
		doc.Source = &sourceFields{Address: summary.Source}
		if addr, ok := peeraddr.Parse(summary.Source); ok {
			doc.Source.IP = addr.String()
			doc.Related = &relatedFields{IP: []string{addr.String()}}
		}
	}
	if port := ListenPort(e.Sensor.Listen); port > 0 {
		doc.Destination = &destinationFields{Port: port}
	}
	if rule, ok := PrimaryRule(summary.RuleIDs); ok {
		doc.Rule = &ruleFields{ID: rule.ID, Name: rule.Summary, Category: rule.Family}
	}
	if summary.Severity != "" {
		doc.Log = &logFields{Level: summary.Severity}
	}
	switch e.Sensor.Kind {
	case "http", "mcp", "ssh", "tcp":
		doc.Network = &networkFields{Protocol: e.Sensor.Kind, Transport: "tcp"}
	}
	return doc
}
