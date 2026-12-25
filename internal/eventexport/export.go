// Package eventexport renders bounded local SIEM files. It has no transport.
package eventexport

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/metaforismo/aegismesh/internal/ecsexport"
	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/peeraddr"
)

const (
	// MaxEvents caps a single export.
	MaxEvents = evidenceindex.AnalysisLimit
	// MaxBytes caps one file. It is measured before the first byte is written.
	MaxBytes = 64 << 20
)

// ErrTooLarge marks a file over MaxBytes.
var ErrTooLarge = fmt.Errorf("event export exceeds %d MiB", MaxBytes>>20)

// Record preserves the authenticated origin separately from native evidence.
type Record = event.OriginEnvelope

// Formats lists the four local file encodings.
func Formats() []string { return []string{"cef", "syslog-rfc5424", "otlp-json", "ecs"} }

// ValidFormat accepts only Formats.
func ValidFormat(format string) bool { return slices.Contains(Formats(), format) }

// Notice says inside the file that it does not hold everything it was asked
// for. All of it is written by this program; nothing is copied from evidence.
type Notice struct {
	// Time stamps the notice: the moment the file reaches back to.
	Time time.Time
	// Reason is a fixed code and Text a plain sentence.
	Reason string
	Text   string
}

// Evidence is a set of records that passed every check, read once for all
// formats. It refers to the records given to Check, which must not change.
type Evidence struct {
	records   []Record
	summaries []evidenceindex.Summary // of the same event as records
}

// Export is a validated file that has not been written yet.
type Export struct {
	*Evidence
	format string
	notice *Notice
	size   int64
}

// Prepare is Open that also measures the file. It keeps no output: the memory
// needed does not grow with the size of the file.
func Prepare(records []Record, format string, notice *Notice) (*Export, error) {
	evidence, err := Check(records)
	if err != nil {
		return nil, err
	}
	return evidence.Prepare(format, notice)
}

// Prepare measures the file these records make in one format.
func (v *Evidence) Prepare(format string, notice *Notice) (*Export, error) {
	out, err := v.open(format, notice)
	if err != nil {
		return nil, err
	}
	out.size, err = out.WriteTo(io.Discard)
	return out, err
}

// Open validates every record, so that nothing is disclosed of evidence that
// fails its integrity check. The file can still turn out to be too large.
func Open(records []Record, format string, notice *Notice) (*Export, error) {
	if !ValidFormat(format) {
		return nil, errors.New("unsupported event format")
	}
	evidence, err := Check(records)
	if err != nil {
		return nil, err
	}
	return evidence.open(format, notice)
}

func (v *Evidence) open(format string, notice *Notice) (*Export, error) {
	if !ValidFormat(format) {
		return nil, errors.New("unsupported event format")
	}
	if format == "otlp-json" {
		for _, record := range v.records {
			if at := record.Envelope.Time; at.Before(time.Unix(0, 0)) || at.After(time.Unix(0, math.MaxInt64)) {
				return nil, errors.New("event timestamp outside supported OTLP nanosecond range")
			}
		}
	}
	return &Export{Evidence: v, format: format, notice: notice}, nil
}

// Check validates and reads every record once. The formats of one selection
// share the result.
func Check(records []Record) (*Evidence, error) {
	if len(records) > MaxEvents {
		return nil, fmt.Errorf("event export exceeds %d events", MaxEvents)
	}
	records = append([]Record{}, records...)
	slices.SortFunc(records, func(a, b Record) int {
		return cmp.Or(a.Envelope.Time.Compare(b.Envelope.Time), strings.Compare(a.NodeID, b.NodeID), strings.Compare(a.Envelope.ID, b.Envelope.ID))
	})
	summaries := make([]evidenceindex.Summary, len(records))
	for i, record := range records {
		e := record.Envelope
		if e.Validate() != nil || e.VerifyIntegrity() != nil || !evidenceindex.ValidID(e.ID) || record.NodeID != "" && record.NodeID != "local" && !evidenceindex.ValidID(record.NodeID) {
			return nil, errors.New("invalid event export evidence")
		}
		summaries[i], _, _ = evidenceindex.Project(e)
	}
	return &Evidence{records: records, summaries: summaries}, nil
}

// Size is the exact length of a file from Prepare.
func (x *Export) Size() int64 { return x.size }

// Render is Prepare and WriteTo into memory.
func Render(records []Record, format string) ([]byte, error) {
	export, err := Prepare(records, format, nil)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	out.Grow(int(export.size))
	if _, err := export.WriteTo(&out); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

const (
	otlpStart = `{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"aegismesh"}}%s]},"scopeLogs":[{"logRecords":[`
	otlpEnd   = `],"scope":{"name":"aegismesh.eventexport"}}]}]}` + "\n"
)

// WriteTo writes the file record by record. The output is the same every time.
func (x *Export) WriteTo(w io.Writer) (int64, error) {
	size := int64(0)
	write := func(body []byte) error {
		if size += int64(len(body)); size > MaxBytes {
			return ErrTooLarge
		}
		_, err := w.Write(body)
		return err
	}
	start, err := x.head()
	if err != nil {
		return size, err
	}
	if err := write(start); err != nil {
		return size, err
	}
	for i, record := range x.records {
		body, err := x.record(record, x.summaries[i])
		if err != nil {
			return size, err
		}
		if x.format == "otlp-json" && i > 0 {
			body = append([]byte{','}, body...)
		}
		if err := write(body); err != nil {
			return size, err
		}
	}
	if x.format == "otlp-json" {
		return size, write([]byte(otlpEnd))
	}
	return size, nil
}

// head is what comes before the first record: the notice, if there is one, in
// the form the format has for it.
func (x *Export) head() ([]byte, error) {
	n := x.notice
	if n == nil {
		if x.format == "otlp-json" {
			return fmt.Appendf(nil, otlpStart, ""), nil
		}
		return nil, nil
	}
	at := n.Time.UTC()
	switch x.format {
	case "cef":
		return fmt.Appendf(nil, "CEF:0|AegisMesh|AegisMesh|1|export_incomplete|This file does not cover the whole period|0|rt=%d reason=%s msg=%s\n", at.UnixMilli(), cefValue(n.Reason), cefValue(n.Text)), nil
	case "syslog-rfc5424":
		return fmt.Appendf(nil, "<134>1 %s - AegisMesh - export_incomplete [aegismesh@32473 reason=\"%s\"] %s\n", at.Format(syslogTime), structured(n.Reason), line(n.Text)), nil
	case "ecs":
		body, err := json.Marshal(map[string]any{
			"@timestamp": at, "ecs": map[string]string{"version": ecsexport.TargetECSVersion}, "message": n.Text,
			"event": map[string]string{"kind": "state", "module": "aegismesh", "dataset": "aegismesh.export", "action": "export_incomplete", "reason": n.Reason},
		})
		return append(body, '\n'), err
	default:
		extra := []byte{}
		for _, kv := range [][2]string{{"aegismesh.export.incomplete", n.Reason}, {"aegismesh.export.note", n.Text}} {
			body, err := json.Marshal(map[string]any{"key": kv[0], "value": map[string]string{"stringValue": kv[1]}})
			if err != nil {
				return nil, err
			}
			extra = append(append(extra, ','), body...)
		}
		return fmt.Appendf(nil, otlpStart, extra), nil
	}
}

const syslogTime = "2006-01-02T15:04:05.000000Z07:00"

func (x *Export) record(record Record, summary evidenceindex.Summary) ([]byte, error) {
	e := record.Envelope
	node := record.NodeID
	if node == "" {
		node = "local"
	}
	severity, _, syslog, otlp := severity(summary.Severity)
	switch x.format {
	case "cef":
		return []byte(cefRecord(e, summary, node)), nil
	case "syslog-rfc5424":
		return fmt.Appendf(nil, "<%d>1 %s - AegisMesh - observation [aegismesh@32473 event_id=\"%s\" node_id=\"%s\" sensor_id=\"%s\" source=\"%s\" severity=\"%s\" rule_ids=\"%s\"] %s\n", 128+syslog, e.Time.UTC().Format(syslogTime), structured(e.ID), structured(node), structured(e.Sensor.ID), structured(summary.Source), severity, structured(strings.Join(summary.RuleIDs, ",")), line(summary.Summary)), nil
	case "ecs":
		body, err := ecsexport.MarshalNode(e, summary, node)
		return append(body, '\n'), err
	default:
		attributes := []any{}
		for _, kv := range [][2]string{{"event.id", e.ID}, {"aegismesh.node_id", node}, {"sensor.id", e.Sensor.ID}, {"source.address", summary.Source}, {"event.action", e.Classification}, {"rule.ids", strings.Join(summary.RuleIDs, ",")}} {
			attributes = append(attributes, map[string]any{"key": kv[0], "value": map[string]string{"stringValue": kv[1]}})
		}
		return json.Marshal(map[string]any{"timeUnixNano": strconv.FormatInt(e.Time.UnixNano(), 10), "severityNumber": otlp, "severityText": severity, "body": map[string]string{"stringValue": summary.Summary}, "attributes": attributes})
	}
}

// cefRecord maps one observation to the CEF dictionary (ArcSight Common Event
// Format, version 25). The header holds only catalog text and fixed words;
// text a visitor controls appears in escaped extension values alone.
func cefRecord(e event.Envelope, summary evidenceindex.Summary, node string) string {
	class, name := e.Classification, "Decoy interaction"
	switch e.Classification {
	case event.ClassificationCanaryHit:
		name = "Decoy tool called"
	case event.ClassificationCorrelationSignal:
		name = "Correlation signal"
	}
	if rule, ok := ecsexport.PrimaryRule(summary.RuleIDs); ok {
		class, name = rule.ID, rule.Summary
	}
	fields := []string{"rt=" + strconv.FormatInt(e.Time.UnixMilli(), 10), "externalId=" + cefValue(e.ID)}
	add := func(key, value string) {
		if value != "" {
			fields = append(fields, key+"="+cefValue(value))
		}
	}
	// src is defined as an IPv4 address; an IPv6 source belongs in c6a2 with
	// exactly this label. Anything else stays in cs3 only.
	if addr, ok := peeraddr.Parse(summary.Source); ok && addr.Is4() {
		add("src", addr.String())
	} else if ok {
		add("c6a2Label", "Source IPv6 Address")
		add("c6a2", addr.String())
	}
	if port := ecsexport.ListenPort(e.Sensor.Listen); port > 0 {
		add("dpt", strconv.Itoa(port))
	}
	switch e.Sensor.Kind {
	case "http", "mcp", "ssh":
		add("app", strings.ToUpper(e.Sensor.Kind))
		add("proto", "TCP")
	case "tcp":
		add("proto", "TCP")
	}
	add("act", summary.Action)
	add("cat", e.Classification)
	add("deviceExternalId", e.Instance)
	fields = append(fields,
		"cs1Label=node_id", "cs1="+cefValue(node),
		"cs2Label=sensor_id", "cs2="+cefValue(e.Sensor.ID),
		"cs3Label=source", "cs3="+cefValue(summary.Source),
		"cs4Label=rule_ids", "cs4="+cefValue(strings.Join(summary.RuleIDs, ",")),
		"msg="+cefValue(summary.Summary))
	return fmt.Sprintf("CEF:0|AegisMesh|AegisMesh|1|%s|%s|%d|%s\n", cefHeader(class), cefHeader(name), ecsexport.Severity(summary.Severity), strings.Join(fields, " "))
}

func severity(value string) (string, int, int, int) {
	cef := ecsexport.Severity(value)
	switch value {
	case "critical":
		return value, cef, 2, 21
	case "high":
		return value, cef, 3, 17
	case "medium":
		return value, cef, 4, 13
	case "low":
		return value, cef, 5, 9
	default:
		return "info", cef, 6, 9
	}
}

// line keeps a value on one line: control and format characters and the
// Unicode line and paragraph separators, which some readers split on, become
// spaces.
func line(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "�"))
}
func cefHeader(s string) string { return strings.NewReplacer(`\`, `\\`, `|`, `\|`).Replace(line(s)) }
func cefValue(s string) string  { return strings.NewReplacer(`\`, `\\`, `=`, `\=`).Replace(line(s)) }
func structured(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, `]`, `\]`).Replace(line(s))
}
