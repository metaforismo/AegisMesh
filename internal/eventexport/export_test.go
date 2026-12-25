package eventexport

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/metaforismo/aegismesh/internal/ecsexport"
	"github.com/metaforismo/aegismesh/internal/event"
)

func fixture() Record {
	body := json.RawMessage(`{"remote_host":"192.0.2.4","method":"GET","path":"/a|b=c\\d\n\"]","detection":{"findings":[{"rule_id":"PI-001"}]}}`)
	return Record{
		NodeID: "local",
		Envelope: event.Envelope{
			Schema:   event.SchemaV1,
			ID:       strings.Repeat("a", 32),
			Seq:      1,
			Time:     time.Date(2026, 11, 22, 12, 0, 0, 123456789, time.UTC),
			Instance: "synthetic",
			Sensor: event.SensorRef{
				ID:   "synthetic",
				Kind: "http",
			},
			Classification: event.ClassificationInteraction,
			Observation:    body,
			Integrity: event.Integrity{
				Algorithm:     "sha256",
				PayloadSHA256: event.SHA256Hex(body),
			},
		},
	}
}

func TestFormatGoldensAndDeterminism(t *testing.T) {
	for _, format := range []string{"cef", "syslog-rfc5424", "otlp-json", "ecs"} {
		t.Run(format, func(t *testing.T) {
			body, err := Render([]Record{fixture()}, format)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join("testdata", format+".golden")
			if os.Getenv("AEGISMESH_UPDATE_EVENT_GOLDENS") == "1" {
				if err := os.MkdirAll("testdata", 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, body, 0600); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(body, want) {
				t.Fatalf("golden drift: %v\n%s", err, body)
			}
			again, err := Render([]Record{fixture()}, format)
			if err != nil || !bytes.Equal(body, again) {
				t.Fatal("nondeterministic")
			}
			if (format == "ecs" || format == "otlp-json") && !json.Valid(body) {
				t.Fatal("invalid JSON")
			}
			if format == "cef" && bytes.Count(body, []byte("\n")) != 1 {
				t.Fatal("CEF record injection")
			}
			if format == "syslog-rfc5424" && (!bytes.HasPrefix(body, []byte("<131>1 ")) || bytes.Count(body, []byte("\n")) != 1) {
				t.Fatal("RFC5424 framing")
			}
		})
	}
}

// TestSignalsLeaveWithTheirSeverity: a signal of AegisMesh itself had severity
// 0 in a SIEM, whatever its rule.
func TestSignalsLeaveWithTheirSeverity(t *testing.T) {
	body := json.RawMessage(`{"rule_id":"COR-008","source_key":"192.0.2.4","summary":"synthetic","source_event_ids":[]}`)
	record := fixture()
	record.Envelope.Classification, record.Envelope.Observation = event.ClassificationCorrelationSignal, body
	record.Envelope.Integrity.PayloadSHA256 = event.SHA256Hex(body)
	for format, want := range map[string][]string{
		"cef": {"|COR-008|", "|10|"}, "syslog-rfc5424": {"<130>1 ", `severity="critical"`},
		"otlp-json": {`"severityNumber":21`, `"severityText":"critical"`}, "ecs": {`"severity":10`, `"level":"critical"`},
	} {
		out, err := Render([]Record{record}, format)
		if err != nil {
			t.Fatal(err)
		}
		for _, part := range want {
			if !bytes.Contains(out, []byte(part)) {
				t.Errorf("%s has no %s: %s", format, part, out)
			}
		}
	}
}

func TestEscapersAndSeverity(t *testing.T) {
	if got := cefHeader(`a|b\c`); got != `a\|b\\c` {
		t.Fatal(got)
	}
	if got := cefValue("a=b\\c\r\n"); got != `a\=b\\c  ` {
		t.Fatal(got)
	}
	if got := structured(`a\"]`); got != `a\\\"\]` {
		t.Fatal(got)
	}
	for _, tc := range []struct {
		in                string
		cef, syslog, otlp int
	}{{"", 0, 6, 9}, {"info", 0, 6, 9}, {"low", 1, 5, 9}, {"medium", 4, 4, 13}, {"high", 7, 3, 17}, {"critical", 10, 2, 21}} {
		_, a, b, c := severity(tc.in)
		if a != tc.cef || b != tc.syslog || c != tc.otlp {
			t.Fatal(tc)
		}
	}
}
func TestFailClosedAndOrdering(t *testing.T) {
	a, b := fixture(), fixture()
	b.Envelope.ID = strings.Repeat("b", 32)
	first, err := Render([]Record{b, a}, "cef")
	if err != nil {
		t.Fatal(err)
	}
	second, _ := Render([]Record{a, b}, "cef")
	if !bytes.Equal(first, second) {
		t.Fatal("order drift")
	}
	for _, tc := range []struct {
		records []Record
		format  string
	}{{[]Record{a}, "invalid"}, {make([]Record, MaxEvents+1), "cef"}} {
		if body, err := Render(tc.records, tc.format); err == nil || len(body) != 0 {
			t.Fatal("partial or invalid export")
		}
	}
	a.Envelope.Integrity.PayloadSHA256 = strings.Repeat("0", 64)
	if body, err := Render([]Record{fixture(), a}, "ecs"); err == nil || len(body) != 0 {
		t.Fatal("integrity failure did not suppress complete output")
	}
}
func FuzzEscapers(f *testing.F) {
	for _, seed := range []string{"plain", "a=b|c\\d", "\"]\\\r\nCEF:0|forged", "\x00\u202e"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 8192 {
			return
		}
		for _, out := range []string{cefHeader(input), cefValue(input), structured(input)} {
			if strings.ContainsAny(out, "\r\n\x00\u2028\u2029\u0085") {
				t.Fatal("record injection")
			}
		}
	})
}

func TestOTLPTimestampAndStagedByteBounds(t *testing.T) {
	e := fixture()
	e.Envelope.Time = time.Date(1900, 1, 1, 0, 0, 0, 0, time.UTC)
	if body, err := Render([]Record{e}, "otlp-json"); err == nil || len(body) != 0 {
		t.Fatal("negative uint64 timestamp emitted")
	}
	e = fixture()
	e.Envelope.Observation = json.RawMessage(`{"static":"` + strings.Repeat("x", 128<<10) + `"}`)
	e.Envelope.Integrity.PayloadSHA256 = event.SHA256Hex(e.Envelope.Observation)
	many := make([]Record, 600)
	for i := range many {
		many[i] = e
	}
	if body, err := Render(many, "ecs"); err == nil || len(body) != 0 {
		t.Fatal("byte limit did not suppress complete output")
	}
}

func sourced(source, extra string) Record {
	r := fixture()
	quoted, _ := json.Marshal(source)
	r.Envelope.Sensor.Listen = "127.0.0.1:8081"
	r.Envelope.Observation = json.RawMessage(`{"remote_host":` + string(quoted) + `,"method":"GET","path":"/v1/models","response":{"status":200}` + extra + `}`)
	r.Envelope.Integrity.PayloadSHA256 = event.SHA256Hex(r.Envelope.Observation)
	return r
}

// TestStandardAddressFields: SIEMs join on src / c6a2 (CEF) and source.ip
// (ECS); a source that is not an address leaves those fields out.
func TestStandardAddressFields(t *testing.T) {
	for _, tc := range []struct{ source, cef, ip string }{
		{"192.0.2.4", " src=192.0.2.4 ", "192.0.2.4"},
		{"::ffff:192.0.2.4", " src=192.0.2.4 ", "192.0.2.4"},
		{"[2001:db8::4]", " c6a2Label=Source IPv6 Address c6a2=2001:db8::4 ", "2001:db8::4"},
		{"fe80::1%en0", "", ""},
		{"host.test", "", ""},
		{"1.2.3.4 src=203.0.113.9", "", ""},
		{"", "", ""},
	} {
		t.Run(tc.source, func(t *testing.T) {
			r := sourced(tc.source, `,"detection":{"action":"tag","findings":[{"rule_id":"LLM-001"},{"rule_id":"HT-001","token_id":"planted-key"}]}`)
			body, err := Render([]Record{r}, "cef")
			if err != nil {
				t.Fatal(err)
			}
			line := string(body)
			if tc.cef != "" && !strings.Contains(line, tc.cef) || tc.cef == "" && (strings.Contains(line, " src=") || strings.Contains(line, "c6a2")) {
				t.Errorf("CEF address: %s", line)
			}
			if !strings.HasPrefix(line, "CEF:0|AegisMesh|AegisMesh|1|HT-001|") || !strings.Contains(line, "|10|") ||
				!strings.Contains(line, " act=tag ") || !strings.Contains(line, " dpt=8081 ") || !strings.Contains(line, " cat=interaction ") {
				t.Errorf("CEF rule, severity or action: %s", line)
			}
			body, err = Render([]Record{r}, "ecs")
			if err != nil {
				t.Fatal(err)
			}
			var doc struct {
				Source *struct {
					Address string `json:"address"`
					IP      string `json:"ip"`
				} `json:"source"`
				Rule struct {
					ID   string `json:"id"`
					Name string `json:"name"`
				} `json:"rule"`
				Event struct {
					Severity int    `json:"severity"`
					Kind     string `json:"kind"`
				} `json:"event"`
				Native struct {
					Envelope event.Envelope `json:"envelope"`
				} `json:"aegismesh"`
			}
			if err := json.Unmarshal(body, &doc); err != nil {
				t.Fatal(err)
			}
			if (doc.Source != nil) != (tc.source != "") || doc.Source != nil && (doc.Source.IP != tc.ip || doc.Source.Address != tc.source) {
				t.Errorf("ECS source: %+v", doc.Source)
			}
			if doc.Rule.ID != "HT-001" || doc.Rule.Name == "" || doc.Event.Severity != 10 || doc.Event.Kind != "event" || !bytes.Equal(doc.Native.Envelope.Observation, r.Envelope.Observation) {
				t.Errorf("ECS rule, severity or envelope: %s", body)
			}
		})
	}
}

// TestCEFStaysOneRecordPerEvent: hostile text can open no header field, no
// extension key and no line, including the Unicode line separators.
func TestCEFStaysOneRecordPerEvent(t *testing.T) {
	hostile := "/a|9|src=203.0.113.9 act=refuse\\\nCEF:0|x|y|1|z|q|10|\u2028src=203.0.113.9\u2029\u0085"
	r := sourced("192.0.2.4", "")
	path, _ := json.Marshal(hostile)
	r.Envelope.Observation = json.RawMessage(`{"remote_host":"192.0.2.4","method":"GET","path":` + string(path) + `}`)
	r.Envelope.Integrity.PayloadSHA256 = event.SHA256Hex(r.Envelope.Observation)
	body, err := Render([]Record{r}, "cef")
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(strings.TrimSuffix(string(body), "\n"), "\r\n\u2028\u2029\u0085") {
		t.Fatalf("line break inside a record: %q", body)
	}
	header := strings.SplitN(string(body), "|", 8)
	if len(header) != 8 || strings.Contains(strings.Join(header[:7], "|"), "203.0.113.9") {
		t.Fatalf("visitor text reached the header: %q", body)
	}
	unescaped := regexp.MustCompile(`(?:^| )(src|act)=`).FindAllStringSubmatch(header[7], -1)
	if len(unescaped) != 1 || !strings.Contains(header[7], " src=192.0.2.4 ") {
		t.Fatalf("forged extension key: %v in %q", unescaped, header[7])
	}
}

// TestNoticeSaysTheFileIsIncomplete: a file that lacks part of its period says
// so in a form its format has, and stays well formed.
func TestNoticeSaysTheFileIsIncomplete(t *testing.T) {
	notice := &Notice{Time: time.Date(2026, 11, 22, 11, 0, 0, 0, time.UTC), Reason: "index_byte_budget", Text: "Events before 2026-11-22T11:00:00Z are missing."}
	for _, format := range []string{"cef", "syslog-rfc5424", "otlp-json", "ecs"} {
		plain, err := Render([]Record{fixture()}, format)
		if err != nil {
			t.Fatal(err)
		}
		export, err := Prepare([]Record{fixture()}, format, notice)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		n, err := export.WriteTo(&out)
		if err != nil || n != export.Size() || n != int64(out.Len()) {
			t.Fatalf("%s: wrote %d of %d: %v", format, n, export.Size(), err)
		}
		if !strings.Contains(out.String(), notice.Text) || !strings.Contains(out.String(), notice.Reason) || bytes.Contains(plain, []byte("incomplete")) {
			t.Errorf("%s: %s", format, out.String())
		}
		if format == "otlp-json" {
			if !json.Valid(out.Bytes()) {
				t.Errorf("invalid JSON: %s", out.String())
			}
		} else if first, rest, _ := strings.Cut(out.String(), "\n"); rest != string(plain) || format == "ecs" && !json.Valid([]byte(first)) {
			t.Errorf("%s: the events changed: %s", format, out.String())
		}
	}
}

type failing struct{ left int }

func (f *failing) Write(p []byte) (int, error) {
	if f.left -= len(p); f.left < 0 {
		return 0, os.ErrDeadlineExceeded
	}
	return len(p), nil
}

func TestWriteStopsAtTheFirstError(t *testing.T) {
	export, err := Prepare([]Record{fixture(), fixture()}, "cef", nil)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := export.WriteTo(&failing{left: 10}); err == nil || n >= export.Size() {
		t.Fatal(n, err)
	}
}

// TestECSRecordKeepsItsBytes: the node id used to be added by decoding the
// finished document and encoding it again; the result must be the same.
func TestECSRecordKeepsItsBytes(t *testing.T) {
	seen := 0
	for _, record := range []Record{fixture(), sourced("[2001:db8::4]", `,"detection":{"action":"tag","findings":[{"rule_id":"HT-001"}]}`), sourced("<&>", "")} {
		single, err := ecsexport.Marshal(record.Envelope)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]json.RawMessage
		if err := json.Unmarshal(single, &doc); err != nil {
			t.Fatal(err)
		}
		doc["aegismesh.node_id"] = json.RawMessage(`"local"`)
		want, _ := json.Marshal(doc)
		record.NodeID = ""
		got, err := Render([]Record{record}, "ecs")
		if err != nil || string(got) != string(want)+"\n" {
			t.Errorf("%v\n%s\n%s", err, got, want)
		}
		seen++
	}
	if seen == 0 {
		t.Fatal("nothing compared")
	}
}
