package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Synthetic fixtures only: invented serials, documentation addresses and
// locations. The shape (flat children, attributes on srcloc, hyphenated names,
// a logid entry attribute) follows the PAN-OS log result format.

const logSubmitBody = `<response status="success" code="19"><result><msg><line>query job enqueued with jobid 7</line></msg><job>7</job></result></response>`

const logRunningBody = `<response status="success"><result><job><status>ACT</status><id>7</id></job></result></response>`

func logSubmit() func(url.Values) bool {
	return func(v url.Values) bool { return v.Get("type") == "log" && v.Get("action") == "" }
}

func logGet() func(url.Values) bool {
	return func(v url.Values) bool { return v.Get("type") == "log" && v.Get("action") == "get" }
}

func logFinish() func(url.Values) bool {
	return func(v url.Values) bool { return v.Get("type") == "log" && v.Get("action") == "finish" }
}

const logFinishBody = `<response status='success'><msg>Job has been removed.</msg></response>`

// finishedJobs returns the job ids of the action=finish requests f recorded.
func finishedJobs(f *fakeAPI) []string {
	var ids []string
	for _, v := range f.Requests() {
		if logFinish()(v) {
			ids = append(ids, v.Get("job-id"))
		}
	}
	return ids
}

// pendingOnce matches the first log poll only.
func pendingOnce() func(url.Values) bool {
	var n atomic.Int32
	get := logGet()
	return func(v url.Values) bool { return get(v) && n.Add(1) == 1 }
}

func logFinBody(entries ...string) string {
	return `<response status="success"><result>` +
		`<job><status>FIN</status><id>7</id></job>` +
		`<log><logs count="` + strconv.Itoa(len(entries)) + `" progress="100">` + strings.Join(entries, "") + `</logs></log>` +
		`</result></response>`
}

// logEntryXML builds one synthetic traffic entry.
func logEntryXML(id int, extra string) string {
	return fmt.Sprintf(`<entry logid="%d"><domain>1</domain><receive_time>2030/01/02 03:04:05</receive_time>`+
		`<src>192.0.2.%d</src><dst>198.51.100.7</dst><srcloc code="Exampleland" cc="EX">Exampleland</srcloc>`+
		`<is-logging-service>no</is-logging-service>%s</entry>`, id, id%250, extra)
}

// immediateLogRoutes answers the submit, then every poll with a finished job.
func immediateLogRoutes(entries ...string) []fakeRoute {
	return []fakeRoute{
		{Match: logSubmit(), Body: logSubmitBody},
		{Match: logGet(), Body: logFinBody(entries...)},
	}
}

func shortLogPoll(t *testing.T, interval time.Duration) {
	t.Helper()
	old := logPollInterval
	logPollInterval = interval
	t.Cleanup(func() { logPollInterval = old })
}

type logResult struct {
	LogType   string            `json:"log_type"`
	Skip      int               `json:"skip"`
	Count     int               `json:"count"`
	Entries   []json.RawMessage `json:"entries"`
	NextSkip  *int              `json:"next_skip"`
	Truncated bool              `json:"truncated"`
	Note      string            `json:"note"`
	Unmatched []string          `json:"unmatched_fields"`
}

func decodeLogResult(t *testing.T, res *mcp.CallToolResult) logResult {
	t.Helper()
	if res.IsError {
		t.Fatalf("unexpected error result: %s", textContent(t, res))
	}
	var out logResult
	if err := json.Unmarshal([]byte(textContent(t, res)), &out); err != nil {
		t.Fatalf("result is not JSON: %v", err)
	}
	return out
}

// orderedKeys returns the top-level keys of a JSON object in document order.
func orderedKeys(t *testing.T, raw json.RawMessage) []string {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	if _, err := dec.Token(); err != nil {
		t.Fatal(err)
	}
	var keys []string
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			t.Fatal(err)
		}
		key, _ := k.(string)
		keys = append(keys, key)
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			t.Fatal(err)
		}
	}
	return keys
}

// runLogQuery runs the handler and returns its result, error results included.
func runLogQuery(t *testing.T, d *Deps, in *LogQueryInput) *mcp.CallToolResult {
	t.Helper()
	res, _, err := logQueryHandler(d)(t.Context(), nil, *in)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func logRequests(f *fakeAPI) []url.Values {
	return slices.DeleteFunc(f.Requests(), func(v url.Values) bool { return v.Get("type") != "log" })
}

// assertLogWire checks the requests a log query sent: only type=log, a submit
// with the expected parameters, then polls of job 7 (at least two, so a pending
// status is not terminal).
func assertLogWire(t *testing.T, reqs []url.Values, wantSubmit map[string]string) {
	t.Helper()
	for _, r := range reqs {
		if r.Get("type") != "log" {
			t.Fatalf("log query sent a non-log request: %v", r)
		}
	}
	for k, want := range wantSubmit {
		if got := reqs[0].Get(k); got != want {
			t.Errorf("submit %s = %q, want %q", k, got, want)
		}
	}
	polls := reqs[1:]
	if len(polls) < 2 {
		t.Errorf("polls = %d, want at least 2 (ACT must not be terminal)", len(polls))
	}
	for _, r := range polls {
		if r.Get("action") != "get" || r.Get("job-id") != "7" {
			t.Errorf("poll = %v, want action=get job-id=7", r)
		}
	}
}

func TestLogQuerySubmitPollAndDecode(t *testing.T) {
	shortLogPoll(t, 10*time.Millisecond)
	routes := []fakeRoute{
		{Match: logSubmit(), Body: logSubmitBody},
		{Match: pendingOnce(), Body: logRunningBody},
		{Match: logGet(), Body: logFinBody(
			logEntryXML(11, `<rule>a &amp; b</rule>`),
			logEntryXML(12, ""),
		)},
	}
	d, f := newTestDeps(t, "Panorama", routes...)
	startup := len(f.Requests())

	res := runLogQuery(t, d, &LogQueryInput{LogType: "traffic", Query: "(action eq allow)", Nlogs: 2, Skip: 4})
	out := decodeLogResult(t, res)

	assertLogWire(t, f.Requests()[startup:], map[string]string{
		"log-type": "traffic", "query": "(action eq allow)", "nlogs": "2", "skip": "4", "dir": "backward",
	})
	if out.Count != 2 || len(out.Entries) != 2 || out.NextSkip == nil || *out.NextSkip != 6 {
		t.Fatalf("count=%d entries=%d next_skip=%v, want 2, 2, 6", out.Count, len(out.Entries), out.NextSkip)
	}
	wantKeys := []string{"@logid", "domain", "receive_time", "src", "dst", "srcloc", "srcloc@code", "srcloc@cc", "is-logging-service", "rule"}
	if got := orderedKeys(t, out.Entries[0]); !slices.Equal(got, wantKeys) {
		t.Errorf("entry 0 keys = %v, want %v", got, wantKeys)
	}
	var first map[string]string
	if err := json.Unmarshal(out.Entries[0], &first); err != nil {
		t.Fatal(err)
	}
	if first["@logid"] != "11" || first["rule"] != "a & b" || first["srcloc@cc"] != "EX" || first["srcloc"] != "Exampleland" {
		t.Errorf("entry 0 = %v", first)
	}
	if got := orderedKeys(t, out.Entries[1]); got[0] != "@logid" || len(got) != len(wantKeys)-1 {
		t.Errorf("entry 1 keys = %v", got)
	}
}

func TestLogQueryResultShapes(t *testing.T) {
	cases := []struct {
		name      string
		finBody   string
		nlogs     int
		wantCount int
		wantNext  bool
	}{
		{
			name:    "empty page",
			finBody: `<response status="success"><result><job><status>FIN</status><id>7</id></job><log><logs count="0" progress="0"/></log></result></response>`,
			nlogs:   5,
		},
		{
			name:      "fewer entries than nlogs",
			finBody:   logFinBody(logEntryXML(1, ""), logEntryXML(2, "")),
			nlogs:     5,
			wantCount: 2,
		},
		{
			name:      "full page",
			finBody:   logFinBody(logEntryXML(1, ""), logEntryXML(2, "")),
			nlogs:     2,
			wantCount: 2,
			wantNext:  true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d, _ := newTestDeps(t, "PA-VM",
				fakeRoute{Match: logSubmit(), Body: logSubmitBody},
				fakeRoute{Match: logGet(), Body: c.finBody})
			res := runLogQuery(t, d, &LogQueryInput{LogType: "system", Nlogs: c.nlogs})
			out := decodeLogResult(t, res)
			if out.Count != c.wantCount {
				t.Errorf("count = %d, want %d", out.Count, c.wantCount)
			}
			if (out.NextSkip != nil) != c.wantNext {
				t.Errorf("next_skip = %v, want present=%v", out.NextSkip, c.wantNext)
			}
			var page map[string]json.RawMessage
			if err := json.Unmarshal([]byte(textContent(t, res)), &page); err != nil {
				t.Fatal(err)
			}
			if !bytes.HasPrefix(page["entries"], []byte("[")) {
				t.Errorf("entries must be a JSON array even when empty: %s", textContent(t, res))
			}
		})
	}
}

func TestLogQueryFieldsProjection(t *testing.T) {
	d, _ := newTestDeps(t, "PA-VM", immediateLogRoutes(logEntryXML(1, ""))...)
	res := runLogQuery(t, d, &LogQueryInput{LogType: "traffic", Fields: []string{" srcloc ", "nosuch"}})
	out := decodeLogResult(t, res)
	want := []string{"@logid", "srcloc", "srcloc@code", "srcloc@cc"}
	if got := orderedKeys(t, out.Entries[0]); !slices.Equal(got, want) {
		t.Errorf("projected keys = %v, want %v", got, want)
	}
	if !slices.Equal(out.Unmatched, []string{"nosuch"}) {
		t.Errorf("unmatched_fields = %v, want [nosuch]", out.Unmatched)
	}

	// An attribute key asked for alone still carries one value per repeat of its
	// child, although the child's own field is projected away.
	d3, _ := newTestDeps(t, "PA-VM", immediateLogRoutes(logEntryXML(1, `<m code="A">1</m><m>2</m>`))...)
	out3 := decodeLogResult(t, runLogQuery(t, d3, &LogQueryInput{LogType: "traffic", Fields: []string{"m@code"}}))
	if want := `{"@logid":"1","m@code":["A",""]}`; string(out3.Entries[0]) != want {
		t.Errorf("projected entry = %s, want %s", out3.Entries[0], want)
	}

	// An empty page proves nothing about a name, so it reports nothing unmatched.
	d2, _ := newTestDeps(t, "PA-VM", immediateLogRoutes()...)
	out2 := decodeLogResult(t, runLogQuery(t, d2, &LogQueryInput{LogType: "traffic", Fields: []string{"nosuch"}}))
	if out2.Unmatched != nil {
		t.Errorf("unmatched_fields on an empty page = %v, want none", out2.Unmatched)
	}
}

func TestLogQueryDefaults(t *testing.T) {
	cases := []struct {
		name     string
		in       LogQueryInput
		wantDir  string
		wantLogs string
	}{
		{"omitted nlogs and direction", LogQueryInput{LogType: "url"}, "backward", "50"},
		{"forward direction is sent", LogQueryInput{LogType: "url", Direction: "forward", Nlogs: 7}, "forward", "7"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d, f := newTestDeps(t, "PA-VM", immediateLogRoutes()...)
			decodeLogResult(t, runLogQuery(t, d, &c.in))
			submit := logRequests(f)[0]
			if got := submit.Get("dir"); got != c.wantDir {
				t.Errorf("dir = %q, want %q", got, c.wantDir)
			}
			if got := submit.Get("nlogs"); got != c.wantLogs {
				t.Errorf("nlogs = %q, want %q", got, c.wantLogs)
			}
		})
	}
}

func TestLogQueryInputValidation(t *testing.T) {
	cases := map[string]LogQueryInput{
		"empty log_type":            {},
		"log_type outside the enum": {LogType: "auth"},
		"bad direction":             {LogType: "traffic", Direction: "sideways"},
		"nlogs negative":            {LogType: "traffic", Nlogs: -1},
		"nlogs over the cap":        {LogType: "traffic", Nlogs: 501},
		"skip negative":             {LogType: "traffic", Skip: -1},
		"blank field name":          {LogType: "traffic", Fields: []string{" "}},
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			d, f := newTestDeps(t, "PA-VM", immediateLogRoutes(logEntryXML(1, ""))...)
			res := runLogQuery(t, d, &in)
			if !res.IsError {
				t.Fatalf("must be an input error, got: %s", textContent(t, res))
			}
			if n := len(logRequests(f)); n != 0 {
				t.Fatalf("an invalid query sent %d log request(s)", n)
			}
		})
	}
	t.Run("nlogs at the cap is accepted", func(t *testing.T) {
		d, f := newTestDeps(t, "PA-VM", immediateLogRoutes()...)
		decodeLogResult(t, runLogQuery(t, d, &LogQueryInput{LogType: "config", Nlogs: 500}))
		if got := logRequests(f)[0].Get("nlogs"); got != "500" {
			t.Errorf("nlogs on the wire = %q, want 500", got)
		}
	})
}

// TestLogQueryIntegerArgsInDecimalForm pins that integer arguments written as
// exact decimals or in exponent form ("nlogs": 7.0, "skip": 4e0) decode into the
// int fields through a real session. The arguments are raw JSON because
// json.Marshal of a float64 7 writes "7", which would not exercise this path.
func TestLogQueryIntegerArgsInDecimalForm(t *testing.T) {
	for _, args := range []string{
		`{"log_type":"url","nlogs":7.0,"skip":4.0}`,
		`{"log_type":"url","nlogs":7e0,"skip":4e0}`,
	} {
		t.Run(args, func(t *testing.T) {
			d, f := newTestDeps(t, "PA-VM", immediateLogRoutes()...)
			srv := mcp.NewServer(&mcp.Implementation{Name: "t", Version: "0"}, nil)
			RegisterOpTools(srv, d)
			cs := connectInMemory(t, srv)
			res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{
				Name:      "panos_log_query",
				Arguments: json.RawMessage(args),
			})
			if err != nil {
				t.Fatal(err)
			}
			if res.IsError {
				t.Fatalf("decimal-form integers were rejected: %s", textContent(t, res))
			}
			submit := logRequests(f)[0]
			if got := submit.Get("nlogs"); got != "7" {
				t.Errorf("nlogs on the wire = %q, want 7", got)
			}
			if got := submit.Get("skip"); got != "4" {
				t.Errorf("skip on the wire = %q, want 4", got)
			}
		})
	}
}

func TestLogQueryDeviceErrors(t *testing.T) {
	cases := []struct {
		name      string
		routes    []fakeRoute
		want      string
		wantPolls int
	}{
		{
			name: "filter syntax error on submit",
			routes: []fakeRoute{{Match: logSubmit(),
				Body: `<response status="error" code="17"><msg><line>syntax error at )</line></msg></response>`}},
			want: "syntax error at )",
		},
		{
			name: "illegal parameter on submit",
			routes: []fakeRoute{{Match: logSubmit(),
				Body: `<response status = 'error' code = '400'><result><msg>Illegal value for parameter skip [x]. Should be a number</msg></result></response>`}},
			want: "Illegal value for parameter skip",
		},
		{
			name: "failed job keeps its details",
			routes: []fakeRoute{
				{Match: logSubmit(), Body: logSubmitBody},
				{Match: logGet(), Body: `<response status="success"><result><job><status>FIN</status><result>FAIL</result>` +
					`<details><line>collector disk 100% full</line></details></job></result></response>`},
			},
			want:      "collector disk 100% full",
			wantPolls: 1,
		},
		{
			name: "poll response without a job status",
			routes: []fakeRoute{
				{Match: logSubmit(), Body: logSubmitBody},
				{Match: logGet(), Body: `<response status="success"><result><job><id>7</id></job></result></response>`},
			},
			want:      "no job status",
			wantPolls: 1,
		},
		{
			name: "submit accepted without a job id",
			routes: []fakeRoute{{Match: logSubmit(),
				Body: `<response status="success"><result><msg><line>query accepted</line></msg></result></response>`}},
			want: "no log job id",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d, f := newTestDeps(t, "PA-VM", c.routes...)
			res := runLogQuery(t, d, &LogQueryInput{LogType: "system"})
			if !res.IsError {
				t.Fatalf("must be an error result, got: %s", textContent(t, res))
			}
			if got := textContent(t, res); !strings.Contains(got, c.want) {
				t.Errorf("error = %q, want it to contain %q", got, c.want)
			}
			// A poll that cannot succeed must stop the wait at once: more polls than
			// wantPolls means the loop kept going toward JobWait.
			polls := 0
			for _, r := range logRequests(f) {
				if r.Get("action") == "get" {
					polls++
				}
			}
			if polls != c.wantPolls {
				t.Errorf("polls = %d, want %d", polls, c.wantPolls)
			}
		})
	}
}

func TestLogQueryWaitBounds(t *testing.T) {
	running := []fakeRoute{
		{Match: logSubmit(), Body: logSubmitBody},
		{Match: logGet(), Body: logRunningBody},
	}
	t.Run("own budget expiring is reported as not finished", func(t *testing.T) {
		shortLogPoll(t, 10*time.Millisecond)
		d, _ := newTestDeps(t, "PA-VM", running...)
		d.JobWait = 500 * time.Millisecond
		res := runLogQuery(t, d, &LogQueryInput{LogType: "traffic"})
		got := textContent(t, res)
		if !res.IsError || !strings.Contains(got, "log job 7 was not seen finished") {
			t.Fatalf("want an error naming the unfinished job, got IsError=%v %q", res.IsError, got)
		}
	})
	t.Run("a job finishing in the second half of a short budget is still collected", func(t *testing.T) {
		shortLogPoll(t, time.Minute)
		d, _ := newTestDeps(t, "PA-VM",
			fakeRoute{Match: logSubmit(), Body: logSubmitBody},
			fakeRoute{Match: pendingOnce(), Body: logRunningBody},
			fakeRoute{Match: logGet(), Body: logFinBody(logEntryXML(1, ""))})
		d.JobWait = 2 * time.Second
		out := decodeLogResult(t, runLogQuery(t, d, &LogQueryInput{LogType: "traffic"}))
		if out.Count != 1 {
			t.Errorf("count = %d, want 1", out.Count)
		}
	})
	t.Run("caller deadline is not reported as our budget", func(t *testing.T) {
		shortLogPoll(t, 10*time.Millisecond)
		d, _ := newTestDeps(t, "PA-VM", running...)
		ctx, cancel := context.WithTimeout(t.Context(), 40*time.Millisecond)
		defer cancel()
		res, _, _ := logQueryHandler(d)(ctx, nil, LogQueryInput{LogType: "traffic"})
		got := textContent(t, res)
		if !res.IsError || strings.Contains(got, "not seen finished") {
			t.Fatalf("a caller deadline must be a plain error, got IsError=%v %q", res.IsError, got)
		}
	})
	t.Run("caller cancel during the wait returns promptly", func(t *testing.T) {
		shortLogPoll(t, time.Minute)
		d, _ := newTestDeps(t, "PA-VM", running...)
		d.JobWait = 10 * time.Minute // keeps the poll interval at the full minute
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		// The first poll answers ACT at once, so the cancel lands while the loop
		// waits for the one-minute interval.
		time.AfterFunc(100*time.Millisecond, cancel)
		start := time.Now()
		res, _, _ := logQueryHandler(d)(ctx, nil, LogQueryInput{LogType: "traffic"})
		if elapsed := time.Since(start); elapsed > 30*time.Second {
			t.Fatalf("handler returned after %s, want prompt return on cancel", elapsed)
		}
		got := textContent(t, res)
		if !res.IsError || strings.Contains(got, "not seen finished") {
			t.Fatalf("a caller cancel must be a plain error, got IsError=%v %q", res.IsError, got)
		}
	})
}

// TestLogQueryFinishesAbandonedJob pins that a query whose wait fails before
// the device reports the job finished (its context is done, or a poll failed)
// asks the device to drop the job, and that a job the device reported finished,
// collected or failed, gets no finish request.
func TestLogQueryFinishesAbandonedJob(t *testing.T) {
	submit := fakeRoute{Match: logSubmit(), Body: logSubmitBody}
	running := fakeRoute{Match: logGet(), Body: logRunningBody}
	finish := fakeRoute{Match: logFinish(), Body: logFinishBody}
	pollFails := fakeRoute{Match: logGet(), Body: `<response status="error" code="13"><msg><line>log job poll failed</line></msg></response>`}
	noStatus := fakeRoute{Match: logGet(), Body: `<response status="success"><result><job><id>7</id></job></result></response>`}
	jobFailed := fakeRoute{Match: logGet(), Body: `<response status="success"><result><job><status>FIN</status><result>FAIL</result>` +
		`<details><line>collector disk 100% full</line></details></job></result></response>`}
	cases := []struct {
		name       string
		routes     []fakeRoute
		ctx        func(t *testing.T) (context.Context, fakeRoute)
		wantErr    bool
		wantOwn    bool // reported as our own JobWait running out
		wantFinish []string
		wantWarn   bool
	}{
		{name: "own budget runs out", routes: []fakeRoute{submit, running, finish}, wantErr: true, wantOwn: true, wantFinish: []string{"7"}},
		{name: "caller deadline", routes: []fakeRoute{submit, running, finish}, ctx: deadlineAtFirstPoll, wantErr: true, wantFinish: []string{"7"}},
		{name: "caller cancel", routes: []fakeRoute{submit, running, finish}, ctx: cancelAtFirstPoll, wantErr: true, wantFinish: []string{"7"}},
		// The context is still live when the poll fails, as with a device request
		// that runs into PANOS_REQUEST_TIMEOUT before JobWait.
		{name: "poll fails", routes: []fakeRoute{submit, pollFails, finish}, wantErr: true, wantFinish: []string{"7"}},
		{name: "poll without a job status", routes: []fakeRoute{submit, noStatus, finish}, wantErr: true, wantFinish: []string{"7"}},
		// No finish route: the fake answers the finish with a PAN-OS error.
		{name: "failed finish is only logged", routes: []fakeRoute{submit, running}, wantErr: true, wantOwn: true, wantFinish: []string{"7"}, wantWarn: true},
		{name: "failed job", routes: []fakeRoute{submit, jobFailed, finish}, wantErr: true},
		{name: "collected job", routes: []fakeRoute{submit, {Match: pendingOnce(), Body: logRunningBody}, {Match: logGet(), Body: logFinBody(logEntryXML(1, ""))}, finish}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			shortLogPoll(t, 10*time.Millisecond)
			ctx, routes := t.Context(), c.routes
			if c.ctx != nil {
				var hook fakeRoute
				ctx, hook = c.ctx(t)
				routes = append([]fakeRoute{hook}, routes...)
			}
			d, f := newTestDeps(t, "PA-VM", routes...)
			var logs bytes.Buffer
			d.Logger = slog.New(slog.NewTextHandler(&logs, nil))
			d.JobWait = 500 * time.Millisecond
			if !c.wantOwn {
				d.JobWait = time.Minute // something other than JobWait must end the wait
			}
			res, _, _ := logQueryHandler(d)(ctx, nil, LogQueryInput{LogType: "traffic"})
			if res.IsError != c.wantErr {
				t.Fatalf("IsError = %v, want %v: %q", res.IsError, c.wantErr, textContent(t, res))
			}
			if own := strings.Contains(textContent(t, res), "not seen finished"); own != c.wantOwn {
				t.Errorf("not-seen-finished error = %v, want %v: %q", own, c.wantOwn, textContent(t, res))
			}
			if ids := finishedJobs(f); !slices.Equal(ids, c.wantFinish) {
				t.Errorf("finish requests = %q, want %q", ids, c.wantFinish)
			}
			if warned := strings.Contains(logs.String(), "panos_log_query: finish log job"); warned != c.wantWarn {
				t.Errorf("finish failure logged = %v, want %v: %q", warned, c.wantWarn, logs.String())
			}
		})
	}
}

// cancelAtFirstPoll returns a context and a never-matching route that cancels
// it when the first log poll arrives, so the job id is always known first.
func cancelAtFirstPoll(t *testing.T) (context.Context, fakeRoute) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	get := logGet()
	return ctx, fakeRoute{Match: func(v url.Values) bool {
		if get(v) {
			cancel()
		}
		return false
	}}
}

// deadlineAtFirstPoll returns a context with a deadline and a never-matching
// route that holds the first log poll until that deadline passes, so the wait
// ends on the deadline after the job id is known.
func deadlineAtFirstPoll(t *testing.T) (context.Context, fakeRoute) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	t.Cleanup(cancel)
	get := logGet()
	return ctx, fakeRoute{Match: func(v url.Values) bool {
		if get(v) {
			<-ctx.Done()
		}
		return false
	}}
}

func decodeLogEntryXML(t *testing.T, entryXML string) logEntry {
	t.Helper()
	var w struct {
		Entries []logEntry `xml:"entry"`
	}
	if err := xml.Unmarshal([]byte("<logs>"+entryXML+"</logs>"), &w); err != nil || len(w.Entries) != 1 {
		t.Fatalf("decode: %v (%d entries)", err, len(w.Entries))
	}
	return w.Entries[0]
}

func TestLogEntryDecode(t *testing.T) {
	cases := []struct {
		name string
		xml  string
		want []string
	}{
		{
			name: "flat and attribute fields keep document order",
			xml:  `<entry logid="9"><a>1</a><srcloc code="X" cc="Y">Z</srcloc><b-c>t</b-c></entry>`,
			want: []string{"@logid=9", "a=1", "srcloc=Z", "srcloc@code=X", "srcloc@cc=Y", "b-c=t"},
		},
		{
			name: "entities and CDATA are text",
			xml:  `<entry><a>&lt;x&gt;</a><b><![CDATA[c&d]]></b></entry>`,
			want: []string{"a=<x>", "b=c&d"},
		},
		{
			name: "nested children are kept as raw inner xml",
			xml:  `<entry><n><x>1</x><y>2</y></n></entry>`,
			want: []string{"n=<x>1</x><y>2</y>"},
		},
		{
			name: "duplicate children share one key",
			xml:  `<entry><d>1</d><s>x</s><d>2</d></entry>`,
			want: []string{"d=1|2", "s=x"},
		},
		{
			name: "attributes of a repeated child align by repeat",
			xml:  `<entry><m code="A" t="T">1</m><m>2</m><x>t</x><m code="C" k="K">3</m></entry>`,
			want: []string{"m=1|2|3", "m@code=A||C", "m@t=T||", "x=t", "m@k=||K"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := decodeLogEntryXML(t, c.xml)
			got := make([]string, 0, len(e.fields))
			for _, f := range e.fields {
				got = append(got, f.key+"="+strings.Join(f.values, "|"))
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("fields = %v, want %v", got, c.want)
			}
		})
	}
}

// TestLogEntryRejectsRepeatedAttribute pins that a child carrying one attribute
// name twice fails the decode: with two values from a single repeat, the
// index alignment of a repeated child would shift for every later repeat.
func TestLogEntryRejectsRepeatedAttribute(t *testing.T) {
	var w struct {
		Entries []logEntry `xml:"entry"`
	}
	err := xml.Unmarshal([]byte(`<logs><entry><proto code="1" code="2">v</proto></entry></logs>`), &w)
	if err == nil {
		t.Fatal("decode succeeded, want an error for a repeated attribute")
	}
	if got := err.Error(); !strings.Contains(got, "child proto ") || !strings.Contains(got, "attribute code ") {
		t.Errorf("error = %q, want it to name the child proto and the attribute code", got)
	}
}

func TestEncodeLogEntry(t *testing.T) {
	e := decodeLogEntryXML(t, `<entry><d>1</d><s>x</s><d>2</d></entry>`)
	raw, err := encodeLogEntry(e.fields)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"d":["1","2"],"s":"x"}`; string(raw) != want {
		t.Errorf("encoded = %s, want %s", raw, want)
	}
}

func TestProjectLogFields(t *testing.T) {
	const full = `<entry logid="9"><receive_time>t</receive_time><src>s</src><srcloc code="X" cc="Y">Z</srcloc></entry>`
	cases := []struct {
		name       string
		want       []string
		wantKeys   []string
		wantMissed []string // wanted names that must stay unmatched
	}{
		{
			name:       "identity, wanted fields and their attributes",
			want:       []string{"receive_time", "srcloc", "nosuch"},
			wantKeys:   []string{"@logid", "receive_time", "srcloc", "srcloc@code", "srcloc@cc"},
			wantMissed: []string{"nosuch"},
		},
		{
			name:     "an attribute key keeps only that key",
			want:     []string{"srcloc@cc"},
			wantKeys: []string{"@logid", "srcloc@cc"},
		},
		{
			name:     "an entry attribute counts as matched",
			want:     []string{"@logid"},
			wantKeys: []string{"@logid"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := decodeLogEntryXML(t, full)
			want := map[string]bool{}
			for _, n := range c.want {
				want[n] = true
			}
			matched := map[string]bool{}
			projected := projectLogFields(&e, want, matched)
			keys := make([]string, 0, len(projected))
			for _, f := range projected {
				keys = append(keys, f.key)
			}
			if !slices.Equal(keys, c.wantKeys) {
				t.Errorf("keys = %v, want %v", keys, c.wantKeys)
			}
			for _, n := range c.want {
				if matched[n] != !slices.Contains(c.wantMissed, n) {
					t.Errorf("matched[%q] = %v, want %v", n, matched[n], !slices.Contains(c.wantMissed, n))
				}
			}
		})
	}
}

func bigLogEntry(id, size int) string {
	return logEntryXML(id, "<payload>"+strings.Repeat("x", size)+"</payload>")
}

// bigLogEntries builds entries with a 10 KiB payload each.
func bigLogEntries(from, to int) []string {
	out := make([]string, 0, to-from)
	for i := from; i < to; i++ {
		out = append(out, bigLogEntry(i, 10<<10))
	}
	return out
}

func logIDOf(t *testing.T, raw json.RawMessage) int {
	t.Helper()
	var m map[string]string
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	n, err := strconv.Atoi(m["@logid"])
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// compactBytes sums the compact JSON length of the entries, the unit the budget
// counts.
func compactBytes(t *testing.T, entries []json.RawMessage) int {
	t.Helper()
	sum := 0
	for _, e := range entries {
		var c bytes.Buffer
		if err := json.Compact(&c, e); err != nil {
			t.Fatal(err)
		}
		sum += c.Len()
	}
	return sum
}

func TestLogQueryByteBudgetPaging(t *testing.T) {
	const total = 40
	d, _ := newTestDeps(t, "PA-VM", immediateLogRoutes(bigLogEntries(0, total)...)...)
	out := decodeLogResult(t, runLogQuery(t, d, &LogQueryInput{LogType: "traffic", Nlogs: total}))
	if !out.Truncated || out.Count <= 0 || out.Count >= total || out.NextSkip == nil || *out.NextSkip != out.Count {
		t.Fatalf("truncated=%v count=%d next_skip=%v, want a cut page with next_skip=count", out.Truncated, out.Count, out.NextSkip)
	}
	if !strings.Contains(out.Note, "next_skip") {
		t.Errorf("note = %q, want it to name next_skip", out.Note)
	}
	if sum := compactBytes(t, out.Entries); sum > logResultBudget {
		t.Errorf("entry bytes = %d, over the budget %d", sum, logResultBudget)
	}
	last := logIDOf(t, out.Entries[len(out.Entries)-1])

	// Second page: the device serves the entries after the cut for skip=next_skip.
	k := *out.NextSkip
	d2, f2 := newTestDeps(t, "PA-VM", immediateLogRoutes(bigLogEntries(k, total)...)...)
	out2 := decodeLogResult(t, runLogQuery(t, d2, &LogQueryInput{LogType: "traffic", Nlogs: total, Skip: k}))
	if got := logRequests(f2)[0].Get("skip"); got != strconv.Itoa(k) {
		t.Errorf("second page skip on the wire = %q, want %d", got, k)
	}
	if first := logIDOf(t, out2.Entries[0]); first != last+1 {
		t.Errorf("second page starts at %d, want %d", first, last+1)
	}
	if out2.Truncated || out2.NextSkip != nil {
		t.Errorf("final page: truncated=%v next_skip=%v, want neither", out2.Truncated, out2.NextSkip)
	}
}

func TestLogQueryByteBudgetEdges(t *testing.T) {
	cases := []struct {
		name          string
		entries       []string
		in            LogQueryInput
		wantTruncated bool
		wantCount     int // 0 means any count above zero
		wantNext      int
	}{
		{
			name:      "a single oversized entry is still returned",
			entries:   []string{bigLogEntry(1, 300<<10)},
			in:        LogQueryInput{Nlogs: 1, Skip: 3},
			wantCount: 1,
			wantNext:  4,
		},
		{
			name:          "two oversized entries keep the first and advance",
			entries:       []string{bigLogEntry(1, 300<<10), bigLogEntry(2, 300<<10)},
			in:            LogQueryInput{Nlogs: 2, Skip: 3},
			wantTruncated: true,
			wantCount:     1,
			wantNext:      4,
		},
		{
			name:          "a cut short final page still reports next_skip",
			entries:       bigLogEntries(0, 30),
			in:            LogQueryInput{},
			wantTruncated: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d, _ := newTestDeps(t, "PA-VM", immediateLogRoutes(c.entries...)...)
			c.in.LogType = "traffic"
			out := decodeLogResult(t, runLogQuery(t, d, &c.in))
			if out.Truncated != c.wantTruncated {
				t.Errorf("truncated = %v, want %v", out.Truncated, c.wantTruncated)
			}
			if out.Count == 0 || (c.wantCount != 0 && out.Count != c.wantCount) {
				t.Errorf("count = %d, want %d", out.Count, c.wantCount)
			}
			if out.NextSkip == nil || *out.NextSkip != c.in.Skip+out.Count || (c.wantNext != 0 && *out.NextSkip != c.wantNext) {
				t.Errorf("next_skip = %v, want skip+count (%d)", out.NextSkip, c.wantNext)
			}
		})
	}
}

func TestLogQueryProjectionCoversCutTail(t *testing.T) {
	// The wanted name appears only in the last entry, which the size budget
	// cuts; it still counts as matched for the page.
	entries := bigLogEntries(0, 29)
	entries = append(entries, logEntryXML(29, "<payload>"+strings.Repeat("x", 10<<10)+"</payload><tailonly>1</tailonly>"))
	d, _ := newTestDeps(t, "PA-VM", immediateLogRoutes(entries...)...)
	out := decodeLogResult(t, runLogQuery(t, d, &LogQueryInput{LogType: "traffic", Nlogs: 30, Fields: []string{"payload", "tailonly"}}))
	if !out.Truncated || out.Count >= 30 {
		t.Fatalf("truncated=%v count=%d, want a cut page", out.Truncated, out.Count)
	}
	if len(out.Unmatched) != 0 {
		t.Errorf("unmatched_fields = %v, want none", out.Unmatched)
	}
}

func TestLogQueryTakesNoLock(t *testing.T) {
	d, _ := newTestDeps(t, "PA-VM", immediateLogRoutes(logEntryXML(1, ""))...)
	defer d.LockWrites()()

	done := make(chan *mcp.CallToolResult, 1)
	go func() {
		res, _, _ := logQueryHandler(d)(t.Context(), nil, LogQueryInput{LogType: "traffic"})
		done <- res
	}()
	select {
	case res := <-done:
		decodeLogResult(t, res)
	case <-time.After(5 * time.Second):
		t.Fatal("panos_log_query blocked while the write lock was held")
	}
}

// logTool returns panos_log_query as a client lists it.
func logTool(t *testing.T) *mcp.Tool {
	t.Helper()
	d, _ := newTestDeps(t, "PA-VM")
	s := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	RegisterOpTools(s, d)
	cs := connectInMemory(t, s)
	list, err := cs.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tl := range list.Tools {
		if tl.Name == "panos_log_query" {
			return tl
		}
	}
	t.Fatal("panos_log_query is not listed")
	return nil
}

// logToolSchema returns the input schema of panos_log_query as a client sees it.
func logToolSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	raw, err := json.Marshal(logTool(t).InputSchema)
	if err != nil {
		t.Fatal(err)
	}
	schema := new(jsonschema.Schema)
	if err := json.Unmarshal(raw, schema); err != nil {
		t.Fatal(err)
	}
	return schema
}

// TestLogQueryDescription pins the two figures the tool description states, so
// a swapped or stale Sprintf argument shows up. The literals are the point: when
// a constant changes this fails, and the README paragraph on log queries, which
// names the limit, needs the same edit.
func TestLogQueryDescription(t *testing.T) {
	desc := logTool(t).Description
	for _, want := range []string{"limited to 256 KiB of entry JSON", "At most 5 log queries run at once"} {
		if !strings.Contains(desc, want) {
			t.Errorf("description lacks %q: %s", want, desc)
		}
	}
}

func TestLogQuerySchema(t *testing.T) {
	schema := logToolSchema(t)
	enumOf := func(name string) []string {
		vals := schema.Properties[name].Enum
		out := make([]string, 0, len(vals))
		for _, v := range vals {
			out = append(out, fmt.Sprint(v))
		}
		return out
	}
	if got, want := enumOf("log_type"), []string{"traffic", "threat", "url", "system", "config"}; !slices.Equal(got, want) {
		t.Errorf("log_type enum = %v, want %v", got, want)
	}
	if got, want := enumOf("direction"), []string{"backward", "forward"}; !slices.Equal(got, want) {
		t.Errorf("direction enum = %v, want %v", got, want)
	}
	if !slices.Equal(schema.Required, []string{"log_type"}) {
		t.Errorf("required = %v, want [log_type]", schema.Required)
	}
}

func TestLogQuerySchemaBounds(t *testing.T) {
	schema := logToolSchema(t)
	n := schema.Properties["nlogs"]
	if n.Minimum == nil || *n.Minimum != 1 || n.Maximum == nil || *n.Maximum != 500 {
		t.Errorf("nlogs bounds = %v..%v, want 1..500", n.Minimum, n.Maximum)
	}
	if sk := schema.Properties["skip"]; sk.Minimum == nil || *sk.Minimum != 0 {
		t.Errorf("skip minimum = %v, want 0", sk.Minimum)
	}
}

// TestLogQuerySlotIsFreedOnEveryReturn runs more queries than there are slots, one
// after another on one Deps, for five ways a query can end: a collected page, a
// failed job, an undecodable page, an unrecognized result and a failed submit. A
// path that kept its slot would make a later query fail with the limit error.
// Poll errors, a JobWait timeout and caller cancellation are not rows here; they
// leave through the same deferred release.
func TestLogQuerySlotIsFreedOnEveryReturn(t *testing.T) {
	submit := fakeRoute{Match: logSubmit(), Body: logSubmitBody}
	cases := []struct {
		name   string
		routes []fakeRoute
	}{
		{"collected page", immediateLogRoutes(logEntryXML(1, ""))},
		{"failed job", []fakeRoute{submit, {Match: logGet(), Body: `<response status="success"><result><job><status>FIN</status><result>FAIL</result>` +
			`<details><line>collector disk 100% full</line></details></job></result></response>`}}},
		{"undecodable page", immediateLogRoutes(`<entry><m code="1" code="2">v</m></entry>`)},
		{"unrecognized result", []fakeRoute{submit, {Match: logGet(), Body: `<response status="success"><result><job><status>FIN</status><id>7</id></job><other/></result></response>`}}},
		{"failed submit", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d, _ := newTestDeps(t, "PA-VM", c.routes...)
			for i := range maxLogQueries + 1 {
				res := runLogQuery(t, d, &LogQueryInput{LogType: "traffic"})
				if got := textContent(t, res); strings.Contains(got, "already running") {
					t.Fatalf("query %d hit the limit after earlier queries ended: %s", i+1, got)
				}
			}
		})
	}
}

// gatedLogDevice is a fake device that holds every log poll and finish request
// on a gate and reports each one on a channel, so a test advances by handshakes
// only. The channels are buffered, so a signal never blocks the fake.
type gatedLogDevice struct {
	d               *Deps
	f               *fakeAPI
	arrived         chan struct{} // one per poll that reached the device
	finishing       chan struct{} // one per finish request that reached the device
	releasePolls    func()
	releaseFinishes func()
	calls           []gatedCall // the calls expected to be admitted
}

type gatedCall struct {
	cancel context.CancelFunc
	done   chan *mcp.CallToolResult
}

// guard is a hang breaker: the passing path never waits on it.
func guard() <-chan time.Time { return time.After(10 * time.Second) }

func newGatedLogDevice(t *testing.T) *gatedLogDevice {
	t.Helper()
	const signals = 2*maxLogQueries + 2
	g := &gatedLogDevice{arrived: make(chan struct{}, signals), finishing: make(chan struct{}, signals)}
	pollGate, finishGate := make(chan struct{}), make(chan struct{})
	get, fin := logGet(), logFinish()
	g.d, g.f = newTestDeps(t, "PA-VM",
		fakeRoute{Match: func(v url.Values) bool {
			if !fin(v) {
				return false
			}
			g.finishing <- struct{}{}
			<-finishGate
			return true
		}, Body: logFinishBody},
		fakeRoute{Match: func(v url.Values) bool {
			if !get(v) {
				return false
			}
			g.arrived <- struct{}{}
			<-pollGate
			return true
		}, Body: logRunningBody},
		fakeRoute{Match: logSubmit(), Body: logSubmitBody})
	// A held slot must not run out of JobWait while the test is still driving it.
	g.d.JobWait = time.Minute
	g.releasePolls = sync.OnceFunc(func() { close(pollGate) })
	g.releaseFinishes = sync.OnceFunc(func() { close(finishGate) })
	// Registered after newTestDeps, so it runs before the server's Close, which
	// waits for the gated handlers.
	t.Cleanup(func() { g.releasePolls(); g.releaseFinishes() })
	return g
}

// launch runs one log query in its own goroutine.
func (g *gatedLogDevice) launch(t *testing.T) gatedCall {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	c := gatedCall{cancel: cancel, done: make(chan *mcp.CallToolResult, 1)}
	go func() {
		res, _, _ := logQueryHandler(g.d)(ctx, nil, LogQueryInput{LogType: "traffic"})
		c.done <- res
	}()
	return c
}

// admit starts a call and waits until it is polling the device.
func (g *gatedLogDevice) admit(t *testing.T, what string) {
	t.Helper()
	g.calls = append(g.calls, g.launch(t))
	select {
	case <-g.arrived:
	case <-guard():
		t.Fatalf("%s: no call reached the device poll", what)
	}
}

// assertRejected starts a call that must fail at once with the limit error.
func (g *gatedLogDevice) assertRejected(t *testing.T, what string) {
	t.Helper()
	c := g.launch(t)
	defer c.cancel()
	select {
	case res := <-c.done:
		got := textContent(t, res)
		if !res.IsError || !strings.Contains(got, strconv.Itoa(maxLogQueries)) || !strings.Contains(got, "already running") {
			t.Errorf("%s: IsError=%v %q, want an error naming the limit %d and \"already running\"", what, res.IsError, got, maxLogQueries)
		}
	case <-g.arrived:
		t.Fatalf("%s: the call was admitted and reached the device poll", what)
	case <-guard():
		t.Fatalf("%s: the call neither returned nor reached the device", what)
	}
}

func (g *gatedLogDevice) submits() int {
	n := 0
	for _, v := range g.f.Requests() {
		if logSubmit()(v) {
			n++
		}
	}
	return n
}

// TestLogQueryInFlightLimit pins the cap on log queries in flight: a call over
// it fails at once and sends nothing, the slot is held until the abandoned job
// has been finished, and a call that ends frees its slot.
func TestLogQueryInFlightLimit(t *testing.T) {
	g := newGatedLogDevice(t)
	for range maxLogQueries {
		g.admit(t, "filling the slots")
	}

	g.assertRejected(t, "call over the limit")
	if n := g.submits(); n != maxLogQueries {
		t.Errorf("submit requests = %d, want %d: a rejected call must send nothing", n, maxLogQueries)
	}

	// The cancelled call is stuck in its finish request, and still holds its slot.
	g.calls[0].cancel()
	select {
	case <-g.finishing:
	case <-guard():
		t.Fatal("the cancelled call never sent its finish request")
	}
	g.assertRejected(t, "while the abandoned job is being finished")

	g.releaseFinishes()
	select {
	case res := <-g.calls[0].done:
		if got := textContent(t, res); !res.IsError || strings.Contains(got, "not seen finished") {
			t.Errorf("cancelled call: IsError=%v %q, want a plain error", res.IsError, got)
		}
	case <-guard():
		t.Fatal("the cancelled call did not return once its finish request was answered")
	}
	g.admit(t, "after a call ended")

	// Teardown inside the test body: no handler goroutine outlives it.
	for _, c := range g.calls {
		c.cancel()
	}
	g.releasePolls()
	for _, c := range g.calls[1:] {
		select {
		case <-c.done:
		case <-guard():
			t.Fatal("a call did not return after teardown")
		}
	}
}

// syncBuffer is an io.Writer safe for the SDK's logging transport, which writes
// from a different goroutine than the test. It closes seen when a write
// contains marker.
type syncBuffer struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	marker string
	seen   chan struct{}
	once   sync.Once
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if bytes.Contains(p, []byte(b.marker)) {
		b.once.Do(func() { close(b.seen) })
	}
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// connectLogged connects an in-memory client to srv with the server side wrapped
// in a LoggingTransport that writes to w, and closes both sessions at cleanup.
func connectLogged(t *testing.T, srv *mcp.Server, w io.Writer) *mcp.ClientSession {
	t.Helper()
	clientT, serverT := mcp.NewInMemoryTransports()
	ss, err := srv.Connect(t.Context(), &mcp.LoggingTransport{Transport: serverT, Writer: w}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss.Close() })
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "client", Version: "0"}, nil).Connect(t.Context(), clientT, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

// wideLogEntries builds n entries of the given number of short string fields.
func wideLogEntries(n, fields int) []string {
	out := make([]string, n)
	for i := range out {
		var b strings.Builder
		fmt.Fprintf(&b, `<entry logid="%d">`, i)
		for k := range fields {
			fmt.Fprintf(&b, "<f%d>value-%d-%d-abcdefghij</f%d>", k, i, k, k)
		}
		b.WriteString("</entry>")
		out[i] = b.String()
	}
	return out
}

// resultMessage returns the JSON of the last message a LoggingTransport wrote
// that carries structured content, without the "write: " prefix.
func resultMessage(log string) string {
	var wire string
	for line := range strings.SplitSeq(log, "\n") {
		if strings.HasPrefix(line, "write: ") && strings.Contains(line, `"structuredContent"`) {
			wire = strings.TrimPrefix(line, "write: ")
		}
	}
	return wire
}

// TestLogQueryWireSize pins the documented size of a full reply: the page is
// sent twice as compact JSON (text and structured content), about 2.15 times the
// entry bytes for a full page of typical entries, and the test fails above
// 2.25x. It measures the bytes the SDK writes for the tool result.
func TestLogQueryWireSize(t *testing.T) {
	const entries = 500
	d, _ := newTestDeps(t, "PA-VM", immediateLogRoutes(wideLogEntries(entries, 40)...)...)
	s := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	RegisterOpTools(s, d)

	logs := &syncBuffer{marker: `"structuredContent"`, seen: make(chan struct{})}
	cs := connectLogged(t, s, logs)

	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      "panos_log_query",
		Arguments: map[string]any{"log_type": "traffic", "nlogs": entries},
	})
	if err != nil {
		t.Fatal(err)
	}
	text := textContent(t, res)
	var compacted bytes.Buffer
	if err := json.Compact(&compacted, []byte(text)); err != nil {
		t.Fatal(err)
	}
	if compacted.String() != text {
		t.Error("the text content is not compact JSON")
	}
	var page logResult
	if err := json.Unmarshal([]byte(text), &page); err != nil {
		t.Fatal(err)
	}
	if !page.Truncated {
		t.Fatalf("the fixture must be cut at the budget, got %d entries", page.Count)
	}

	select {
	case <-logs.seen:
	case <-guard():
		t.Fatal("the result message was never written")
	}
	wire := resultMessage(logs.String())
	entryBytes := compactBytes(t, page.Entries)
	if limit := entryBytes * 9 / 4; len(wire) > limit {
		t.Errorf("result message = %d bytes for %d bytes of entries (%.2fx), want at most 2.25x", len(wire), entryBytes, float64(len(wire))/float64(entryBytes))
	}
}
