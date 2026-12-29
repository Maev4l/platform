package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Maev4l/platform/notifications"
	"github.com/aws/aws-lambda-go/events"
	"isnan.eu/idp/internal/request"
)

const (
	email    = "jane@example.com"
	username = "google_42"
	app      = "visual-resumes"
	otherApp = "cardgames-score"
)

// fakeDirectory is a user pool that records the changes asked of it, in order.
type fakeDirectory struct {
	user    user
	changes []string
	// errs makes the method of that name fail.
	errs map[string]error
	// hang makes User wait until its context ends, like a Cognito that does
	// not answer.
	hang bool
}

func (f *fakeDirectory) User(ctx context.Context, _ string) (user, error) {
	if f.hang {
		<-ctx.Done()
		return user{}, ctx.Err()
	}
	return f.user, f.errs["User"]
}

// change records a change only when it succeeds: a refused one does not alter
// the pool.
func (f *fakeDirectory) change(method, description string) error {
	if err := f.errs[method]; err != nil {
		return err
	}
	f.changes = append(f.changes, description)
	return nil
}

func (f *fakeDirectory) AddToGroup(_ context.Context, name, group string) error {
	return f.change("AddToGroup", fmt.Sprintf("AddToGroup %s %s", name, group))
}

func (f *fakeDirectory) SetPendingApps(_ context.Context, name string, apps []string) error {
	return f.change("SetPendingApps", fmt.Sprintf("SetPendingApps %s [%s]", name, strings.Join(apps, ",")))
}

func (f *fakeDirectory) Delete(_ context.Context, name string) error {
	return f.change("Delete", "Delete "+name)
}

func registeredApps(context.Context) (map[string]string, error) {
	return map[string]string{app: "c1", otherApp: "c2"}, nil
}

type sent struct {
	message *notifications.Message
	ctxErr  error
}

// harness runs decisions through an approver wired to fakes.
type harness struct {
	users    *fakeDirectory
	messages []sent
	approver *approver
}

func newHarness(users *fakeDirectory) *harness {
	h := &harness{users: users}
	h.approver = &approver{
		users:    users,
		loadApps: registeredApps,
		notify: func(ctx context.Context, m *notifications.Message) error {
			h.messages = append(h.messages, sent{message: m, ctxErr: ctx.Err()})
			return nil
		},
		timeout: time.Second,
	}
	return h
}

func (h *harness) handle(t *testing.T, bodies ...string) {
	t.Helper()
	var event events.SNSEvent
	for _, body := range bodies {
		event.Records = append(event.Records, events.SNSEventRecord{SNS: events.SNSEntity{Message: body}})
	}
	if err := h.approver.Handle(context.Background(), event); err != nil {
		t.Fatalf("Handle returned %v, want nil", err)
	}
}

func newDecision(action string) decision {
	return decision{
		Source:     request.SourceAppAccess,
		CallbackID: email,
		Action:     action,
		Payload:    request.Payload{Username: username, App: app}.Encode(),
	}
}

func body(t *testing.T, d decision) string {
	t.Helper()
	b, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Kinds of message a decision may produce.
const (
	none          = ""
	failedButtons = "failed with buttons"
	failedFinal   = "failed without buttons"
	ignored       = "deny ignored"
)

func kind(m *notifications.Message) string {
	switch {
	case strings.Contains(m.Content, "Decision Failed") && m.Interactive != nil:
		return failedButtons
	case strings.Contains(m.Content, "Decision Failed"):
		return failedFinal
	case strings.Contains(m.Content, "Deny Ignored"):
		return ignored
	}
	return "unexpected: " + m.Content
}

func (h *harness) check(t *testing.T, changes []string, message string) {
	t.Helper()
	if !reflect.DeepEqual(h.users.changes, changes) {
		t.Errorf("changes = %q, want %q", h.users.changes, changes)
	}
	var got []string
	for _, s := range h.messages {
		got = append(got, kind(s.message))
	}
	var want []string
	if message != none {
		want = []string{message}
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("messages = %q, want %q", got, want)
	}
}

var (
	added   = "AddToGroup google_42 visual-resumes"
	deleted = "Delete google_42"
	errBoom = errors.New("boom")
)

type ruleCase struct {
	name    string
	user    user
	errs    map[string]error
	changes []string
	message string
}

func runRules(t *testing.T, action string, cases []ruleCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(&fakeDirectory{user: c.user, errs: c.errs})
			h.handle(t, body(t, newDecision(action)))
			h.check(t, c.changes, c.message)
		})
	}
}

func TestApprove(t *testing.T) {
	pending := user{PendingApps: []string{app, otherApp}}
	runRules(t, request.ActionApprove, []ruleCase{
		{
			name:    "pending for two apps",
			user:    pending,
			changes: []string{added, "SetPendingApps google_42 [cardgames-score]"},
		},
		{
			name:    "already in the group",
			user:    user{Groups: []string{app}},
			changes: []string{added},
		},
		{
			name:    "SetPendingApps fails",
			user:    pending,
			errs:    map[string]error{"SetPendingApps": errBoom},
			changes: []string{added},
		},
		{
			name:    "User fails",
			errs:    map[string]error{"User": errBoom},
			changes: []string{added},
		},
		{
			name:    "account gone",
			errs:    map[string]error{"AddToGroup": errUserNotFound},
			message: failedFinal,
		},
		{
			name:    "AddToGroup refused",
			errs:    map[string]error{"AddToGroup": errBoom},
			message: failedButtons,
		},
	})
}

func TestApprove_SignUpSource(t *testing.T) {
	h := newHarness(&fakeDirectory{user: user{PendingApps: []string{app, otherApp}}})
	d := newDecision(request.ActionApprove)
	d.Source = request.SourceSignUp
	h.handle(t, body(t, d))
	h.check(t, []string{added, "SetPendingApps google_42 [cardgames-score]"}, none)
}

func TestDeny(t *testing.T) {
	cases := []ruleCase{
		{
			name:    "only this request",
			user:    user{PendingApps: []string{app}},
			changes: []string{deleted},
		},
		{
			name:    "only the Google provider group",
			user:    user{Groups: []string{"eu-central-1_abc_Google"}},
			changes: []string{deleted},
		},
		{
			name:    "pending for an app no longer registered",
			user:    user{PendingApps: []string{app, "retired-app"}},
			changes: []string{deleted},
		},
		{
			name:    "approved for another app",
			user:    user{Groups: []string{otherApp}, PendingApps: []string{app}},
			changes: []string{"SetPendingApps google_42 []"},
		},
		{
			name:    "pending for another app",
			user:    user{PendingApps: []string{app, otherApp}},
			changes: []string{"SetPendingApps google_42 [cardgames-score]"},
		},
		{
			name:    "already approved",
			user:    user{Groups: []string{app}},
			message: ignored,
		},
	}

	// Each call that Deny makes, with an account that leads to it.
	calls := map[string]user{
		"User":           {},
		"Delete":         {PendingApps: []string{app}},
		"SetPendingApps": {PendingApps: []string{app, otherApp}},
	}
	for method, u := range calls {
		cases = append(cases,
			ruleCase{
				name: method + " finds no account",
				user: u,
				errs: map[string]error{method: errUserNotFound},
			},
			ruleCase{
				name:    method + " fails",
				user:    u,
				errs:    map[string]error{method: errBoom},
				message: failedButtons,
			},
		)
	}

	runRules(t, request.ActionDeny, cases)
}

func TestUnregisteredApp(t *testing.T) {
	for _, action := range []string{request.ActionApprove, request.ActionDeny} {
		t.Run(action, func(t *testing.T) {
			h := newHarness(&fakeDirectory{})
			d := newDecision(action)
			d.Payload = request.Payload{Username: username, App: "retired-app"}.Encode()
			h.handle(t, body(t, d))
			h.check(t, nil, failedFinal)
		})
	}
}

func TestAppListUnreadable(t *testing.T) {
	for _, action := range []string{request.ActionApprove, request.ActionDeny} {
		t.Run(action, func(t *testing.T) {
			h := newHarness(&fakeDirectory{})
			h.approver.loadApps = func(context.Context) (map[string]string, error) { return nil, errBoom }
			h.handle(t, body(t, newDecision(action)))
			h.check(t, nil, failedButtons)
		})
	}
}

func TestRefusedDecisions(t *testing.T) {
	cases := map[string]func(d *decision){
		"foreign source":     func(d *decision) { d.Source = "alexandria-onboard-users" },
		"unknown action":     func(d *decision) { d.Action = "reject" },
		"unreadable payload": func(d *decision) { d.Payload = "not json" },
	}
	bodies := map[string]string{"body is not JSON": "not json"}
	for name, change := range cases {
		d := newDecision(request.ActionApprove)
		change(&d)
		bodies[name] = body(t, d)
	}

	for name, raw := range bodies {
		t.Run(name, func(t *testing.T) {
			h := newHarness(&fakeDirectory{})
			h.handle(t, raw)
			h.check(t, nil, none)
		})
	}
}

func TestFailureDoesNotStopTheNextDecision(t *testing.T) {
	h := newHarness(&fakeDirectory{})
	first := newDecision(request.ActionApprove)
	first.Payload = request.Payload{Username: username, App: "retired-app"}.Encode()

	h.handle(t, body(t, first), body(t, newDecision(request.ActionApprove)))

	h.check(t, []string{added}, failedFinal)
}

func TestCognitoHangs(t *testing.T) {
	h := newHarness(&fakeDirectory{hang: true})
	h.approver.timeout = 20 * time.Millisecond

	h.handle(t, body(t, newDecision(request.ActionDeny)))

	h.check(t, nil, failedButtons)
	if len(h.messages) == 1 && h.messages[0].ctxErr != nil {
		t.Errorf("message sent with an ended context: %v", h.messages[0].ctxErr)
	}
}

func TestDecisionFailed(t *testing.T) {
	d := newDecision(request.ActionApprove)
	p := request.Payload{Username: username, App: app}
	want := &notifications.Message{
		Target: "slack",
		Source: "platform-idp-app-approval",
		Content: "# ⚠️ Decision Failed\n\n- **Action:** approve\n- **User:** `jane@example.com`\n" +
			"- **App:** visual-resumes\n- **Error:** `boom`",
		Format:      "markdown",
		Interactive: request.Buttons(email, p),
	}
	if got := decisionFailed(d, p, errBoom); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}

	for _, cause := range []error{
		errUserNotFound,
		errAppNotRegistered,
		fmt.Errorf("wrapped: %w", errUserNotFound),
		fmt.Errorf("wrapped: %w", errAppNotRegistered),
	} {
		if got := decisionFailed(d, p, cause); got.Interactive != nil {
			t.Errorf("%v: got buttons, want none", cause)
		}
	}

	got := decisionFailed(d, p, errors.New("first\nsecond\r\nthird"))
	if !strings.HasSuffix(got.Content, "- **Error:** `first second third`") {
		t.Errorf("line breaks kept: %q", got.Content)
	}
}

func TestDenyIgnored(t *testing.T) {
	want := &notifications.Message{
		Target: "slack",
		Source: "platform-idp-app-approval",
		Content: "# ℹ️ Deny Ignored\n\n- **User:** `jane@example.com`\n" +
			"- **App:** visual-resumes\n- **Reason:** already approved for this app",
		Format: "markdown",
	}
	got := denyIgnored(newDecision(request.ActionDeny), request.Payload{Username: username, App: app})
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

// The message must name the account that the decision acts on, not only the
// email it claims.
func TestProblemMessages_UsernameDiffersFromEmail(t *testing.T) {
	p := request.Payload{Username: "mallory@evil.com", App: app}
	lines := "- **User:** `jane@example.com`\n- **Username:** `mallory@evil.com`\n- **App:** visual-resumes\n"
	messages := map[string]*notifications.Message{
		"decision failed": decisionFailed(newDecision(request.ActionApprove), p, errBoom),
		"deny ignored":    denyIgnored(newDecision(request.ActionDeny), p),
	}
	for name, m := range messages {
		if !strings.Contains(m.Content, lines) {
			t.Errorf("%s: content = %q, want it to hold %q", name, m.Content, lines)
		}
	}
}
