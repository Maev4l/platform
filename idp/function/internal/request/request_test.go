package request

import (
	"reflect"
	"strings"
	"testing"

	"github.com/Maev4l/platform/notifications"
)

func TestAccessRequest(t *testing.T) {
	cases := map[string]struct{ source, description string }{
		"sign up":    {SourceSignUp, "visual-resumes user sign up"},
		"app access": {SourceAppAccess, "visual-resumes access request"},
	}
	sources := map[string]string{
		"sign up":    "platform-idp-onboard-users",
		"app access": "platform-idp-app-approval",
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			got := AccessRequest(c.source, "jane@example.com", "jane@example.com", "visual-resumes")
			want := &notifications.Message{
				Target:            "slack",
				Source:            sources[name],
				SourceDescription: c.description,
				Content: "# 🔐 Access Request\n\n- **User:** `jane@example.com`\n- **App:** visual-resumes\n" +
					"- **Sign-in:** password (email not verified)",
				Format: "markdown",
				Interactive: &notifications.Interactive{
					CallbackID: "jane@example.com",
					Payload:    `{"username":"jane@example.com","app":"visual-resumes"}`,
					Actions: []notifications.Action{
						{ID: "approve", Label: "Approve", Style: "primary"},
						{ID: "deny", Label: "Deny", Style: "danger"},
					},
				},
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("got %+v (%+v), want %+v", got, got.Interactive, want)
			}
		})
	}
}

// There is no group to add the person to, so the message offers no action.
func TestAccessRequest_UnknownApp(t *testing.T) {
	got := AccessRequest(SourceSignUp, "jane@example.com", "jane@example.com", "")
	if got.Interactive != nil {
		t.Errorf("interactive = %+v, want nil", got.Interactive)
	}
	if !strings.Contains(got.Content, "- **App:** unknown app") {
		t.Errorf("content does not name the unknown app: %q", got.Content)
	}
	if got.SourceDescription != "unknown app user sign up" {
		t.Errorf("description = %q", got.SourceDescription)
	}
	if strings.Contains(got.Content, "aws cognito-idp") {
		t.Errorf("content still holds a command: %q", got.Content)
	}
}

// A password account chooses its email freely: the message must name the account
// that the buttons act on.
func TestAccessRequest_UsernameDiffersFromEmail(t *testing.T) {
	got := AccessRequest(SourceAppAccess, "trusted@example.com", "attacker`@evil.com", "visual-resumes")
	want := "# 🔐 Access Request\n\n- **User:** `trusted@example.com`\n- **Username:** `attacker'@evil.com`\n" +
		"- **App:** visual-resumes\n- **Sign-in:** password (email not verified)"
	if got.Content != want {
		t.Errorf("content = %q, want %q", got.Content, want)
	}
	if got.Interactive.CallbackID != "trusted@example.com" {
		t.Errorf("callback id = %q, want the email", got.Interactive.CallbackID)
	}
}

func TestUserLines(t *testing.T) {
	const alone = "- **User:** `jane@example.com`"
	cases := map[string]string{
		"jane@example.com": alone,
		"Jane@Example.com": alone,
		"google_42":        alone,
		"mallory@evil.com": alone + "\n- **Username:** `mallory@evil.com`",
		// Only looks like a Google account, so it is shown.
		"google_1@evil.com": alone + "\n- **Username:** `google_1@evil.com`",
	}
	for username, want := range cases {
		if got := UserLines("jane@example.com", username); got != want {
			t.Errorf("UserLines(%q) = %q, want %q", username, got, want)
		}
	}
}

// Unicode case folding maps some other characters to an ASCII letter, which would
// hide that the username is another address.
func TestUserLinesShowsLookalikeUsername(t *testing.T) {
	const email = "jack.smith@example.com"
	for _, username := range []string{
		"jack.\u017fmith@example.com", // long s, folds to "s"
		"jac\u212a.smith@example.com", // Kelvin sign, folds to "k"
	} {
		want := "- **User:** `" + email + "`\n- **Username:** `" + username + "`"
		if got := UserLines(email, username); got != want {
			t.Errorf("UserLines(%+q) = %+q, want %+q", username, got, want)
		}
	}
}

// An invisible character in the username must not make it look like the email.
func TestUserLinesShowsInvisibleDifference(t *testing.T) {
	const email = "jane@example.com"
	for _, c := range []string{"\ufe0f", "\u3164"} {
		username := "jane" + c + "@example.com"
		want := "- **User:** `" + email + "`\n- **Username:** `jane\ufffd@example.com`"
		if got := UserLines(email, username); got != want {
			t.Errorf("UserLines(%+q) = %+q, want %+q", username, got, want)
		}
	}
}

func TestSignIn(t *testing.T) {
	cases := map[string]string{
		"google_123456789":       "Google",
		"Google_123456789":       "Google",
		"jane@example.com":       "password (email not verified)",
		"google_123@example.com": "password (email not verified)",
		"google_":                "password (email not verified)",
	}
	for username, want := range cases {
		if got := SignIn(username); got != want {
			t.Errorf("SignIn(%q) = %q, want %q", username, got, want)
		}
	}
}

func TestCode(t *testing.T) {
	cases := map[string]string{
		"a`b@example.com": "`a'b@example.com`",
		// Slack reads <...> as a link or a mention, even inside a code span.
		`"<https://evil.com|jane@example.com>"@evil.com`: "`\"&lt;https://evil.com|jane@example.com&gt;\"@evil.com`",
		`"<!channel>"@evil.com`:                          "`\"&lt;!channel&gt;\"@evil.com`",
		// An entity typed by the person is shown as typed, not decoded by Slack.
		"a&lt;b@example.com": "`a&amp;lt;b@example.com`",
		// A line break would end the code span and start a line that passes for one
		// of the message. A quoted local part may hold one.
		"\"x\n- **User:** jane\"@evil.com": "`\"x - **User:** jane\"@evil.com`",
		"a\r\nb\rc@example.com":            "`a b c@example.com`",
		// Unicode breaks lines too.
		"a\u2028b\u2029c@example.com": "`a b c@example.com`",
		// A bidirectional override shows the text in another order than it is.
		"a\u202eb@example.com": "`a b@example.com`",
		// Nothing invisible: controls and zero-width characters.
		"a\tb\x00c\u200bd@example.com": "`a b c d@example.com`",
		// Printable, yet they draw nothing or a blank: without a marker two different
		// addresses would look the same.
		"jane\ufe0f@example.com":          "`jane\ufffd@example.com`",          // variation selector
		"jane\U000e0100@example.com":      "`jane\ufffd@example.com`",          // supplementary variation selector
		"jane\u034f@example.com":          "`jane\ufffd@example.com`",          // combining grapheme joiner
		"jane\u115f\u3164\uffa0@evil.com": "`jane\ufffd\ufffd\ufffd@evil.com`", // Hangul fillers
		"jane\u2800@example.com":          "`jane\ufffd@example.com`",          // Braille blank
		// Visible characters outside ASCII are kept.
		"jos\u00e9@example.com": "`jos\u00e9@example.com`",
	}
	for text, want := range cases {
		if got := Code(text); got != want {
			t.Errorf("Code(%+q) = %+q, want %+q", text, got, want)
		}
	}
}

func TestDecodePayload(t *testing.T) {
	want := Payload{Username: "google_42", App: "visual-resumes"}
	got, err := DecodePayload(want.Encode())
	if err != nil || got != want {
		t.Fatalf("round trip = %+v, %v", got, err)
	}

	for _, raw := range []string{"not json", "{}", `{"username":"u"}`, `{"app":"a"}`} {
		if _, err := DecodePayload(raw); err == nil {
			t.Errorf("DecodePayload(%q) returned no error", raw)
		}
	}
}
