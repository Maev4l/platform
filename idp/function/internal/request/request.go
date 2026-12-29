// Package request holds what the function that asks for access and the function
// that applies the decision must agree on, so that the two cannot drift.
package request

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"github.com/Maev4l/platform/notifications"
)

const (
	// The sources identify the requests of this identity provider: decisions
	// carry them back, which is how they reach the right consumer.
	SourceSignUp    = "platform-idp-onboard-users"
	SourceAppAccess = "platform-idp-app-approval"

	ActionApprove = "approve"
	ActionDeny    = "deny"

	// PendingAppsAttribute lists, comma separated, the apps an account waits for.
	// One function records an app there and the other clears it. The shared handler
	// of the sign-in triggers reads and writes the same attribute.
	PendingAppsAttribute = "custom:PendingApps"
)

// Payload is carried by the buttons and comes back with the decision.
type Payload struct {
	Username string `json:"username"`
	App      string `json:"app"`
}

// Encode returns the payload as JSON.
func (p Payload) Encode() string {
	// A struct of two strings cannot fail to marshal.
	b, _ := json.Marshal(p)
	return string(b)
}

// DecodePayload reads a payload back. Both fields are required: a decision
// without a user or an app cannot be applied.
func DecodePayload(raw string) (Payload, error) {
	var p Payload
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		return Payload{}, fmt.Errorf("invalid payload: %w", err)
	}
	if p.Username == "" || p.App == "" {
		return Payload{}, errors.New("invalid payload: username and app are required")
	}
	return p, nil
}

// Buttons returns the Approve and Deny buttons for a request.
func Buttons(email string, p Payload) *notifications.Interactive {
	return &notifications.Interactive{
		CallbackID: email,
		Payload:    p.Encode(),
		Actions: []notifications.Action{
			{ID: ActionApprove, Label: "Approve", Style: "primary"},
			{ID: ActionDeny, Label: "Deny", Style: "danger"},
		},
	}
}

// A replacer works in a single pass, so the "&" of an entity it writes is not
// escaped a second time. "\r\n" is one line break, hence one space.
var codeEscaper = strings.NewReplacer("\r\n", " ", "`", "'", "&", "&amp;", "<", "&lt;", ">", "&gt;")

// visible turns into a space every character that is not printable: line breaks
// and other controls, the Unicode line separators, bidirectional and zero-width
// characters. Some printable ones draw nothing or a blank too (variation
// selectors, the combining grapheme joiner, the Hangul fillers, the Braille
// blank). They become a marker rather than a space, so that an address holding
// one stands out from the address it imitates.
func visible(r rune) rune {
	if !unicode.IsPrint(r) {
		return ' '
	}
	if r == brailleBlank || unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector) {
		return unicode.ReplacementChar
	}
	return r
}

// A symbol as far as Unicode goes, hence in no table of ignorable characters.
const brailleBlank = '\u2800'

// Code formats text as one line of visible inline code. Whoever signs up chooses
// an address, and it must not pass for another part of the message: a line break
// would start a line that looks genuine, a bidirectional override would show the
// text in another order, a backtick would end the code span, and Slack reads
// <...> as a link or a mention even inside one, unless &, < and > are sent as
// entities, which it displays as the characters.
func Code(text string) string {
	return "`" + strings.Map(visible, codeEscaper.Replace(text)) + "`"
}

// A prefix is not enough to recognise a Google account: a password account uses
// its address as username and chooses it freely ("google_123@example.com").
// Only the provider prefix followed by the numeric subject is Google's.
var googleUsername = regexp.MustCompile(`(?i)^google_[0-9]+$`)

// SignIn tells the admin how far to trust the address: the pool never verifies
// the one of a password account.
func SignIn(username string) string {
	if googleUsername.MatchString(username) {
		return "Google"
	}
	return "password (email not verified)"
}

// lowerASCII lowers the ASCII letters only. The standard library also maps some
// other characters to an ASCII letter (the Kelvin sign to "k", and the long s to
// "s" in EqualFold), so two different addresses would pass for the same one.
func lowerASCII(text string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, text)
}

// UserLines names who a message is about. The buttons act on the username, while
// a password account sets its email to anything, another person's included: the
// username is shown whenever the two differ, so that the admin does not approve
// an account on the strength of an address that is not its own. A Google username
// is an opaque id and its email is the one Google gives. The pool ignores case, so
// a difference in the case of ASCII letters is not one; any other is shown.
func UserLines(email, username string) string {
	lines := "- **User:** " + Code(email)
	if !googleUsername.MatchString(username) && lowerASCII(username) != lowerASCII(email) {
		lines += "\n- **Username:** " + Code(username)
	}
	return lines
}

// AccessRequest builds the message asking the admin for access to an app. An
// empty app means "unknown app": there is no group to add the person to, hence
// no buttons.
func AccessRequest(source, email, username, app string) *notifications.Message {
	appName := app
	if appName == "" {
		appName = "unknown app"
	}

	description := appName + " access request"
	if source == SourceSignUp {
		description = appName + " user sign up"
	}

	message := &notifications.Message{
		Target:            "slack",
		Source:            source,
		SourceDescription: description,
		Content: fmt.Sprintf(
			"# 🔐 Access Request\n\n%s\n- **App:** %s\n- **Sign-in:** %s",
			UserLines(email, username), appName, SignIn(username),
		),
		Format: "markdown",
	}
	if app != "" {
		message.Interactive = Buttons(email, Payload{Username: username, App: app})
	}
	return message
}
