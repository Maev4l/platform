package main

import (
	"errors"
	"fmt"

	"github.com/Maev4l/platform/notifications"
	"isnan.eu/idp/internal/request"
)

// problem builds a message about a decision. It keeps the source of the
// decision, so that the buttons it may carry come back to this function.
func problem(d decision, content string) *notifications.Message {
	return &notifications.Message{
		Target:  "slack",
		Source:  d.Source,
		Content: content,
		Format:  "markdown",
	}
}

// decisionFailed tells the admin that a decision was not applied.
func decisionFailed(d decision, p request.Payload, cause error) *notifications.Message {
	message := problem(d, fmt.Sprintf(
		"# ⚠️ Decision Failed\n\n- **Action:** %s\n%s\n- **App:** %s\n- **Error:** %s",
		d.Action, request.UserLines(d.CallbackID, p.Username), p.App, request.Code(cause.Error()),
	))
	// The buttons offer to try again, which cannot help when the account or the
	// app is gone.
	if !errors.Is(cause, errUserNotFound) && !errors.Is(cause, errAppNotRegistered) {
		message.Interactive = request.Buttons(d.CallbackID, p)
	}
	return message
}

// denyIgnored tells the admin that a denial changed nothing, because removing an
// approved access is not something a button does.
func denyIgnored(d decision, p request.Payload) *notifications.Message {
	return problem(d, fmt.Sprintf(
		"# ℹ️ Deny Ignored\n\n%s\n- **App:** %s\n- **Reason:** already approved for this app",
		request.UserLines(d.CallbackID, p.Username), p.App,
	))
}
