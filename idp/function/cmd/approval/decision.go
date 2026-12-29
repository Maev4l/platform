package main

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/Maev4l/platform/notifications"
	"github.com/aws/aws-lambda-go/events"
	"github.com/rs/zerolog/log"
	"isnan.eu/idp/internal/request"
)

var errUserNotFound = errors.New("the account no longer exists")
var errAppNotRegistered = errors.New("the app is not registered")

type user struct {
	Groups      []string
	PendingApps []string
}

// directory is the user pool. Each method returns errUserNotFound when the account is gone.
type directory interface {
	User(ctx context.Context, username string) (user, error)
	AddToGroup(ctx context.Context, username, group string) error
	SetPendingApps(ctx context.Context, username string, apps []string) error
	Delete(ctx context.Context, username string) error
}

// decision is what the alerter responder publishes. The json tags are its contract.
type decision struct {
	Source     string `json:"source"`
	CallbackID string `json:"callbackId"` // email
	Action     string `json:"action"`
	Payload    string `json:"payload"` // request.Payload
}

type approver struct {
	users    directory
	loadApps func(context.Context) (map[string]string, error) // read for each decision
	notify   func(context.Context, *notifications.Message) error
	timeout  time.Duration // for one decision, without the message about its failure
}

// Handle applies the decisions of an event. It always returns nil: an error would
// make Lambda run the decisions again on its own, while the message about a
// failure already lets the admin retry with a click.
func (a *approver) Handle(ctx context.Context, event events.SNSEvent) error {
	for _, record := range event.Records {
		a.decide(ctx, record.SNS.Message)
	}
	return nil
}

// decide checks one decision and applies it. ctx is only used for messages: the
// work has a shorter deadline, so that there is still time left to report that
// Cognito did not answer before Lambda stops the function without a word.
func (a *approver) decide(ctx context.Context, body string) {
	var d decision
	if err := json.Unmarshal([]byte(body), &d); err != nil {
		log.Warn().Err(err).Msg("Ignored a decision that cannot be read")
		return
	}
	logger := log.With().Str("source", d.Source).Str("action", d.Action).Str("email", d.CallbackID).Logger()

	// The subscription filters on the sources too, but this function deletes
	// accounts and does not rely on the infrastructure alone.
	if d.Source != request.SourceSignUp && d.Source != request.SourceAppAccess {
		logger.Warn().Msg("Ignored a decision from a foreign source")
		return
	}
	if d.Action != request.ActionApprove && d.Action != request.ActionDeny {
		logger.Warn().Msg("Ignored an unknown action")
		return
	}
	p, err := request.DecodePayload(d.Payload)
	if err != nil {
		logger.Warn().Err(err).Msg("Ignored a decision that cannot be read")
		return
	}
	logger = logger.With().Str("username", p.Username).Str("app", p.App).Logger()

	workCtx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()

	message, err := a.apply(workCtx, d, p)
	switch {
	case d.Action == request.ActionDeny && errors.Is(err, errUserNotFound):
		// Denying an account that is gone asks for what is already the case.
		logger.Info().Msg("Ignored a denial: the account no longer exists")
		return
	case err != nil:
		logger.Error().Err(err).Msg("Decision failed")
		message = decisionFailed(d, p, err)
	case message != nil:
		logger.Info().Msg("Ignored a denial: already approved for this app")
	default:
		logger.Info().Msg("Decision applied")
	}

	if message == nil {
		return
	}
	if err := a.notify(ctx, message); err != nil {
		logger.Error().Err(err).Str("content", message.Content).Msg("Failed to send a message")
	}
}

// apply runs the rule of the action. It returns a message when the admin must
// know that nothing was changed on purpose.
func (a *approver) apply(ctx context.Context, d decision, p request.Payload) (*notifications.Message, error) {
	// An app's approval group has the same name as the app, so this list is also
	// the list of the groups that count as an approval.
	apps, err := a.loadApps(ctx)
	if err != nil {
		return nil, err
	}
	if _, ok := apps[p.App]; !ok {
		return nil, errAppNotRegistered
	}

	if d.Action == request.ActionApprove {
		return nil, a.approve(ctx, p)
	}
	return a.deny(ctx, d, p, apps)
}

// approve opens the app to the account.
func (a *approver) approve(ctx context.Context, p request.Payload) error {
	if err := a.users.AddToGroup(ctx, p.Username, p.App); err != nil {
		return err
	}

	// The access is granted from here on, so a failure to tidy the pending apps
	// is only logged: the next sign-in cleans that attribute up anyway.
	u, err := a.users.User(ctx, p.Username)
	if err == nil && slices.Contains(u.PendingApps, p.App) {
		err = a.users.SetPendingApps(ctx, p.Username, without(u.PendingApps, p.App))
	}
	if err != nil {
		log.Warn().Err(err).Str("username", p.Username).Str("app", p.App).Msg("Approved, but the pending apps were not updated")
	}
	return nil
}

// deny removes the request, and the account with it when nothing else holds it.
func (a *approver) deny(ctx context.Context, d decision, p request.Payload, apps map[string]string) (*notifications.Message, error) {
	u, err := a.users.User(ctx, p.Username)
	if err != nil {
		return nil, err
	}
	if slices.Contains(u.Groups, p.App) {
		return denyIgnored(d, p), nil
	}

	// Only registered apps keep an account alive: Cognito puts every Google user
	// in a group of its own, and a retired app can no longer be approved.
	registered := func(name string) bool {
		_, ok := apps[name]
		return ok
	}
	others := without(u.PendingApps, p.App)
	if slices.ContainsFunc(u.Groups, registered) || slices.ContainsFunc(others, registered) {
		return nil, a.users.SetPendingApps(ctx, p.Username, others)
	}
	return nil, a.users.Delete(ctx, p.Username)
}

// without returns a copy of apps that does not hold app.
func without(apps []string, app string) []string {
	return slices.DeleteFunc(slices.Clone(apps), func(name string) bool { return name == app })
}
