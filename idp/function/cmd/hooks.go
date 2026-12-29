package main

import (
	"context"

	"github.com/Maev4l/platform/users-management/pkg/cognito"
	"isnan.eu/idp/internal/request"
)

// signUpNotification asks the admin to let a new account in. appConfig is nil
// when the sign-up comes from an app client that is not registered.
func signUpNotification(_ context.Context, event *cognito.PreSignUpEvent, appConfig *cognito.AppConfig) (*cognito.NotificationPayload, bool) {
	app := ""
	if appConfig != nil {
		app = appConfig.AppName
	}
	// For a native sign-up, event.Email has been overwritten with the username.
	// The attribute is what the account will carry, and the admin must see it,
	// since a caller of SignUp sets it freely. Without it, Email is what remains.
	email := event.UserAttributes["email"]
	if email == "" {
		email = event.Email
	}
	return request.AccessRequest(request.SourceSignUp, email, event.UserName, app), true
}

// appAccessNotification asks the admin to open an app to an existing account.
// The handler only calls it for registered app clients.
func appAccessNotification(_ context.Context, event *cognito.PostAuthenticationEvent, appConfig *cognito.AppConfig) (*cognito.NotificationPayload, bool) {
	return request.AccessRequest(request.SourceAppAccess, event.Email, event.UserName, appConfig.AppName), true
}

// recordPendingApp marks the app as waiting for an answer as soon as the account
// is confirmed. The sign-up already asked the admin, and this attribute is what
// stops the second message at the next sign-in.
func recordPendingApp(clients map[string]cognito.AppConfig) cognito.GetCustomAttributesFunc {
	return func(_ context.Context, event *cognito.PostConfirmationEvent) ([]cognito.Attribute, error) {
		// A forgotten password also ends in a confirmation, but asks for no access:
		// recording it would silence a request that was never sent.
		if event.TriggerSource != "PostConfirmation_ConfirmSignUp" {
			return nil, nil
		}

		// PostConfirmationEvent does not expose the app client, only the raw event does.
		callerContext, _ := event.RawEvent["callerContext"].(map[string]interface{})
		clientID, _ := callerContext["clientId"].(string)
		app, registered := clients[clientID]
		if !registered {
			return nil, nil
		}

		// Never an error: it would break the sign-up.
		return []cognito.Attribute{{Name: request.PendingAppsAttribute, Value: app.AppName}}, nil
	}
}
