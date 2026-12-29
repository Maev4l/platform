package main

import (
	"context"
	"reflect"
	"testing"

	"github.com/Maev4l/platform/users-management/pkg/cognito"
	"isnan.eu/idp/internal/request"
)

var visualResumes = &cognito.AppConfig{AppName: "visual-resumes", ApprovedGroup: "visual-resumes"}

func TestSignUpNotification(t *testing.T) {
	event := &cognito.PreSignUpEvent{UserName: "google_42", Email: "jane@example.com"}

	got, send := signUpNotification(context.Background(), event, visualResumes)

	want := request.AccessRequest(request.SourceSignUp, "jane@example.com", "google_42", "visual-resumes")
	if !send || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, %v, want %+v", got, send, want)
	}
}

func TestSignUpNotification_UnknownApp(t *testing.T) {
	event := &cognito.PreSignUpEvent{UserName: "google_42", Email: "jane@example.com"}

	got, send := signUpNotification(context.Background(), event, nil)

	if !send || got == nil || got.Interactive != nil {
		t.Fatalf("got %+v, %v, want a message without buttons", got, send)
	}
}

// A native sign-up reaches the hook with Email overwritten by the username: the
// email the account will really have is only in the attributes.
func TestSignUpNotification_EmailAttributeDiffersFromUsername(t *testing.T) {
	event := &cognito.PreSignUpEvent{
		UserName:       "mallory@evil.com",
		Email:          "mallory@evil.com",
		UserAttributes: map[string]string{"email": "victim@example.com"},
	}

	got, send := signUpNotification(context.Background(), event, visualResumes)

	want := request.AccessRequest(request.SourceSignUp, "victim@example.com", "mallory@evil.com", "visual-resumes")
	if !send || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, %v, want %+v", got, send, want)
	}
}

func TestAppAccessNotification(t *testing.T) {
	event := &cognito.PostAuthenticationEvent{UserName: "google_42", Email: "jane@example.com"}

	got, send := appAccessNotification(context.Background(), event, visualResumes)

	want := request.AccessRequest(request.SourceAppAccess, "jane@example.com", "google_42", "visual-resumes")
	if !send || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, %v, want %+v", got, send, want)
	}
}

func TestRecordPendingApp(t *testing.T) {
	hook := recordPendingApp(map[string]cognito.AppConfig{"c1": *visualResumes})
	from := func(clientID string) map[string]interface{} {
		return map[string]interface{}{"callerContext": map[string]interface{}{"clientId": clientID}}
	}
	recorded := []cognito.Attribute{{Name: "custom:PendingApps", Value: "visual-resumes"}}

	cases := []struct {
		name    string
		trigger string
		raw     map[string]interface{}
		want    []cognito.Attribute
	}{
		{"registered app", "PostConfirmation_ConfirmSignUp", from("c1"), recorded},
		{"unknown app", "PostConfirmation_ConfirmSignUp", from("other"), nil},
		{"no caller context", "PostConfirmation_ConfirmSignUp", map[string]interface{}{}, nil},
		{"forgotten password", "PostConfirmation_ConfirmForgotPassword", from("c1"), nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			event := &cognito.PostConfirmationEvent{TriggerSource: c.trigger, RawEvent: c.raw}

			got, err := hook(context.Background(), event)

			if err != nil || !reflect.DeepEqual(got, c.want) {
				t.Fatalf("got %v, %v, want %v", got, err, c.want)
			}
		})
	}
}
