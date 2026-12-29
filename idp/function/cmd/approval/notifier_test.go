package main

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/Maev4l/platform/notifications"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	"isnan.eu/idp/internal/request"
)

// fakeSNS answers like the SDK client and keeps what was published.
type fakeSNS struct {
	published *sns.PublishInput
	err       error
}

func (f *fakeSNS) Publish(_ context.Context, in *sns.PublishInput, _ ...func(*sns.Options)) (*sns.PublishOutput, error) {
	f.published = in
	return &sns.PublishOutput{}, f.err
}

// The SDK client must keep satisfying the interface the notifier is written against.
var _ snsAPI = (*sns.Client)(nil)

func TestNotifier_Notify(t *testing.T) {
	const topic = "arn:aws:sns:eu-central-1:123456789012:alerting-events"
	client := &fakeSNS{}
	n := &notifier{client: client, topicArn: topic}
	message := &notifications.Message{
		Target:      "slack",
		Source:      request.SourceAppAccess,
		Content:     "# Decision Failed",
		Format:      "markdown",
		Interactive: request.Buttons(email, request.Payload{Username: username, App: app}),
	}

	if err := n.Notify(context.Background(), message); err != nil {
		t.Fatal(err)
	}

	if got := aws.ToString(client.published.TopicArn); got != topic {
		t.Errorf("topic = %q, want %q", got, topic)
	}
	var got notifications.Message
	if err := json.Unmarshal([]byte(aws.ToString(client.published.Message)), &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(&got, message) {
		t.Errorf("message = %+v, want %+v", got, *message)
	}
}

func TestNotifier_NotifyError(t *testing.T) {
	boom := errors.New("boom")
	n := &notifier{client: &fakeSNS{err: boom}, topicArn: "arn"}

	if err := n.Notify(context.Background(), &notifications.Message{}); !errors.Is(err, boom) {
		t.Errorf("err = %v, want boom", err)
	}
}
