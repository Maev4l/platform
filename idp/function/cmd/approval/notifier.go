package main

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/Maev4l/platform/notifications"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sns"
)

// snsAPI is the part of the SNS client that the notifier needs.
type snsAPI interface {
	Publish(ctx context.Context, in *sns.PublishInput, opts ...func(*sns.Options)) (*sns.PublishOutput, error)
}

// notifier publishes messages on the topic that the alerting service reads.
type notifier struct {
	client   snsAPI
	topicArn string
}

// Notify publishes one message.
func (n *notifier) Notify(ctx context.Context, m *notifications.Message) error {
	body, err := json.Marshal(m)
	if err != nil {
		return fmt.Errorf("encode the message: %w", err)
	}
	if _, err := n.client.Publish(ctx, &sns.PublishInput{
		TopicArn: aws.String(n.topicArn),
		Message:  aws.String(string(body)),
	}); err != nil {
		return fmt.Errorf("publish the message: %w", err)
	}
	return nil
}
