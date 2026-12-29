// Platform IDP approval Lambda - applies the decisions taken on access requests.
package main

import (
	"context"
	"os"
	"time"

	"github.com/aws/aws-lambda-go/lambda"
	"github.com/aws/aws-sdk-go-v2/config"
	cognito "github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/rs/zerolog/log"
	"isnan.eu/idp/internal/apps"
)

// decisionTimeout is shorter than the 10 seconds Lambda gives the function, so
// that a Cognito that does not answer is still reported.
const decisionTimeout = 6 * time.Second

func main() {
	cfg, err := config.LoadDefaultConfig(context.Background(), config.WithRegion(os.Getenv("REGION")))
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to load the AWS configuration")
	}
	ssmClient := ssm.NewFromConfig(cfg)

	a := &approver{
		users: &userPool{client: cognito.NewFromConfig(cfg), poolID: os.Getenv("USER_POOL_ID")},
		// Read for each decision rather than at start-up: a failure then reaches
		// Slack, and a newly registered app is known at once.
		loadApps: func(ctx context.Context) (map[string]string, error) {
			return apps.Load(ctx, ssmClient)
		},
		notify:  (&notifier{client: sns.NewFromConfig(cfg), topicArn: os.Getenv("SNS_TOPIC_ARN")}).Notify,
		timeout: decisionTimeout,
	}

	lambda.Start(a.Handle)
}
