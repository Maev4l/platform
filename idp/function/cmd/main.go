// Platform IDP Lambda - handles Cognito triggers with per-app approval workflow.
package main

import (
	"context"
	"os"

	"github.com/Maev4l/platform/users-management/pkg/cognito"
	"github.com/aws/aws-lambda-go/lambda"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/rs/zerolog/log"
	"isnan.eu/idp/internal/apps"
)

// loadAppClientConfig reads app client mappings from SSM and builds AppClientConfig.
// Returns map: clientId -> AppConfig
func loadAppClientConfig(ssmClient *ssm.Client) map[string]cognito.AppConfig {
	appToClient, err := apps.Load(context.TODO(), ssmClient)
	if err != nil {
		log.Error().Err(err).Msg("Failed to load app-clients from SSM")
		return make(map[string]cognito.AppConfig)
	}

	// Invert to clientId -> AppConfig
	clientConfig := make(map[string]cognito.AppConfig)
	for appName, clientID := range appToClient {
		clientConfig[clientID] = cognito.AppConfig{
			AppName:       appName,
			ApprovedGroup: appName, // Group name matches app name by convention
		}
		log.Info().Str("app", appName).Str("clientId", clientID).Msg("Loaded app client config")
	}

	return clientConfig
}

func main() {
	handler := cognito.NewHandler()

	// Initialize SSM client and load app client config
	cfg, _ := config.LoadDefaultConfig(context.TODO(), config.WithRegion(os.Getenv("REGION")))
	ssmClient := ssm.NewFromConfig(cfg)
	handler.AppClientConfig = loadAppClientConfig(ssmClient)

	// Must follow the load above: the hook needs the app list.
	handler.GetCustomAttributes = recordPendingApp(handler.AppClientConfig)
	handler.GetNotification = signUpNotification
	handler.ShouldNotifyForApp = appAccessNotification

	lambda.Start(handler.Handle)
}
