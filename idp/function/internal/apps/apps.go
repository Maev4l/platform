// Package apps reads the apps registered in the identity provider.
package apps

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
)

// ParameterName is the SSM parameter listing the registered apps, as JSON
// {"appName": "clientId", ...}.
const ParameterName = "platform.idp.app-clients"

// ParameterGetter is the part of the SSM client that Load needs.
type ParameterGetter interface {
	GetParameter(ctx context.Context, in *ssm.GetParameterInput, opts ...func(*ssm.Options)) (*ssm.GetParameterOutput, error)
}

// Load returns the registered apps: app name -> app client id. An app's approval
// group has the same name as the app.
func Load(ctx context.Context, client ParameterGetter) (map[string]string, error) {
	result, err := client.GetParameter(ctx, &ssm.GetParameterInput{
		Name: aws.String(ParameterName),
	})
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", ParameterName, err)
	}
	// An error rather than a panic: callers have their own way to report it.
	if result.Parameter == nil || result.Parameter.Value == nil {
		return nil, errors.New("read " + ParameterName + ": no value")
	}

	var appToClient map[string]string
	if err := json.Unmarshal([]byte(*result.Parameter.Value), &appToClient); err != nil {
		return nil, fmt.Errorf("parse %s: %w", ParameterName, err)
	}

	return appToClient, nil
}
