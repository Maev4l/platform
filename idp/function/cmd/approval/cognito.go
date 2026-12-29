package main

import (
	"context"
	"errors"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	cognito "github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider/types"
	"isnan.eu/idp/internal/request"
)

// cognitoAPI is the part of the Cognito client that the adapter needs. Each method
// has the signature of the SDK client.
type cognitoAPI interface {
	AdminGetUser(ctx context.Context, in *cognito.AdminGetUserInput, opts ...func(*cognito.Options)) (*cognito.AdminGetUserOutput, error)
	AdminListGroupsForUser(ctx context.Context, in *cognito.AdminListGroupsForUserInput, opts ...func(*cognito.Options)) (*cognito.AdminListGroupsForUserOutput, error)
	AdminAddUserToGroup(ctx context.Context, in *cognito.AdminAddUserToGroupInput, opts ...func(*cognito.Options)) (*cognito.AdminAddUserToGroupOutput, error)
	AdminUpdateUserAttributes(ctx context.Context, in *cognito.AdminUpdateUserAttributesInput, opts ...func(*cognito.Options)) (*cognito.AdminUpdateUserAttributesOutput, error)
	AdminDeleteUser(ctx context.Context, in *cognito.AdminDeleteUserInput, opts ...func(*cognito.Options)) (*cognito.AdminDeleteUserOutput, error)
}

// userPool is the directory backed by a Cognito user pool.
type userPool struct {
	client cognitoAPI
	poolID string
}

// accountError turns Cognito's answer about a missing account into the error the
// decision rules know, and leaves every other error as it is.
func accountError(err error) error {
	var notFound *types.UserNotFoundException
	if errors.As(err, &notFound) {
		return errUserNotFound
	}
	return err
}

func (p *userPool) User(ctx context.Context, username string) (user, error) {
	account, err := p.client.AdminGetUser(ctx, &cognito.AdminGetUserInput{
		UserPoolId: aws.String(p.poolID),
		Username:   aws.String(username),
	})
	if err != nil {
		return user{}, accountError(err)
	}

	var u user
	for _, attribute := range account.UserAttributes {
		if aws.ToString(attribute.Name) != request.PendingAppsAttribute {
			continue
		}
		for _, name := range strings.Split(aws.ToString(attribute.Value), ",") {
			if name = strings.TrimSpace(name); name != "" {
				u.PendingApps = append(u.PendingApps, name)
			}
		}
	}

	// Every page: an approval missed on a later one would let a denial delete an
	// approved account.
	pages := cognito.NewAdminListGroupsForUserPaginator(p.client, &cognito.AdminListGroupsForUserInput{
		UserPoolId: aws.String(p.poolID),
		Username:   aws.String(username),
	})
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return user{}, accountError(err)
		}
		for _, group := range page.Groups {
			u.Groups = append(u.Groups, aws.ToString(group.GroupName))
		}
	}
	return u, nil
}

func (p *userPool) AddToGroup(ctx context.Context, username, group string) error {
	_, err := p.client.AdminAddUserToGroup(ctx, &cognito.AdminAddUserToGroupInput{
		UserPoolId: aws.String(p.poolID),
		Username:   aws.String(username),
		GroupName:  aws.String(group),
	})
	return accountError(err)
}

// SetPendingApps replaces the whole list. No app is written as an empty value.
func (p *userPool) SetPendingApps(ctx context.Context, username string, apps []string) error {
	_, err := p.client.AdminUpdateUserAttributes(ctx, &cognito.AdminUpdateUserAttributesInput{
		UserPoolId: aws.String(p.poolID),
		Username:   aws.String(username),
		UserAttributes: []types.AttributeType{
			{Name: aws.String(request.PendingAppsAttribute), Value: aws.String(strings.Join(apps, ","))},
		},
	})
	return accountError(err)
}

func (p *userPool) Delete(ctx context.Context, username string) error {
	_, err := p.client.AdminDeleteUser(ctx, &cognito.AdminDeleteUserInput{
		UserPoolId: aws.String(p.poolID),
		Username:   aws.String(username),
	})
	return accountError(err)
}
