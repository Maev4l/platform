package main

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	cognito "github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider/types"
)

const poolID = "eu-central-1_abc"

// fakeCognito answers like the SDK client and keeps what it was asked.
type fakeCognito struct {
	attributes []types.AttributeType
	// pages are the groups of the user, one slice per page of the listing.
	pages [][]string
	err   error
	// groupsErr fails the listing of the groups only, when the page of index
	// groupsErrPage is asked for.
	groupsErr     error
	groupsErrPage int

	added   *cognito.AdminAddUserToGroupInput
	updated *cognito.AdminUpdateUserAttributesInput
	deleted *cognito.AdminDeleteUserInput
}

func (f *fakeCognito) AdminGetUser(_ context.Context, _ *cognito.AdminGetUserInput, _ ...func(*cognito.Options)) (*cognito.AdminGetUserOutput, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &cognito.AdminGetUserOutput{UserAttributes: f.attributes}, nil
}

// The page token is the index of the page, as a single letter.
func (f *fakeCognito) AdminListGroupsForUser(_ context.Context, in *cognito.AdminListGroupsForUserInput, _ ...func(*cognito.Options)) (*cognito.AdminListGroupsForUserOutput, error) {
	if f.err != nil {
		return nil, f.err
	}
	page := 0
	if in.NextToken != nil {
		page = int((*in.NextToken)[0] - 'a')
	}
	if f.groupsErr != nil && page == f.groupsErrPage {
		return nil, f.groupsErr
	}
	out := &cognito.AdminListGroupsForUserOutput{}
	if page < len(f.pages) {
		for _, name := range f.pages[page] {
			out.Groups = append(out.Groups, types.GroupType{GroupName: aws.String(name)})
		}
	}
	if page+1 < len(f.pages) {
		out.NextToken = aws.String(string(rune('a' + page + 1)))
	}
	return out, nil
}

func (f *fakeCognito) AdminAddUserToGroup(_ context.Context, in *cognito.AdminAddUserToGroupInput, _ ...func(*cognito.Options)) (*cognito.AdminAddUserToGroupOutput, error) {
	f.added = in
	return &cognito.AdminAddUserToGroupOutput{}, f.err
}

func (f *fakeCognito) AdminUpdateUserAttributes(_ context.Context, in *cognito.AdminUpdateUserAttributesInput, _ ...func(*cognito.Options)) (*cognito.AdminUpdateUserAttributesOutput, error) {
	f.updated = in
	return &cognito.AdminUpdateUserAttributesOutput{}, f.err
}

func (f *fakeCognito) AdminDeleteUser(_ context.Context, in *cognito.AdminDeleteUserInput, _ ...func(*cognito.Options)) (*cognito.AdminDeleteUserOutput, error) {
	f.deleted = in
	return &cognito.AdminDeleteUserOutput{}, f.err
}

// The SDK client must keep satisfying the interface the adapter is written against.
var _ cognitoAPI = (*cognito.Client)(nil)

func TestUserPool_UserPendingApps(t *testing.T) {
	pending := func(value string) []types.AttributeType {
		return []types.AttributeType{
			{Name: aws.String("email"), Value: aws.String(email)},
			{Name: aws.String("custom:PendingApps"), Value: aws.String(value)},
		}
	}
	tests := map[string]struct {
		attributes []types.AttributeType
		want       []string
	}{
		"two apps": {pending("visual-resumes, cardgames-score"), []string{app, otherApp}},
		"empty":    {pending(""), nil},
		"missing":  {nil, nil},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			pool := &userPool{client: &fakeCognito{attributes: tt.attributes}, poolID: poolID}
			u, err := pool.User(context.Background(), username)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(u.PendingApps, tt.want) {
				t.Errorf("pending apps = %q, want %q", u.PendingApps, tt.want)
			}
		})
	}
}

// An approval that sits on a later page still has to count, or a denial would
// delete an approved account.
func TestUserPool_UserGroupsOfEveryPage(t *testing.T) {
	pool := &userPool{client: &fakeCognito{pages: [][]string{{"eu-central-1_abc_Google"}, {app}}}, poolID: poolID}

	u, err := pool.User(context.Background(), username)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"eu-central-1_abc_Google", app}; !slices.Equal(u.Groups, want) {
		t.Errorf("groups = %q, want %q", u.Groups, want)
	}
}

// A partial list of groups could hide an approval, and a denial would then delete
// an approved account: a failed page fails the whole read.
func TestUserPool_UserGroupsListingFails(t *testing.T) {
	boom := errors.New("boom")
	causes := map[string]struct{ err, want error }{
		"missing account": {&types.UserNotFoundException{}, errUserNotFound},
		"other error":     {boom, boom},
	}
	for name, c := range causes {
		for page := range 2 {
			t.Run(fmt.Sprintf("%s on page %d", name, page+1), func(t *testing.T) {
				client := &fakeCognito{pages: [][]string{{otherApp}, {app}}, groupsErr: c.err, groupsErrPage: page}
				pool := &userPool{client: client, poolID: poolID}

				u, err := pool.User(context.Background(), username)
				if err != c.want {
					t.Errorf("err = %v, want %v", err, c.want)
				}
				if !reflect.DeepEqual(u, user{}) {
					t.Errorf("user = %+v, want none", u)
				}
			})
		}
	}
}

func TestUserPool_AddToGroup(t *testing.T) {
	client := &fakeCognito{}
	pool := &userPool{client: client, poolID: poolID}

	if err := pool.AddToGroup(context.Background(), username, app); err != nil {
		t.Fatal(err)
	}
	want := &cognito.AdminAddUserToGroupInput{
		UserPoolId: aws.String(poolID),
		Username:   aws.String(username),
		GroupName:  aws.String(app),
	}
	if !reflect.DeepEqual(client.added, want) {
		t.Errorf("input = %+v, want %+v", client.added, want)
	}
}

func TestUserPool_SetPendingApps(t *testing.T) {
	tests := map[string]struct {
		apps []string
		want string
	}{
		"one app": {[]string{otherApp}, "cardgames-score"},
		"none":    {[]string{}, ""},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			client := &fakeCognito{}
			pool := &userPool{client: client, poolID: poolID}

			if err := pool.SetPendingApps(context.Background(), username, tt.apps); err != nil {
				t.Fatal(err)
			}
			want := &cognito.AdminUpdateUserAttributesInput{
				UserPoolId: aws.String(poolID),
				Username:   aws.String(username),
				UserAttributes: []types.AttributeType{
					{Name: aws.String("custom:PendingApps"), Value: aws.String(tt.want)},
				},
			}
			if !reflect.DeepEqual(client.updated, want) {
				t.Errorf("input = %+v, want %+v", client.updated, want)
			}
		})
	}
}

func TestUserPool_Delete(t *testing.T) {
	client := &fakeCognito{}
	pool := &userPool{client: client, poolID: poolID}

	if err := pool.Delete(context.Background(), username); err != nil {
		t.Fatal(err)
	}
	want := &cognito.AdminDeleteUserInput{UserPoolId: aws.String(poolID), Username: aws.String(username)}
	if !reflect.DeepEqual(client.deleted, want) {
		t.Errorf("input = %+v, want %+v", client.deleted, want)
	}
}

func TestUserPool_Errors(t *testing.T) {
	methods := map[string]func(*userPool) error{
		"User": func(p *userPool) error {
			_, err := p.User(context.Background(), username)
			return err
		},
		"AddToGroup": func(p *userPool) error { return p.AddToGroup(context.Background(), username, app) },
		"SetPendingApps": func(p *userPool) error {
			return p.SetPendingApps(context.Background(), username, nil)
		},
		"Delete": func(p *userPool) error { return p.Delete(context.Background(), username) },
	}
	boom := errors.New("boom")
	for name, call := range methods {
		t.Run(name, func(t *testing.T) {
			gone := &userPool{client: &fakeCognito{err: &types.UserNotFoundException{}}, poolID: poolID}
			if err := call(gone); !errors.Is(err, errUserNotFound) {
				t.Errorf("missing account: err = %v, want errUserNotFound", err)
			}

			failing := &userPool{client: &fakeCognito{err: boom}, poolID: poolID}
			if err := call(failing); !errors.Is(err, boom) || errors.Is(err, errUserNotFound) {
				t.Errorf("other error: err = %v, want boom", err)
			}
		})
	}
}
