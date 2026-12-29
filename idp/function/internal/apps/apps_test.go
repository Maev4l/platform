package apps

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/aws/aws-sdk-go-v2/service/ssm/types"
)

type fakeGetter struct {
	value     *string
	err       error
	requested string
}

func (f *fakeGetter) GetParameter(_ context.Context, in *ssm.GetParameterInput, _ ...func(*ssm.Options)) (*ssm.GetParameterOutput, error) {
	f.requested = aws.ToString(in.Name)
	if f.err != nil {
		return nil, f.err
	}
	return &ssm.GetParameterOutput{Parameter: &types.Parameter{Value: f.value}}, nil
}

func TestLoad(t *testing.T) {
	getter := &fakeGetter{value: aws.String(`{"visual-resumes":"c1"}`)}

	got, err := Load(context.Background(), getter)

	want := map[string]string{"visual-resumes": "c1"}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, %v, want %v", got, err, want)
	}
	if getter.requested != "platform.idp.app-clients" {
		t.Fatalf("requested %q", getter.requested)
	}
}

func TestLoad_Errors(t *testing.T) {
	cases := map[string]*fakeGetter{
		"ssm error": {err: errors.New("boom")},
		"nil value": {},
		"not json":  {value: aws.String("not json")},
	}
	for name, getter := range cases {
		t.Run(name, func(t *testing.T) {
			if got, err := Load(context.Background(), getter); err == nil {
				t.Fatalf("got %v, want an error", got)
			}
		})
	}
}
