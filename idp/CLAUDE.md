# Platform IDP - Identity Provider

## Overview

Single Cognito User Pool managing authentication for multiple apps with per-app approval workflow.

## Authentication Flow

- Native signup: email as username, auto-confirmed
- Google OAuth: via Cognito Hosted UI
- Federated users auto-linked to existing native accounts (same email)
- Token TTLs (per app client): access/ID = 60 min, refresh = 1 year (absolute expiry; re-login required yearly or on explicit sign-out, password change, or admin disable). Cognito refresh tokens are non-sliding — using them does not extend their lifetime.

## Approval Workflow

1. A sign-up, or a sign-in to an app (e.g. `cardgames-score`) whose group the user is not in, publishes one request to `alerting-events`; `alerter` shows it in Slack with Approve and Deny buttons
2. The app is recorded in `custom:PendingApps`; while it is there, later sign-ins send nothing (no reminder)
3. Token blocked until the user is added to the group
4. The click comes back on the `alerting-responses` SNS topic to the approval function:
   - Approve: add the user to the app's group, remove the app from `custom:PendingApps`
   - Deny: not remembered, so a later attempt asks again. An account approved for, or pending on, another registered app is kept and only loses this pending app; otherwise it is **deleted**. A user already approved for the app is left untouched ("Deny Ignored")

The pool does not enforce that the username of a password account is its email, and never verifies the email, while a decision acts on the username. Every message about a person therefore also shows the username when it differs from the email (not for Google accounts). Anything a person can choose goes into a message only through `request.UserLines` or `request.Code`, which escape it and keep it on one line of visible characters: Slack reads `<...>` as a link or a mention even inside a code span.

Removing an approved access is manual. A decision that works sends nothing more; one that fails sends "Decision Failed" and is never retried automatically.

A sign-up from an unregistered app client sends a request without buttons (no group to add to). A kept account may not raise a new request while its Cognito browser session (one hour) lasts.

Manual approval, when a message is missed or has no buttons (the username of a Google account is `google_<digits>`, not the email: find it with `list-users`):

```sh
aws cognito-idp list-users --user-pool-id <pool-id> --filter 'email = "<email>"'
aws cognito-idp admin-add-user-to-group --user-pool-id <pool-id> --username <username> --group-name <app>
```

## Functions

| Function                | Code                    | Role                                                         |
| ----------------------- | ----------------------- | ------------------------------------------------------------ |
| Trigger function        | `function/cmd`          | Cognito triggers, behind the public sign-up pages            |
| `platform-idp-approval` | `function/cmd/approval` | Applies the Slack decisions (`infrastructure/approval.tf`)   |

- Two functions so that the public-facing one has no right to approve or delete users.
- `function/internal/request` is the contract between them (sources, actions, button payload, request message); `function/internal/apps` reads the registered apps.
- The approval function only acts on the sources `platform-idp-onboard-users` and `platform-idp-app-approval`, checked in both the SNS filter and the code (the responses topic is shared with other projects). Any message carrying buttons must keep one of them.
- Both SNS topics belong to `alerter`, which must be deployed first.

Commands, from `idp/`: `make backend-build`, `make backend-deploy`, `make infra-validate` (no AWS credentials needed). Tests: `go test ./...` in `function/`.

## Cognito Lambda Triggers

| Trigger            | Purpose                                                                                                  |
| ------------------ | -------------------------------------------------------------------------------------------------------- |
| PreSignUp          | Validate email, reject duplicates, auto-confirm, link federated identities, send the sign-up request     |
| PostConfirmation   | Set custom:Id (UUID); on sign-up confirmation, record the app in PendingApps                             |
| PostAuthentication | Send a request if the user is not approved for the app and it is not already pending                     |
| PreTokenGeneration | Block token if not in app's group, cleanup PendingApps                                                   |

## Custom Attributes

- `custom:Id` - UUID (uppercase, no dashes)
- `custom:PendingApps` - comma-separated list of apps pending approval

## Apps

| App                     | Client                  | Group                   | Sign-in allowed            |
| ----------------------- | ----------------------- | ----------------------- | -------------------------- |
| Card Games Score        | cardgames-score         | cardgames-score         | Google, email and password |
| Visual Resumes          | visual-resumes          | visual-resumes          | Google, email and password |
| Marvel Comics Companion | marvel-comics-companion | marvel-comics-companion | Google only                |

App client IDs stored in single SSM parameter: `platform.idp.app-clients` (JSON map: appName -> clientId)

## Adding a New App

1. Create `aws_cognito_user_pool_client` in cognito.tf
2. Create `aws_cognito_user_group` in cognito.tf, with the same name as the app: approvals rely on it
3. Add entry to `aws_ssm_parameter.app_clients` in cognito.tf
4. Add entry to `aws_cognito_managed_login_branding.default` in cognito.tf: the domain uses managed login, where a client without a style has no sign-in pages

An app that sends `prompt=select_account` with `identity_provider=Google` makes Google show its account list. Only managed login forwards it, not the classic hosted UI.

Example for "my-new-app":

```hcl
resource "aws_cognito_user_pool_client" "my_new_app" {
  name         = "my-new-app"
  user_pool_id = aws_cognito_user_pool.idp.id
  supported_identity_providers         = ["COGNITO", "Google"]
  callback_urls                        = ["https://my-new-app.isnan.eu/auth/callback", "http://localhost:3000/auth/callback"]
  allowed_oauth_flows                  = ["code"]
  allowed_oauth_scopes                 = ["openid", "email", "profile"]
  allowed_oauth_flows_user_pool_client = true
  refresh_token_validity               = 365
  access_token_validity                = 60
  id_token_validity                    = 60
  token_validity_units {
    refresh_token = "days"
    access_token  = "minutes"
    id_token      = "minutes"
  }
  depends_on = [aws_cognito_identity_provider.google]
}

resource "aws_cognito_user_group" "my_new_app" {
  name         = "my-new-app"
  user_pool_id = aws_cognito_user_pool.idp.id
  description  = "Approved users for My New App"
}

# Then add to aws_ssm_parameter.app_clients:
resource "aws_ssm_parameter" "app_clients" {
  value = jsonencode({
    "cardgames-score" = aws_cognito_user_pool_client.cardgames_score.id
    "my-new-app"      = aws_cognito_user_pool_client.my_new_app.id
  })
}
```
