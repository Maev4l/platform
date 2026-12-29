# IdP access approval from Slack: implementation plan

**Goal:** Approve or deny an `idp` access request with a button in Slack, instead of an AWS command.

**Architecture:** The existing trigger function (`idp/function/cmd`) attaches buttons to its
messages. A second Lambda (`idp/function/cmd/approval`) subscribes to the `alerting-responses`
SNS topic, applies the decision in Cognito, and reports problems on `alerting-events`. What both
functions must agree on (sources, actions, payload, registered apps) lives in
`idp/function/internal`.

**Tech Stack:** Go, zerolog, AWS SDK for Go v2, Terraform with the `terraform-modules` modules.

**Spec:** docs/superpowers/specs/2026-12-29-idp-slack-approval-design.md
**Built:** yes

## Checks

- `make -C idp/function lint`
- `make -C idp backend-build`
- `go -C idp/function test ./...`
- `terraform -chdir=idp/infrastructure fmt -check -recursive`
- `make -C idp infra-validate` (created by Task 5)

## Global Constraints

- Change files under `idp/` only. `alerter`, `notifications` and `users-management` stay as they are.
- `github.com/Maev4l/platform/notifications` v1.2.0; `users-management` stays at v1.3.0; every
  `terraform-modules` reference is `v1.8.1`, like the existing ones.
- Both functions: Go, `arm64`, `provided.al2023`, zip package, hash of the binary and not of the zip.
- Sources: `platform-idp-onboard-users` (new account), `platform-idp-app-approval` (existing account).
- Buttons, in this order: `approve` / "Approve" / `primary`, `deny` / "Deny" / `danger`.
- The trigger function gets no new permission.
- Log with zerolog. Comments are in English and say why.
- When the list of registered apps cannot be read, the trigger function keeps today's behavior
  (log an error, go on with an empty list). Changing that is separate work.
- `README.md` and `idp/CLAUDE.md` are in no task: they are updated once, when every task is done.

## Review Focus

1. A password account named like a Google one (`google_123@example.com`) must show
   "password (email not verified)", never "Google". Test in Task 1.
2. An email address may contain a backtick. It must not break out of its code formatting and
   imitate another line of the message. Test in Task 1.
3. Cognito that hangs must still end in a "Decision Failed" message, not in a function that is
   stopped without a word. Test in Task 3.
4. A waiting request for an app that is no longer registered must not keep a denied account
   alive. Test in Task 3.
5. A user whose groups come in several pages: an approval on the second page still counts, or
   Deny would delete an approved account. Test in Task 4.

## File structure

| File | Responsibility |
| --- | --- |
| `idp/function/internal/request/request.go` | What both functions agree on: sources, actions, payload, buttons, request message |
| `idp/function/internal/apps/apps.go` | Reads the registered apps from SSM |
| `idp/function/cmd/hooks.go` | The trigger function's hooks |
| `idp/function/cmd/main.go` | Trigger function wiring |
| `idp/function/cmd/approval/decision.go` | Decision rules, no AWS call |
| `idp/function/cmd/approval/messages.go` | "Decision Failed" and "Deny Ignored" messages |
| `idp/function/cmd/approval/cognito.go` | Cognito adapter |
| `idp/function/cmd/approval/notifier.go` | Publishes messages on `alerting-events` |
| `idp/function/cmd/approval/main.go` | Approval function wiring |

---

### Task 1: Request message with buttons

**UI items:** none
**Depends on:** none

**Files:**
- Create: `idp/function/internal/request/request.go`, `idp/function/internal/request/request_test.go`
- Create: `idp/function/cmd/hooks.go`, `idp/function/cmd/hooks_test.go`
- Modify: `idp/function/cmd/main.go` (the two inline hooks move to `hooks.go`), `idp/function/go.mod`, `idp/function/go.sum`

**Interfaces:**
- Produces, in package `request` (`isnan.eu/idp/internal/request`):

```go
const (
	SourceSignUp    = "platform-idp-onboard-users"
	SourceAppAccess = "platform-idp-app-approval"
	ActionApprove   = "approve"
	ActionDeny      = "deny"
)

// Payload is carried by the buttons and comes back with the decision.
type Payload struct {
	Username string `json:"username"`
	App      string `json:"app"`
}

func (p Payload) Encode() string                  // JSON
func DecodePayload(raw string) (Payload, error)   // error on bad JSON, empty Username or empty App
func Buttons(email string, p Payload) *notifications.Interactive
func Code(text string) string                     // `text` as inline code
func SignIn(username string) string               // "Google" or "password (email not verified)"

// AccessRequest builds the message. An empty app means "unknown app": no buttons.
func AccessRequest(source, email, username, app string) *notifications.Message
```

- Produces, in `cmd/hooks.go`, with the signatures of `cognito.GetNotificationFunc` and
  `cognito.ShouldNotifyForAppFunc`: `signUpNotification` and `appAccessNotification`.

- [ ] **Step 1: Move to `notifications` v1.2.0**

Run: `go -C idp/function get github.com/Maev4l/platform/notifications@v1.2.0`

- [ ] **Step 2: Write the failing tests for `request`**

`TestAccessRequest`, one case per source, checks the whole message:

```go
got := AccessRequest(SourceSignUp, "jane@example.com", "jane@example.com", "visual-resumes")
want := &notifications.Message{
	Target:            "slack",
	Source:            "platform-idp-onboard-users",
	SourceDescription: "visual-resumes user sign up", // SourceAppAccess: "visual-resumes access request"
	Content: "# 🔐 Access Request\n\n- **User:** `jane@example.com`\n- **App:** visual-resumes\n" +
		"- **Sign-in:** password (email not verified)",
	Format: "markdown",
	Interactive: &notifications.Interactive{
		CallbackID: "jane@example.com",
		Payload:    `{"username":"jane@example.com","app":"visual-resumes"}`,
		Actions: []notifications.Action{
			{ID: "approve", Label: "Approve", Style: "primary"},
			{ID: "deny", Label: "Deny", Style: "danger"},
		},
	},
}
```

`TestAccessRequest_UnknownApp`: with app `""`, `Interactive` is nil, the content has
`- **App:** unknown app`, the description is `unknown app user sign up`, and the content does
not contain `aws cognito-idp`.

`TestSignIn`:

| Username | Result |
| --- | --- |
| `google_123456789` | `Google` |
| `Google_123456789` | `Google` |
| `jane@example.com` | `password (email not verified)` |
| `google_123@example.com` | `password (email not verified)` |
| `google_` | `password (email not verified)` |

`TestCode`: `Code("a`+"`"+`b@example.com")` is `` `a'b@example.com` ``.

`TestDecodePayload`: a value from `Encode` comes back equal; `not json`, `{}`,
`{"username":"u"}` and `{"app":"a"}` each return an error.

- [ ] **Step 3: Run them to see them fail**

Run: `go -C idp/function test ./internal/request/`
Expected: FAIL, undefined names.

- [ ] **Step 4: Implement `request.go`**

`SignIn` answers "Google" only for `google_` (any case) followed by digits and nothing else. Say
in a comment why a prefix is not enough: a password account chooses its own address. `Code`
replaces each backtick with `'`, then wraps the text in backticks.

- [ ] **Step 5: Run them to see them pass**

Run: `go -C idp/function test ./internal/request/`
Expected: PASS

- [ ] **Step 6: Write the failing tests for the hooks**

- `TestSignUpNotification`: a `cognito.PreSignUpEvent` with `UserName: "google_42"`,
  `Email: "jane@example.com"` and app config `visual-resumes` returns `true` and a message equal
  to `request.AccessRequest(request.SourceSignUp, "jane@example.com", "google_42", "visual-resumes")`.
- `TestSignUpNotification_UnknownApp`: a nil app config returns `true` and a nil `Interactive`.
- `TestAppAccessNotification`: the same for a `cognito.PostAuthenticationEvent`, with
  `request.SourceAppAccess`.

- [ ] **Step 7: Run them to see them fail, then move the hooks**

Run: `go -C idp/function test ./cmd/`
Expected: FAIL, undefined names.

Write both functions in `hooks.go`, assign them in `main.go`, and delete the inline versions with
their AWS command.

- [ ] **Step 8: Tidy, run everything, commit**

Run: `go -C idp/function mod tidy && go -C idp/function test ./... && make -C idp/function lint && make -C idp backend-build`
Expected: all pass, and `go.mod` still has `users-management v1.3.0`.

```bash
git add idp/function
git commit -m "feat(idp): add approve and deny buttons to access requests"
```

---

### Task 2: One message per request

**UI items:** none
**Depends on:** Task 1

**Files:**
- Create: `idp/function/internal/apps/apps.go`, `idp/function/internal/apps/apps_test.go`
- Modify: `idp/function/cmd/hooks.go`, `idp/function/cmd/hooks_test.go`, `idp/function/cmd/main.go`

**Interfaces:**
- Produces, in package `apps` (`isnan.eu/idp/internal/apps`):

```go
const ParameterName = "platform.idp.app-clients"

// ParameterGetter is the part of the SSM client that Load needs.
type ParameterGetter interface {
	GetParameter(ctx context.Context, in *ssm.GetParameterInput, opts ...func(*ssm.Options)) (*ssm.GetParameterOutput, error)
}

// Load returns the registered apps: app name -> app client id. An app's approval
// group has the same name as the app.
func Load(ctx context.Context, client ParameterGetter) (map[string]string, error)
```

- Produces, in `cmd/hooks.go`:
  `func recordPendingApp(clients map[string]cognito.AppConfig) cognito.GetCustomAttributesFunc`

- [ ] **Step 1: Write the failing tests for `apps.Load`**

With a fake `ParameterGetter`: `{"visual-resumes":"c1"}` gives
`map[string]string{"visual-resumes": "c1"}` and the requested name is `platform.idp.app-clients`;
an SSM error, a nil parameter value and `not json` each give an error.

- [ ] **Step 2: Run them to see them fail, implement `Load`, run them to see them pass**

Run: `go -C idp/function test ./internal/apps/`
Expected: FAIL first, then PASS.

- [ ] **Step 3: Use `apps.Load` in `main.go`**

`loadAppClientConfig` keeps its signature, its client id to `cognito.AppConfig` result, and its
empty map with a logged error when loading fails. Only the reading and parsing move out.

- [ ] **Step 4: Write the failing test `TestRecordPendingApp`**

Clients: `{"c1": {AppName: "visual-resumes", ApprovedGroup: "visual-resumes"}}`. The client id
comes from `event.RawEvent["callerContext"].(map[string]interface{})["clientId"]`, because
`PostConfirmationEvent` does not expose it.

| Trigger source | Client id | Attributes returned |
| --- | --- | --- |
| `PostConfirmation_ConfirmSignUp` | `c1` | `[{custom:PendingApps visual-resumes}]` |
| `PostConfirmation_ConfirmSignUp` | `other` | none |
| `PostConfirmation_ConfirmSignUp` | no `callerContext` | none |
| `PostConfirmation_ConfirmForgotPassword` | `c1` | none |

The error is nil in every case: failing here would break the sign-up.

- [ ] **Step 5: Run it to see it fail, implement, run it to see it pass**

Run: `go -C idp/function test ./cmd/`
Expected: FAIL first, then PASS.

Set `handler.GetCustomAttributes = recordPendingApp(handler.AppClientConfig)` in `main.go`, after
the app list is loaded. Say in a comment that this attribute is what stops the second message at
the next sign-in.

- [ ] **Step 6: Run everything, commit**

Run: `go -C idp/function test ./... && make -C idp/function lint && make -C idp backend-build`
Expected: all pass.

```bash
git add idp/function
git commit -m "feat(idp): send one message per access request"
```

---

### Task 3: Decision rules

**UI items:** none
**Depends on:** Task 1

**Files:**
- Create: `idp/function/cmd/approval/decision.go`, `idp/function/cmd/approval/messages.go`, `idp/function/cmd/approval/main.go`
- Test: `idp/function/cmd/approval/decision_test.go`

**Interfaces:**
- Consumes: package `request` from Task 1.
- Produces, in package `main` of `cmd/approval`:

```go
var errUserNotFound = errors.New("the account no longer exists")
var errAppNotRegistered = errors.New("the app is not registered")

type user struct {
	Groups      []string
	PendingApps []string
}

// directory is the user pool. Each method returns errUserNotFound when the account is gone.
type directory interface {
	User(ctx context.Context, username string) (user, error)
	AddToGroup(ctx context.Context, username, group string) error
	SetPendingApps(ctx context.Context, username string, apps []string) error
	Delete(ctx context.Context, username string) error
}

// decision is what the alerter responder publishes. The json tags are its contract.
type decision struct {
	Source     string `json:"source"`
	CallbackID string `json:"callbackId"` // email
	Action     string `json:"action"`
	Payload    string `json:"payload"` // request.Payload
}

type approver struct {
	users    directory
	loadApps func(context.Context) (map[string]string, error) // read for each decision
	notify   func(context.Context, *notifications.Message) error
	timeout  time.Duration // for one decision, without the message about its failure
}

func (a *approver) Handle(ctx context.Context, event events.SNSEvent) error // always nil

func decisionFailed(d decision, p request.Payload, cause error) *notifications.Message
func denyIgnored(d decision, p request.Payload) *notifications.Message
```

- `main.go` holds an empty `func main() {}`, which a main package needs to compile. Task 4 fills it.

- [ ] **Step 1: Write the failing tests**

Go through `Handle` with an SNS event, a fake `directory` that records its calls in order, and a
fake `notify` that records messages. Registered apps: `visual-resumes`, `cardgames-score`. Unless
the case says otherwise: source `platform-idp-app-approval`, email `jane@example.com`, username
`google_42`, app `visual-resumes`. `Handle` returns nil in every case.

Approve:

| Case | Changes in the pool | Messages |
| --- | --- | --- |
| pending `visual-resumes,cardgames-score` | AddToGroup `visual-resumes`, then SetPendingApps `[cardgames-score]` | none |
| already in the group, nothing pending | AddToGroup only | none |
| SetPendingApps or User fails after AddToGroup | AddToGroup | none |
| AddToGroup returns `errUserNotFound` | none | Decision Failed, no buttons |
| AddToGroup returns another error | none | Decision Failed, buttons |

Deny:

| Case | Changes in the pool | Messages |
| --- | --- | --- |
| no group, pending `visual-resumes` | Delete | none |
| only group `eu-central-1_abc_Google` | Delete | none |
| pending `visual-resumes,retired-app`, `retired-app` not registered | Delete | none |
| group `cardgames-score`, pending `visual-resumes` | SetPendingApps `[]` | none |
| pending `visual-resumes,cardgames-score` | SetPendingApps `[cardgames-score]` | none |
| group `visual-resumes` | none | Deny Ignored |
| User, Delete or SetPendingApps returns `errUserNotFound` | nothing more | none |
| User, Delete or SetPendingApps returns another error | nothing more | Decision Failed, buttons |

Both actions:

| Case | Changes in the pool | Messages |
| --- | --- | --- |
| app `retired-app`, not registered | none | Decision Failed, no buttons |
| `loadApps` fails | none | Decision Failed, buttons |
| source `alexandria-onboard-users` | none | none |
| action `reject` | none | none |
| payload `not json`, or an SNS body that is not JSON | none | none |
| two records, the first one fails | the second one is applied | one |
| `User` blocks until its context ends, `timeout` 20 ms | none | Decision Failed, buttons; the context given to `notify` is not expired |

Both sources are accepted: run the first Approve case with `platform-idp-onboard-users` too.

`TestDecisionFailed` checks the whole message for `errors.New("boom")`:

```go
want := &notifications.Message{
	Target: "slack",
	Source: "platform-idp-app-approval", // the source of the decision, so that its buttons come back here
	Content: "# ⚠️ Decision Failed\n\n- **Action:** approve\n- **User:** `jane@example.com`\n" +
		"- **App:** visual-resumes\n- **Error:** `boom`",
	Format:      "markdown",
	Interactive: request.Buttons("jane@example.com", request.Payload{Username: "google_42", App: "visual-resumes"}),
}
```

With `errUserNotFound` and `errAppNotRegistered`, also when wrapped, `Interactive` is nil. A line
break in the error becomes a space.

`TestDenyIgnored`: same target, source and format, `Interactive` nil, and the content

```
# ℹ️ Deny Ignored

- **User:** `jane@example.com`
- **App:** visual-resumes
- **Reason:** already approved for this app
```

- [ ] **Step 2: Run them to see them fail**

Run: `go -C idp/function test ./cmd/approval/`
Expected: FAIL, undefined names.

- [ ] **Step 3: Implement `messages.go` and `decision.go`**

- Order of the checks: body, source, action, payload, app list, registered app, then the rule.
- Work on a context limited to `timeout`. Send messages with the context given to `Handle`, which
  still has time left when Cognito used all of its own.
- `Handle` returns nil because an error would make Lambda run the decision again, while the
  message already offers the admin to retry. Say so in a comment.
- Log every decision that is applied, ignored or failed. A message that cannot be sent is logged.

- [ ] **Step 4: Run them to see them pass, commit**

Run: `go -C idp/function test ./... && make -C idp/function lint`
Expected: all pass. Names that only Task 4 calls count as used through the tests.

```bash
git add idp/function
git commit -m "feat(idp): add the rules for approving and denying access"
```

---

### Task 4: Approval function

**UI items:** none
**Depends on:** Task 2, Task 3

**Files:**
- Create: `idp/function/cmd/approval/cognito.go`, `idp/function/cmd/approval/cognito_test.go`,
  `idp/function/cmd/approval/notifier.go`, `idp/function/cmd/approval/notifier_test.go`
- Modify: `idp/function/cmd/approval/main.go`, `idp/function/Makefile`, `idp/function/go.mod`, `idp/function/go.sum`

**Interfaces:**
- Consumes: `directory`, `user`, `errUserNotFound` and `approver` from Task 3; `apps.Load` from Task 2.
- Produces: `idp/function/bin/approval/bootstrap` and `idp/function/dist/idp-approval.zip`. The
  function reads the environment variables `REGION`, `USER_POOL_ID` and `SNS_TOPIC_ARN`.

```go
// cognitoAPI is the part of the Cognito client that the adapter needs. Each method
// has the signature of the SDK client.
type cognitoAPI interface {
	AdminGetUser(...)
	AdminListGroupsForUser(...)
	AdminAddUserToGroup(...)
	AdminUpdateUserAttributes(...)
	AdminDeleteUser(...)
}

type userPool struct {
	client cognitoAPI
	poolID string
}

type snsAPI interface { Publish(...) } // signature of the SDK client
type notifier struct {
	client   snsAPI
	topicArn string
}
func (n *notifier) Notify(ctx context.Context, m *notifications.Message) error
```

- [ ] **Step 1: Write the failing tests for `userPool`**, with a fake `cognitoAPI`:

- `User` splits `custom:PendingApps` = `visual-resumes, cardgames-score` into two names without
  spaces, and gives an empty list when the attribute is missing or empty.
- `User` returns the groups of every page: `NextToken` set on page 1, `visual-resumes` on page 2.
- `AddToGroup` sends the pool id, the username and the group.
- `SetPendingApps` writes `custom:PendingApps`: `cardgames-score` for one app, `""` for none.
- Each of the four methods returns `errUserNotFound` (`errors.Is`) when the SDK returns
  `*types.UserNotFoundException`, and passes any other error on.

- [ ] **Step 2: Write the failing tests for `notifier`**, with a fake `snsAPI`: the message is
published as JSON to the topic ARN and decodes back to the same value; an SNS error is returned.

- [ ] **Step 3: Run them to see them fail, implement, run them to see them pass**

Run: `go -C idp/function test ./cmd/approval/`
Expected: FAIL first, then PASS.

- [ ] **Step 4: Write `main.go`**

Load the AWS configuration for `REGION` and stop with `log.Fatal` if that fails. Build the
`approver` with a `timeout` of 6 seconds, less than the 10 seconds the function gets, and start
`approver.Handle`. Do not read the app list at start-up: `loadApps` calls `apps.Load` for each
decision, so that a failure reaches Slack and a new app is known at once.

- [ ] **Step 5: Build and package both functions in `idp/function/Makefile`**

- `build` also builds `./cmd/approval` to `$(BIN_DIR)/approval/bootstrap`, with the same settings.
- `package` also creates `$(PACKAGE_DIR)/idp-approval.zip`, with `bootstrap` at its root.
- The existing `bin/bootstrap` and `dist/idp.zip` keep their paths.

Run: `make -C idp/function package && unzip -l idp/function/dist/idp-approval.zip && unzip -l idp/function/dist/idp.zip`
Expected: each zip holds exactly one file, `bootstrap`.

- [ ] **Step 6: Tidy, run everything, commit**

Run: `go -C idp/function mod tidy && go -C idp/function test ./... && make -C idp/function lint && make -C idp backend-build`
Expected: all pass.

```bash
git add idp/function
git commit -m "feat(idp): add the approval function"
```

---

### Task 5: Infrastructure

**UI items:** none
**Depends on:** Task 4

**Files:**
- Create: `idp/infrastructure/approval.tf`
- Modify: `idp/infrastructure/iam.tf`, `idp/infrastructure/sns.tf`, `idp/Makefile`

**Interfaces:**
- Consumes: the binary, the zip and the environment variables of Task 4.
- Produces: the Make target `infra-validate`.

- [ ] **Step 1: Add `infra-validate` to `idp/Makefile`**

It depends on `backend-build`, because the configuration hashes the binaries. Add it to `.PHONY`.

```make
infra-validate: backend-build
	TF_DATA_DIR=.terraform/validate terraform -chdir=$(INFRA) init -backend=false -input=false
	TF_DATA_DIR=.terraform/validate terraform -chdir=$(INFRA) validate
```

The separate data folder keeps the check away from the S3 backend, which needs credentials. Say so
in a comment.

Run: `make -C idp infra-validate`
Expected: `Success! The configuration is valid.`

- [ ] **Step 2: Declare the topic of the decisions in `sns.tf`**

`data "aws_sns_topic" "alerting_responses"`, name `alerting-responses`.

- [ ] **Step 3: Add the policy in `iam.tf`**

`data.aws_iam_policy_document.idp_approval` and `aws_iam_policy.idp_approval`, name
`platform-idp-approval`, with exactly:

| Actions | Resource |
| --- | --- |
| `cognito-idp:AdminGetUser`, `cognito-idp:AdminListGroupsForUser`, `cognito-idp:AdminAddUserToGroup`, `cognito-idp:AdminUpdateUserAttributes`, `cognito-idp:AdminDeleteUser` | `aws_cognito_user_pool.idp.arn` |
| `sns:Publish` | `data.aws_sns_topic.alerting.arn` |
| `ssm:GetParameter` | `aws_ssm_parameter.app_clients.arn` |

The policy of the trigger function does not change.

- [ ] **Step 4: Add the function and its trigger in `approval.tf`**

- `module "idp_approval"`: `lambda-function`, `function_name = "platform-idp-approval"`,
  `filename = "../function/dist/idp-approval.zip"`,
  `hash = filebase64sha256("../function/bin/approval/bootstrap")`, `timeout = 10`, the runtime,
  handler and architecture of `module "idp"`, and the policy of step 3. Environment: `REGION`,
  `USER_POOL_ID` (the pool), `SNS_TOPIC_ARN` (`alerting-events`, where problems are reported).
- `module "idp_approval_trigger"`: `lambda-trigger-sns` on `alerting-responses`, with
  `filter_policy = jsonencode({ source = ["platform-idp-onboard-users", "platform-idp-app-approval"] })`.

Say in a comment why this is a function of its own: the one behind the public sign-up pages must
not be able to approve or delete users.

- [ ] **Step 5: Validate, commit**

Run: `terraform -chdir=idp/infrastructure fmt -check -recursive && make -C idp infra-validate`
Expected: no file listed, then `Success! The configuration is valid.`

A person must check on the first deploy that a click works end to end; no test covers Slack, SNS
and Cognito together.

```bash
git add idp/infrastructure idp/Makefile
git commit -m "feat(idp): deploy the approval function"
```
