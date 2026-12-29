# IdP access approval from Slack: design

## Intent

When someone asks for access to an app behind the shared identity provider (`idp`), Slack
shows a message with an AWS command that the admin copies into a terminal. The admin wants
to answer with one click instead: **Approve** or **Deny** buttons on the message, as in
Alexandria and Meal Planner.

## Goals

- Approve or deny a request from Slack, for every app registered in `idp`.
- Same outcome as in Alexandria and Meal Planner: a denial is not remembered, and a person
  who tries again raises a new request.
- A decision about one app never affects the person's access to, or pending request for,
  another app.
- One message per request.
- A decision that could not be applied is visible in Slack.

## Non-goals

- Removing the access of an approved user from Slack. It stays a manual step.
- Remembering or blocking a denied person.
- Telling the person about the decision.
- Changing `alerter`, `notifications`, `users-management`, Alexandria or Meal Planner.
- Sharing the decision plumbing between the three identity setups. It can be a later cleanup.

## Approaches

- **A. A separate approval function in `idp` (chosen).** A small Lambda receives the
  decisions and applies them, as in the two other apps. The function behind the public
  sign-up pages gets no right to approve or delete users, and the change is one deploy of
  `idp`. Some plumbing resembles what the other apps have.
- **B. The existing `idp` function also applies the decisions.** One function less, but it
  would hold both roles, handle two unrelated kinds of events, and a bug in approvals could
  break sign-in for every app.
- **C. Like A, with the plumbing in `users-management`.** Less resemblance between projects,
  but two releases, and no gain until the two other apps change too.

## How it works

```
sign-up or sign-in without access
  └─ idp function ──▶ SNS alerting-events ──▶ alerter notifier ──▶ Slack message + buttons
                                                                      │ click
     idp approval function ◀── SNS alerting-responses ◀── alerter responder
        ├─ applies the decision in Cognito
        └─ on a problem ──▶ SNS alerting-events ──▶ Slack
```

`alerter` already checks the Slack signature and the list of allowed operators, replaces the
buttons with "Approve by @someone" or "Deny by @someone", and passes the decision on.

### The request message

Both existing messages, for a new account and for an existing account that opens another app,
lose the AWS command and get two buttons:

```
visual-resumes user sign up
🔐 Access Request
 • User: jane@example.com
 • App: visual-resumes
 • Sign-in: password (email not verified)
[ Approve ]  [ Deny ]
```

- Buttons: `approve` / "Approve" / `primary`, and `deny` / "Deny" / `danger`.
- The "Sign-in" line tells the admin how far to trust the address. It reads "Google" when the
  account was created through Google, and "password (email not verified)" otherwise, because
  the pool never checks the address of a password account. A password account that was later
  linked to Google keeps the second wording.
- The callback id is the person's email. The payload carries the Cognito username and the app
  name, which is all the approval function needs.
- The two source ids (`platform-idp-onboard-users`, `platform-idp-app-approval`) and the
  small label above the message stay as they are.
- A sign-up from an app that `idp` does not know still sends a message, without buttons and
  without a command: there is no group to add the person to.

### One message per request

Today a new account gets a message at sign-up, and a second one at the next sign-in, because
the first request is not recorded in `custom:PendingApps`. The app is now recorded there when
the account is confirmed. The existing check on that attribute then prevents the second
message.

As long as a request is waiting for an answer, further sign-in attempts send nothing. There is
no reminder: if the admin misses the message, or Slack never gets it, the person stays blocked
until they contact the admin, who uses the AWS command.

### Approve

1. Add the user to the app's group.
2. Remove the app from `custom:PendingApps`.

The person gets in at their next sign-in. If only step 2 fails, the approval still counts and
sends nothing: the next sign-in already cleans up that attribute. Approving someone who is
already approved changes nothing and sends nothing.

### Deny

1. The account no longer exists: nothing to do, and no message.
2. The user is already in the app's group: change nothing, and send "Deny Ignored".
3. The user is approved for, or waiting for an answer on, another registered app: keep the
   account, and remove this app from `custom:PendingApps`.
4. Otherwise: delete the account.

In cases 3 and 4, the next attempt raises a new request.

Only the groups of registered apps count as an approval. Cognito puts every Google user in a
group of its own (`<poolId>_Google`), which must not keep a denied account alive.

### Messages about problems

- **⚠️ Decision Failed**: action, user, app and error. Sent when Cognito refuses a change,
  when Approve finds no account, when the app is not registered (any more), and when the list
  of registered apps cannot be read. It carries the same Approve and Deny buttons as the
  request, so that the admin can try again with a click, except when trying again cannot help:
  no account, or an app that is not registered.
- **ℹ️ Deny Ignored**: user, app and the reason.

A decision that worked sends nothing more.

### Decisions the function refuses

The function only acts on the two `idp` sources, both in the SNS subscription filter and in
its code. A "Decision Failed" message with buttons therefore keeps the source of the original
request. The function ignores, and logs, an unknown action and an unreadable payload.

A problem with one decision does not stop the next one. A failed decision is not retried
automatically: the admin clicks again on the "Decision Failed" message, or uses the AWS command
from the `idp` documentation.

## Constraints

- Go, arm64, zip package, Terraform, as the existing `idp` function.
- The new function may only read users and their groups, add a user to a group, update user
  attributes and delete users, in this user pool; publish to `alerting-events`; and read the
  list of registered apps. The existing function gets no new permission.
- `idp` moves to the published `notifications` version that has buttons (v1.2.0).

## Documentation

- `idp/CLAUDE.md`: the approval workflow, the new function, and the AWS command as the manual
  fallback.
- `README.md`: the `idp` paragraph, which describes the command in the message.

## Known limits

- Cognito keeps a browser session for one hour. A person whose account was kept after a denial
  may retry within that hour without going through a full sign-in, and then no new request is
  sent until the session ends. (Assumed from the Cognito documentation, not tested.)
- Requests sent before this change have no buttons. They are answered with the command.

## Left to the builder

- File layout and names inside `idp`, the exact payload encoding, and how the function reads
  the list of registered apps.
