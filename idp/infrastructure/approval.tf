# Applies the Approve and Deny decisions taken in Slack. It is a function of its own, not one more
# job for the trigger function: that one sits behind the public sign-up pages and must not be able
# to approve or delete users.
module "idp_approval" {
  source        = "github.com/Maev4l/terraform-modules//modules/lambda-function?ref=v1.8.1"
  function_name = "platform-idp-approval"
  zip = {
    filename = "../function/dist/idp-approval.zip"
    runtime  = "provided.al2023"
    handler  = "bootstrap"
    hash     = filebase64sha256("../function/bin/approval/bootstrap")
  }
  architecture = "arm64"

  # The function limits one decision to less than this, to keep time to report a failure.
  timeout = 10

  environment_variables = {
    REGION       = var.region
    USER_POOL_ID = aws_cognito_user_pool.idp.id
    # Where problems are reported, not where the decisions come from.
    SNS_TOPIC_ARN = data.aws_sns_topic.alerting.arn
  }

  additional_policy_arns = [aws_iam_policy.idp_approval.arn]
}

module "idp_approval_trigger" {
  source = "github.com/Maev4l/terraform-modules//modules/lambda-trigger-sns?ref=v1.8.1"

  function_name = module.idp_approval.function_name
  function_arn  = module.idp_approval.function_arn

  topic_arn = data.aws_sns_topic.alerting_responses.arn

  # The topic is shared: only the decisions about idp requests are delivered here.
  filter_policy = jsonencode({
    source = ["platform-idp-onboard-users", "platform-idp-app-approval"]
  })
}
