
data "aws_sns_topic" "alerting" {
  name = "alerting-events"
}

# Carries the decisions taken with the Slack buttons, from every project that uses them.
data "aws_sns_topic" "alerting_responses" {
  name = "alerting-responses"
}
