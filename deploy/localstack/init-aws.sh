#!/bin/bash
# LocalStack init hook (mounted into /etc/localstack/init/ready.d/, runs once SNS + SQS are up).
# Creates the same SNS topic Terraform creates in AWS, plus an SQS "inbox" queue subscribed to it
# so the demo can show exactly what a subscriber (e-mail, SMS, Lambda...) would receive.
# Idempotent: create-topic / create-queue / subscribe return the existing resource on re-runs.
set -euo pipefail

export AWS_DEFAULT_REGION="${AWS_DEFAULT_REGION:-ap-south-1}"
TOPIC_NAME="sentinelstack-security-alerts"
QUEUE_NAME="sentinelstack-security-alerts-inbox"

topic_arn="$(awslocal sns create-topic --name "$TOPIC_NAME" \
  --tags Key=Project,Value=SentinelStack Key=ManagedBy,Value=LocalStack-init \
  --query TopicArn --output text)"

queue_url="$(awslocal sqs create-queue --queue-name "$QUEUE_NAME" --query QueueUrl --output text)"
queue_arn="$(awslocal sqs get-queue-attributes --queue-url "$queue_url" \
  --attribute-names QueueArn --query Attributes.QueueArn --output text)"

subscription_arn="$(awslocal sns subscribe --topic-arn "$topic_arn" --protocol sqs \
  --notification-endpoint "$queue_arn" --query SubscriptionArn --output text)"

echo "[sentinelstack] SNS topic    : $topic_arn"
echo "[sentinelstack] SQS inbox    : $queue_url"
echo "[sentinelstack] Subscription : $subscription_arn"
