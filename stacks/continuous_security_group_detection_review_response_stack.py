from constructs import Construct
from aws_cdk import (
	Duration,
	Stack,
	aws_lambda as lmb,
	aws_apigateway as apigateway,
	aws_events as events,
	aws_events_targets as targets,
	aws_iam as iam,
	aws_ec2 as ec2,
	aws_dynamodb as dynamodb
)

from .config import AUTOMATION_ACCOUNT, ORG_ACCOUNT, CLOUDTRAIL_LAKE_READ_ROLE, HOOK_URL, SIGNINGSECRET


class ContinuousSecurityGroupDetectionReviewResponseStack(Stack):

	def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
		super().__init__(scope, construct_id, **kwargs)

		# Hub IAM Role in Security/Automation Account
		src_role_arn = 'arn:aws:iam::' + AUTOMATION_ACCOUNT + ':role/security/hub-001'
		src_role = iam.Role.from_role_arn(self, 'Role', src_role_arn)

		# VPC with private subnets for Lambda execution
		subnet1 = ec2.SubnetConfiguration(
				name="Public",
				subnet_type=ec2.SubnetType.PUBLIC,
				cidr_mask=24)
		subnet2 = ec2.SubnetConfiguration(
				name="Private",
				subnet_type=ec2.SubnetType.PRIVATE_WITH_EGRESS,
				cidr_mask=24)

		vpc = ec2.Vpc(self,
				  "GreenStoneVPC",
				  ip_addresses=ec2.IpAddresses.cidr("10.188.0.0/16"),
				  enable_dns_hostnames=True,
				  enable_dns_support=True,
				  max_azs=2,
				  nat_gateway_provider=ec2.NatProvider.gateway(),
				  nat_gateways=1,
				  subnet_configuration=[subnet1, subnet2]
				  )

		# Lambda environment variables — no hardcoded secrets
		lambda_env = {
			"AUTOMATION_ACCOUNT": AUTOMATION_ACCOUNT,
			"ORG_ACCOUNT": ORG_ACCOUNT,
			"CLOUDTRAIL_LAKE_READ_ROLE": CLOUDTRAIL_LAKE_READ_ROLE,
			"SLACK_HOOK_URL": HOOK_URL,
			"SLACK_SIGNING_SECRET": SIGNINGSECRET,
		}

		# sg-detect: queries CloudTrail Lake for SG changes, stores in DynamoDB, alerts Slack
		sg_detect = lmb.Function(
			self, 'sg-detect',
			code=lmb.Code.from_asset('src/revertsg-1/'),
			runtime=lmb.Runtime.PYTHON_3_12,
			handler='revertsg-1.main',
			timeout=Duration.seconds(900),
			memory_size=128,
			role=src_role,
			function_name='sg-detect',
			vpc=vpc,
			vpc_subnets=ec2.SubnetSelection(subnet_type=ec2.SubnetType.PRIVATE_WITH_EGRESS),
			environment=lambda_env,
		)

		# sg-respond: receives Slack interactive callbacks, reverts SG changes
		sg_respond = lmb.Function(
			self, 'sg-respond',
			code=lmb.Code.from_asset('src/revertsg-2/'),
			runtime=lmb.Runtime.PYTHON_3_12,
			handler='revertsg-2.main',
			timeout=Duration.seconds(900),
			memory_size=128,
			role=src_role,
			function_name='sg-respond',
			vpc=vpc,
			vpc_subnets=ec2.SubnetSelection(subnet_type=ec2.SubnetType.PRIVATE_WITH_EGRESS),
			environment=lambda_env,
		)

		# EventBridge rule triggers sg-detect every 10 minutes
		rule = events.Rule(
			self, "TriggerCloudTrailLakeQuery",
			schedule=events.Schedule.rate(Duration.minutes(10))
		)
		rule.add_target(targets.LambdaFunction(sg_detect))

		# API Gateway for Slack interactive message callbacks
		api = apigateway.LambdaRestApi(self, "GreenStoneAPI",
				rest_api_name="GreenStoneAPI",
				description="API for Slack interactive callbacks to sg-respond Lambda",
				proxy=False,
				handler=sg_respond,
				endpoint_types=[apigateway.EndpointType.REGIONAL]
				)

		sg_respond_integration = apigateway.LambdaIntegration(sg_respond, proxy=True)
		api.root.add_method("POST", sg_respond_integration)

		# DynamoDB table for SG change event storage
		table = dynamodb.Table(
			self, 'Table',
			table_name='secgrouprequests',
			partition_key=dynamodb.Attribute(name='requestid', type=dynamodb.AttributeType.STRING),
			billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
		)
