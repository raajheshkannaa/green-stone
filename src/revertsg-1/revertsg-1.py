"""
sg-detect: Security Group Change Detection via CloudTrail Lake

MITRE ATT&CK: T1562.007 - Impair Defenses: Disable or Modify Cloud Firewall

Queries CloudTrail Lake every 10 minutes for AuthorizeSecurityGroupIngress events
across all AWS accounts in the Organization. New changes are stored in DynamoDB &
sent to Slack as interactive messages with Ignore/Deny buttons.
"""
import boto3
from botocore.exceptions import ClientError
from datetime import datetime, timezone, timedelta
from time import sleep
import json
from urllib.request import urlopen, URLError, HTTPError, Request

from config import HOOK_URL, ORG_ACCOUNT, CLOUDTRAIL_LAKE_READ_ROLE

LOOKBACK_MINUTES = 20
QUERY_POLL_INTERVAL = 5
QUERY_TIMEOUT = 120


def get_time_window():
	"""Compute query time window at invocation time — not module load."""
	now = datetime.now(timezone.utc)
	start = (now - timedelta(minutes=LOOKBACK_MINUTES)).strftime("%Y-%m-%d %H:%M:%S")
	end = now.strftime("%Y-%m-%d %H:%M:%S")
	return start, end


def assume_role(session, aws_account_number, role_name):
	resp = session.client('sts').assume_role(
		RoleArn='arn:aws:iam::{}:role/security/{}'.format(aws_account_number, role_name),
		RoleSessionName='Defensive.Works')

	creds = boto3.Session(
		aws_access_key_id=resp['Credentials']['AccessKeyId'],
		aws_secret_access_key=resp['Credentials']['SecretAccessKey'],
		aws_session_token=resp['Credentials']['SessionToken']
	)

	print("Assumed session for {}.".format(aws_account_number))
	return creds


def run_query(client, database, query):
	"""Execute CloudTrail Lake query with proper polling instead of sleep(3)."""
	run = client.start_query(QueryStatement=query)
	query_id = run['QueryId']

	elapsed = 0
	while elapsed < QUERY_TIMEOUT:
		sleep(QUERY_POLL_INTERVAL)
		elapsed += QUERY_POLL_INTERVAL

		results = client.get_query_results(
			EventDataStore=database,
			QueryId=query_id
		)

		status = results.get('QueryStatus', 'UNKNOWN')
		if status == 'FINISHED':
			return results.get('QueryResultRows', [])
		elif status in ('FAILED', 'CANCELLED'):
			print(f"Query {status}: {query_id}")
			return []

	print(f"Query timed out after {QUERY_TIMEOUT}s: {query_id}")
	return []


def json_builder(item, field1_input, field1_output, field2_input, field2_output, session, region):
	hasAddDescription = True
	IpRanges = []
	attachment = []
	protocol = str(item["ipProtocol"])

	for ipranges in item[field1_input]["items"]:
		description = ""

		if "description" in ipranges:
			IpRanges.append({field2_output: str(
				ipranges[field2_input]), "Description": str(ipranges["description"])})
			description = str(ipranges["description"])
		else:
			IpRanges.append({field2_output: str(ipranges[field2_input])})

		if field1_input == "groups":
			ec2 = session.client('ec2', region_name=region)
			try:
				secGroupDetails = ec2.describe_security_groups(
					GroupIds=[str(ipranges[field2_input])])
				groupName = secGroupDetails["SecurityGroups"][0]["GroupName"]
				source = str(ipranges[field2_input]) + " (" + groupName + ")"
			except Exception:
				source = str(ipranges[field2_input]) + " (Security group is in a peer VPC)"
		else:
			source = str(ipranges[field2_input])

		if description == "":
			hasAddDescription = False

	if protocol == "tcp":
		permissions = {
			"IpProtocol": protocol,
			"ToPort": item["toPort"],
			"FromPort": item["fromPort"],
			field1_output: IpRanges
		}

		if item["fromPort"] == item["toPort"]:
			portRange = str(item["fromPort"])
		else:
			portRange = str(item["fromPort"]) + ' - ' + str(item["toPort"])

		if description == "":
			attachment = {
				"fields":
					[{"title": "Protocol", "value": str(protocol), "short": True},
					{"title": "Port", "value": portRange, "short": True},
					{"title": "Source", "value": source, "short": True}], "color": "#f98c3e"}
		else:
			attachment = {
				"fields":
					[{"title": "Protocol", "value": str(protocol), "short": True},
					{"title": "Port", "value": portRange, "short": True},
					{"title": "Source", "value": source, "short": True},
					{"title": "Description", "value": description, "short": True}], "color": "#f98c3e"}

	response = []
	response.append(attachment)
	response.append(permissions)
	response.append({"hasAddDescription": hasAddDescription})
	return response


def send_slack_message(attachment, event):
	userType = event['userIdentity']['type']
	if userType == "AssumedRole":
		userName = (event['userIdentity']['arn']).split('/')[2]
	else:
		userName = event['userIdentity']['userName']

	group = event["requestParameters"]["groupId"]
	account = event['userIdentity']["accountId"]
	region = event["awsRegion"]

	attachment.append(
		{
			"fallback": "You were unable to choose", "callback_id": str(event["requestID"]),
			"color": "#f98c3e",
			"attachment_type": "default",
			"actions": [
				{"name": "Approve Change", "text": "Ignore", "type": "button", "value": "approve", "style": "danger"},
				{"name": "Deny Change", "text": "Deny", "type": "button", "value": "deny", "style": "primary"}
			]
		}
	)

	slack_message = {
		'text': 'Request ID: ' + str(event["requestID"]) + '\n*' + str(userName) + '* requested to *add* inbound rule to *' + str(group) + '* in account *' + str(account) + '* in region *' + region + '*',
		"attachments": attachment
	}

	try:
		request = Request(HOOK_URL, method='POST')
		request.add_header('Content-Type', 'application/json')
		data = json.dumps(slack_message).encode()
		response = urlopen(request, data)
		if response.status == 200:
			print("Message posted to approval channel")
			return '200'
	except HTTPError as e:
		print("Request failed: " + str(e.code) + " " + e.reason)
	except URLError as e:
		print("Server connection failed: " + e.reason)


def add_to_dynamodb(json_data, requestid):
	event = json.loads(json_data)

	dynamodbr = boto3.resource('dynamodb', region_name='us-east-1')
	table = dynamodbr.Table('secgrouprequests')

	try:
		response = table.put_item(
			Item={
				"requestid": requestid,
				"event_json": event
			},
			ConditionExpression='attribute_not_exists(requestid)'
		)

		account = event['userIdentity']["accountId"]
		region = event["awsRegion"]

		session = assume_role(boto3.Session(), account, 'spoke-001')

		if "ipPermissions" in event["requestParameters"]:
			permissions = []
			attachment = []
			for item in event["requestParameters"]["ipPermissions"]["items"]:
				if item["ipRanges"] != {}:
					field1_input = "ipRanges"
					field1_output = "IpRanges"
					field2_input = "cidrIp"
					field2_output = "CidrIp"
				if item["ipv6Ranges"] != {}:
					field1_input = "ipv6Ranges"
					field1_output = "Ipv6Ranges"
					field2_input = "cidrIpv6"
					field2_output = "CidrIpv6"
				if item["prefixListIds"] != {}:
					field1_input = "prefixListIds"
					field1_output = "PrefixListIds"
					field2_input = "prefixListId"
					field2_output = "PrefixListId"
				if item["groups"] != {}:
					field1_input = "groups"
					field1_output = "UserIdGroupPairs"
					field2_input = "groupId"
					field2_output = "GroupId"
				response = json_builder(item, field1_input, field1_output, field2_input, field2_output, session, region)
				attachment.append(response[0])
				permissions.append(response[1])
				if response[2]["hasAddDescription"] == False:
					hasAddDescription = False
		else:
			print("An ingress rule change was detected, but not in the expected format.")

		send_slack_message(attachment, event)

	except ClientError as e:
		print(e)
		pass


def main(event, context):
	delta, time = get_time_window()
	print("Current = {}\nDelta = {}".format(time, delta))

	session = assume_role(boto3.Session(), ORG_ACCOUNT, CLOUDTRAIL_LAKE_READ_ROLE)
	client = session.client('cloudtrail', region_name='us-east-1')

	event_data_stores = client.list_event_data_stores()['EventDataStores']

	for data_store in event_data_stores:
		database = data_store['EventDataStoreArn'].split('/')[1]

	event_name = 'AuthorizeSecurityGroupIngress'
	query = "SELECT requestId, eventTime, recipientAccountId, awsRegion, eventJson, eventName FROM {} WHERE eventName = '{}' AND eventTime > '{}' AND eventTime < '{}'".format(
		database, event_name, delta, time)

	query_results = run_query(client, database, query)

	for results in query_results:
		for result in results:
			for k, v in result.items():
				if k == 'eventJson':
					json_event = v
				if k == 'requestId':
					requestid = v

		add_to_dynamodb(json_event, requestid)
