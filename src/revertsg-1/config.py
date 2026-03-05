import os

AUTOMATION_ACCOUNT = os.environ.get('AUTOMATION_ACCOUNT', 'CHANGE_ME')
ORG_ACCOUNT = os.environ.get('ORG_ACCOUNT', 'CHANGE_ME')
CLOUDTRAIL_LAKE_READ_ROLE = os.environ.get('CLOUDTRAIL_LAKE_READ_ROLE', 'cloudtrail-lake-read-role')
HOOK_URL = os.environ.get('SLACK_HOOK_URL', 'CHANGE_ME')
SIGNINGSECRET = os.environ.get('SLACK_SIGNING_SECRET', 'CHANGE_ME')
