#!/usr/bin/env python3

import aws_cdk as cdk

from stacks.pipeline_stack import CSGDRRPipelineStack
from config import AUTOMATION_ACCOUNT

app = cdk.App()
#ContinuousSecurityGroupDetectionReviewResponseStack(app, "continuous-security-group-detection-review-response")
CSGDRRPipelineStack(app, 'CSGDRR-PipelineStack')
app.synth()
