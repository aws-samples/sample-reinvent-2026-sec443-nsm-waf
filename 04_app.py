#!/usr/bin/env python3
"""Example customer CDK app: the AWS WAF recommended NSM design, one construct
per item of the guide's priority list, created through WafBestPractices.

    cdk synth
    cdk deploy --all    # or one region: cdk deploy CustomerAmrProtectionStack-<region>

WafBestPractices creates one stack per region in `regions`
(CustomerAmrProtectionStack-<region>) and holds the settings every construct
shares (scopes, name prefix, ...); waf_bp.AntiDDoS(**kwargs) is the same as
AntiDDoS(stack, "AntiDDoS", prod_scopes=..., dev_scopes=..., name_prefix=...,
**kwargs) in each region's stack, with kwargs overriding the shared settings.
Every region gets the same configuration; for a region that needs a different
one, create the constructs in waf_bp.stacks["<region>"] directly (using the
construct classes directly still works).

CloudFront is handled automatically: CLOUDFRONT WAF resources only exist in
us-east-1, so only the us-east-1 stack gets CloudFront scopes and policies
(keep us-east-1 in `regions` to protect CloudFront distributions).

Every construct defaults to the guide's priority and the best-practice scope:
every internet-facing ALB, API Gateway stage and CloudFront distribution in
the organization. Pass prod_scopes + dev_scopes to protect each environment
separately (e.g. with its own AMR versions).

The AMR rule/label data ships inside the package, so synth makes no AWS calls.

app_full_examples.py is this app with a commented-out, fully customized
version of each construct.

Priorities: priority=N reserves N to N+3, one slot per environment and WAF
scope -- prod regional N, prod CloudFront N+1, dev regional N+2, dev
CloudFront N+3 (with no scopes given: regional N, CloudFront N+1). A slot with
no scope gets no policy but stays reserved, so adding that scope later never
renumbers anything.
"""
import os

import aws_cdk as cdk

from nsm_amr_protection import (
    #Accounts,
    AmrSpec,
    PublicFacingScope,
    WafBestPractices,
)


# --- Naming ------------------------------------------------------------------
# Prepended to every NSM / WAF resource name; NSM names are unique per account
# and region, so give each deployment of these constructs its own.
name_prefix = "NSM-WAF-"  # TODO: your own prefix, unique per deployment

# =============================================================================
# App and regions
# =============================================================================
app = cdk.App()
# =============================================================================
# Regions
# =============================================================================
regions = [  # TODO: your regions
    #"us-east-1",
    "us-east-2",
]

# =============================================================================
# SCOPES 
# =============================================================================
prod_scopes = PublicFacingScope(
    scope_name="Customer-Prod",
    organizational_units=[
        "ou-1111-11111111",
    ],
)
dev_scopes = PublicFacingScope(
    scope_name="Customer-Dev",
    organizational_units=[
        "ou-2222-22222222"
    ],
)





# --- Baseline AMRs -----------------------------------------------------------
# block_labels are label suffixes (not rule names) to block, matched against
# every version in use. dev_version left out = same as prod_version.
common_rule_set = AmrSpec(
    "AWSManagedRulesCommonRuleSet",
    prod_version="Version_1.22",
    dev_version="Version_1.23",
    block_labels=[
        "CrossSiteScripting_Body",
        "CrossSiteScripting_Cookie",
        "CrossSiteScripting_QueryArguments",
        "CrossSiteScripting_URIPath"
    ]
)
known_bad_inputs = AmrSpec(
    "AWSManagedRulesKnownBadInputsRuleSet",
    prod_version="Version_1.25",
    dev_version="Version_1.25",
    block_labels=[
        "Log4JRCE_Header",
    ],
)

# --- Use-case AMRs -----------------------------------------------------------
# An AmrSpec with tags gets its own policy, applied only to resources carrying
# those tags, e.g. sql-database = true. Or pass prod_scopes= / dev_scopes= (NSM
# scopes) for fully custom scopes; not combinable with tags.

sqli = AmrSpec(
    "AWSManagedRulesSQLiRuleSet",
    prod_version="Version_1.3",
    dev_version="Version_1.3",
    block_labels=[
        "SQLi_Body",
        "SQLi_QueryArguments",
    ],
    tags={"sql-database": "true"},
)

php = AmrSpec(
    "AWSManagedRulesPHPRuleSet",
    prod_version="Version_2.5",
    dev_version="Version_2.5",
    block_labels=[
        "PHP2Shell_Body",
        "PHP2Shell_Body_Extended",
    ],
    tags={"php-app": "true"},
)

# --- All AMRs ----------------------------------------------------------------
amrs = [
    common_rule_set,
    known_bad_inputs,
    sqli,
    php
]


# =============================================================================
# Shared settings
# =============================================================================
# prod_scopes / dev_scopes: in each region, an NSM scope over the accounts'
# internet-facing ALBs + API Gateway stages, and (us-east-1 only) one over
# their CloudFront distributions. Leave both out for the best-practice default
# scopes (every public-facing resource in the organization).
waf_bp = WafBestPractices(
    app,
    "NSMBestPracticesForWAF2",
    regions=regions,
    account=os.getenv("CDK_DEFAULT_ACCOUNT"),
    prod_scopes=prod_scopes,
    dev_scopes=dev_scopes,
    name_prefix=name_prefix,
)

# =============================================================================
# Priority 10 -- Anti-DDoS
# =============================================================================
waf_bp.AntiDDoS()

# =============================================================================
# Priority 20 -- WAF logging to S3: central logging
# =============================================================================
# Logs to a bucket each region's stack creates (WAF logs to S3 need a bucket
# in the web ACL's region).
waf_bp.WafS3Logging()

# =============================================================================
# Priority 50 -- IP reputation
# =============================================================================
waf_bp.IpReputation()

# =============================================================================
# Priority 70 -- Blanket rate limit
# =============================================================================
waf_bp.RateLimit()

# =============================================================================
# Priorities 100 / 104+ (counts) and 9500 / 9504+ (blocks with exceptions)
# =============================================================================
waf_bp.AmrProtection(
    amrs=amrs,
)

# =============================================================================
# Priorities 200-9499 -- Application exceptions (app-team owned)
# =============================================================================

# =============================================================================
# Priority 10000 -- WAF default things
# =============================================================================
# Default: DefaultAction Allow + CloudWatch metrics and sampled requests.
waf_bp.WafDefaults()

# =============================================================================
# Application Exceptions
# =============================================================================

# --- App 1: orders (one exception) -------------------------------------------
waf_bp.AppException(
    "Orders",
    prefix="Customer-App-Orders",
    order=0,
    scope={
        "accountFilter": {"include": {"organizationalUnits": ["ou-1111-11111111"]}},
        "resourceScopes": {
            # Internet-facing ALBs tagged application=orders.
            "AWS::ElasticLoadBalancingV2::LoadBalancer::application": {
                "include": {
                    "expression": {
                        "and": [
                            {"criteria": {"albConfig": {"scheme": "internet-facing"}}},
                            {"criteria": {"tags": {"application": "orders"}}},
                        ],
                    },
                },
            },
        },
    },
    rules=[
        {
            "Statement": {
                "AndStatement": {
                    "Statements": [
                        {
                            "ByteMatchStatement": {
                                "SearchString": "cms.orders.example.com",
                                "FieldToMatch": {"SingleHeader": {"Name": "host"}},
                                "PositionalConstraint": "EXACTLY",
                                "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
                            },
                        },
                        {
                            "ByteMatchStatement": {
                                "SearchString": "/cms/save",
                                "FieldToMatch": {"UriPath": {}},
                                "PositionalConstraint": "STARTS_WITH",
                                "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
                            },
                        },
                    ],
                },
            },
            "Label": "CrossSiteScripting_Body",
        },
    ],
)

# =============================================================================
# End App Exceptions
# =============================================================================

app.synth()
