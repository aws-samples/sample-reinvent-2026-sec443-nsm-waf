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

This is app.py with each construct followed by a commented-out, fully
customized version (app.py is the same without them; cdk.json runs app.py).
The customized examples pass only what differs from waf_bp's shared settings,
and apply to every region. A value that has to differ per region can be a
function of the region's stack, e.g.
bucket_name=lambda stack: f"...-{stack.region}".

Priorities: priority=N reserves N to N+3, one slot per environment and WAF
scope -- prod regional N, prod CloudFront N+1, dev regional N+2, dev
CloudFront N+3 (with no scopes given: regional N, CloudFront N+1). A slot with
no scope gets no policy but stays reserved, so adding that scope later never
renumbers anything.
"""
import os

import aws_cdk as cdk

from nsm_amr_protection import (
    Accounts,
    AmrSpec,
    ManagedRule,  # noqa: F401 -- used by the commented-out examples
    WafBestPractices,
)


# --- Naming ------------------------------------------------------------------
# Prepended to every NSM / WAF resource name; NSM names are unique per account
# and region, so give each deployment of these constructs its own.
name_prefix = "BestPractices-"  # TODO: your own prefix, unique per deployment

# =============================================================================
# App and regions
# =============================================================================
app = cdk.App()

# One stack per region. us-east-1 also covers CloudFront distributions.
regions = [  # TODO: your regions
    "us-east-1",
    "us-west-2",
]

# =============================================================================
# Settings
# =============================================================================

# --- Environments ------------------------------------------------------------
prod_accounts = Accounts(
    name="Customer-Prod",  # TODO: your scope name (NSM scopes <name>-Regional / -CloudFront)
    organizational_units=[
        "ou-1fhq-3ygcay61",  # TODO: your prod OU IDs
    ],
)
dev_accounts = Accounts(
    name="Customer-Dev",  # TODO: your scope name
    organizational_units=[
        "ou-1fhq-1f6zm13x",  # TODO: your dev OU IDs
        "ou-1fhq-j7eo9wfr",  # TODO: your dev OU IDs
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
        #"NoUserAgent_Header",
        #"CrossSiteScripting_Body",
    ],
)
known_bad_inputs = AmrSpec(
    "AWSManagedRulesKnownBadInputsRuleSet",
    prod_version="Version_1.26",
    block_labels=[
        #"Log4JRCE_Header",
    ],
)

# --- Use-case AMRs -----------------------------------------------------------
# An AmrSpec with tags gets its own policy on a copy of prod_scopes / dev_scopes
# narrowed to resources carrying them, e.g. sql-database = true. Use other keys,
# e.g. {"php": "true"}, to select resources your own way. Or pass prod_scopes= /
# dev_scopes= (lists of NSM scopes) to an AmrSpec for fully custom scopes; not
# combinable with tags.
sqli = AmrSpec(
    "AWSManagedRulesSQLiRuleSet",
    prod_version="Version_1.3",
    dev_version="Version_2.0",
    block_labels=[
        "SQLi_Body",
        "SQLi_QueryArguments",
    ],
    tags={"sql-database": "true"},
)
linux = AmrSpec(
    "AWSManagedRulesLinuxRuleSet",
    prod_version="Version_2.6",
    block_labels=[
        "LFI_URIPath",
    ],
    tags={"linux-os": "true"},
)

# --- All AMRs ----------------------------------------------------------------
amrs = [
    common_rule_set,
    known_bad_inputs,
    sqli,
    linux,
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
    "CustomerAmrProtectionStack",
    regions=regions,
    account=os.getenv("CDK_DEFAULT_ACCOUNT"),
    prod_scopes=prod_accounts,
    dev_scopes=dev_accounts,
    name_prefix=name_prefix,
)

# Customized: every shared setting.
# waf_bp = WafBestPractices(
#     app,
#     "CustomerAmrProtectionStack",
#     regions=regions,
#     account=os.getenv("CDK_DEFAULT_ACCOUNT"),
#     stack_props={"termination_protection": True},  # any other cdk.Stack kwargs
#     prod_scopes=prod_accounts,
#     dev_scopes=dev_accounts,
#     tags={"waf": "enabled"},                      # only resources also tagged waf=enabled
#     name_prefix=name_prefix,
#     removal_policy=cdk.RemovalPolicy.RETAIN,
#     existing_web_acl_resolution="RETROFIT",
# )

# =============================================================================
# Priority 10 -- Anti-DDoS
# =============================================================================
waf_bp.AntiDDoS()

# Customized: every option set.
# waf_bp.AntiDDoS(
#     priority=10,                                  # reserves 10 to 13
#     tags={"waf": "enabled"},                      # only resources also tagged waf=enabled
#     removal_policy=cdk.RemovalPolicy.RETAIN,
#     existing_web_acl_resolution="OVERRIDE_ASSOCIATION",
#     rule=ManagedRule(
#         "AWSManagedRulesAntiDDoSRuleSet",
#         config=[
#             {
#                 "AWSManagedRulesAntiDDoSRuleSet": {
#                     "ClientSideActionConfig": {
#                         "Challenge": {
#                             "UsageOfAction": "ENABLED",
#                             "Sensitivity": "MEDIUM",
#                             "ExemptUriRegularExpressions": [
#                                 {"RegexString": r"^/(api|health)/"},
#                             ],
#                         },
#                     },
#                     "SensitivityToBlock": "MEDIUM",
#                 },
#             },
#         ],
#     ),
# )

# =============================================================================
# Priority 20 -- WAF logging to S3: central logging
# =============================================================================
# Logs to a bucket each region's stack creates (WAF logs to S3 need a bucket
# in the web ACL's region).
waf_bp.WafS3Logging()

# Customized: an existing log bucket per region (in this account and that
# region, named aws-waf-logs-..., writable by delivery.logs.amazonaws.com) and
# log filtering.
# waf_bp.WafS3Logging(
#     priority=20,
#     removal_policy=cdk.RemovalPolicy.RETAIN,
#     existing_web_acl_resolution="RETROFIT",
#     bucket_name=lambda stack: f"aws-waf-logs-111111111111-{stack.region}",
#     # Or let it create the bucket for the whole organization:
#     # organization_id="o-abc123def4",
#     logging_configuration={
#         "RedactedFields": [
#             {"SingleHeader": {"Name": "authorization"}},
#             {"SingleHeader": {"Name": "cookie"}},
#         ],
#         # Keep only blocked / counted requests.
#         "LoggingFilter": {
#             "DefaultBehavior": "DROP",
#             "Filters": [
#                 {
#                     "Behavior": "KEEP",
#                     "Requirement": "MEETS_ANY",
#                     "Conditions": [
#                         {"ActionCondition": {"Action": "BLOCK"}},
#                         {"ActionCondition": {"Action": "COUNT"}},
#                     ],
#                 },
#             ],
#         },
#     },
# )

# =============================================================================
# Priority 50 -- IP reputation
# =============================================================================
waf_bp.IpReputation()

# Customized: the anonymous-IP list in Count while you check its impact, with
# its hosting-provider rule set to Count, and trusted CIDRs both lists skip
# (IP sets of up to 10,000 CIDRs each, split automatically) -- IPv4 from a
# file with one CIDR per line, IPv6 inline.
# waf_bp.IpReputation(
#     priority=50,
#     tags={"waf": "enabled"},
#     removal_policy=cdk.RemovalPolicy.RETAIN,
#     existing_web_acl_resolution="RETROFIT",
#     rules=[
#         ManagedRule("AWSManagedRulesAmazonIpReputationList"),
#         ManagedRule(
#             "AWSManagedRulesAnonymousIpList",
#             rule_action_overrides=[
#                 {"Name": "HostingProviderIPList", "ActionToUse": {"Count": {}}},
#             ],
#             count_only=True,
#         ),
#     ],
#     ipv4=open("trusted-ipv4-cidrs.txt").read().split(),
#     ipv6=[
#         "2001:db8:1000::/40",
#         "2001:db8:2000::/48",
#     ],
# )

# =============================================================================
# Priority 70 -- Blanket rate limit
# =============================================================================
# Default: 10,000 requests per 5 minutes per IP, then Block.
waf_bp.RateLimit()

# Customized: behind a proxy / CDN, rate-limit the client IP from
# X-Forwarded-For, skipping static content (a scope-down needs an explicit
# capacity).
# waf_bp.RateLimit(
#     priority=70,
#     removal_policy=cdk.RemovalPolicy.RETAIN,
#     existing_web_acl_resolution="RETROFIT",
#     limit=2000,
#     evaluation_window_sec=60,                     # 60 | 120 | 300 | 600
#     aggregate_key_type="FORWARDED_IP",            # IP | FORWARDED_IP
#     forwarded_ip_config={
#         "HeaderName": "X-Forwarded-For",
#         "FallbackBehavior": "MATCH",
#     },
#     action="Challenge",                           # Block | Count | Challenge | Captcha
#     scope_down_statement={
#         "NotStatement": {
#             "Statement": {
#                 "ByteMatchStatement": {
#                     "SearchString": "/static/",
#                     "FieldToMatch": {"UriPath": {}},
#                     "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
#                     "PositionalConstraint": "STARTS_WITH",
#                 },
#             },
#         },
#     },
#     capacity=10,
# )

# =============================================================================
# Priorities 100 / 104+ (counts) and 9500 / 9504+ (blocks with exceptions)
# -- AWS managed rules
# =============================================================================
waf_bp.AmrProtection(
    amrs=amrs,
)

# =============================================================================
# Priorities 200-9499 -- Application exceptions (app-team owned)
# =============================================================================
# Each app team owns one AppException -- waf_bp.AppException("<Id>", ...) --
# a name prefix, the NSM scope JSON of its resources and its rules. The NSM scope(s), rule group, NSM
# rule, policy, deployment, names, capacity and policy priorities are vended.
# Give each app a permanent order= number (0, 1, 2, ...): its priorities are
# 200 + 4 * order, so removing an app never renumbers the others. Never reuse
# the number of a live app.
#
# The rules run after the AMRs in count (100+) and before the AMR blocks
# (9500+). Each rule is just a Statement (matches the requests the app needs
# let through) and a Label: the AMR label suffix to except (a string, or a list
# of them), exactly as in an AmrSpec's block_labels. The construct makes it a
# Count rule adding "exception:<suffix>", so evaluation continues and the AMR
# block rule for that suffix skips the request.

# --- App 1: orders (one exception) -------------------------------------------
# The CMS editor on cms.orders.example.com posts HTML, which the Core Rule Set
# labels as cross-site scripting. Matching the Host header as well as the path
# keeps /cms/save on the other orders hostnames protected.
waf_bp.AppException(
    "Orders",
    order=0,  # permanent slot: priorities 200 + 4 * order
    prefix="Customer-App-Orders",
    scope={
        "accountFilter": {"include": {"organizationalUnits": ["ou-1fhq-3ygcay61"]}},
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

# --- App 2: reporting (multiple exceptions) ----------------------------------
# - The load balancer health checker sends no User-Agent to /health.
# - The report builder posts SQL to /reports/query (SQLi_Body), and its report
#   filters in the query string look like SQL (SQLi_QueryArguments) -- one
#   rule adds both labels.
# - The template editor posts HTML to /templates (CrossSiteScripting_Body).
waf_bp.AppException(
    "Reporting",
    order=1,  # permanent slot: priorities 200 + 4 * order
    prefix="Customer-App-Reporting",
    scope={
        "accountFilter": {"include": {"organizationalUnits": ["ou-1fhq-3ygcay61"]}},
        "resourceScopes": {
            # Internet-facing ALBs and API Gateway stages tagged
            # application=reporting.
            "AWS::ElasticLoadBalancingV2::LoadBalancer::application": {
                "include": {
                    "expression": {
                        "and": [
                            {"criteria": {"albConfig": {"scheme": "internet-facing"}}},
                            {"criteria": {"tags": {"application": "reporting"}}},
                        ],
                    },
                },
            },
            "AWS::ApiGateway::Stage": {
                "include": {
                    "expression": {"criteria": {"tags": {"application": "reporting"}}},
                },
            },
        },
    },
    rules=[
        {
            "Statement": {
                "ByteMatchStatement": {
                    "SearchString": "/health",
                    "FieldToMatch": {"UriPath": {}},
                    "PositionalConstraint": "EXACTLY",
                    "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
                },
            },
            "Label": "NoUserAgent_Header",
        },
        {
            "Statement": {
                "ByteMatchStatement": {
                    "SearchString": "/reports/query",
                    "FieldToMatch": {"UriPath": {}},
                    "PositionalConstraint": "EXACTLY",
                    "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
                },
            },
            "Label": ["SQLi_Body", "SQLi_QueryArguments"],
        },
        {
            "Statement": {
                "ByteMatchStatement": {
                    "SearchString": "/templates",
                    "FieldToMatch": {"UriPath": {}},
                    "PositionalConstraint": "STARTS_WITH",
                    "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
                },
            },
            "Label": "CrossSiteScripting_Body",
        },
    ],
)

# --- App 3: storefront on CloudFront (one exception) -------------------------
# Product image paths contain "../"-like sequences the Linux AMR labels as file
# inclusion. A CloudFront scope gets a CLOUDFRONT rule group; a scope JSON
# with both CloudFront and regional resource types is split into two NSM
# scopes / policies automatically. Outside us-east-1 the CloudFront part of a
# scope JSON is dropped, so this app (CloudFront only) is in us-east-1 only.
waf_bp.AppException(
    "Storefront",
    order=2,  # permanent slot: priorities 200 + 4 * order
    prefix="Customer-App-Storefront",
    scope={
        "accountFilter": {"include": {"organizationalUnits": ["ou-1fhq-3ygcay61"]}},
        "resourceScopes": {
            "AWS::CloudFront::Distribution": {
                "include": {
                    "expression": {"criteria": {"tags": {"application": "storefront"}}},
                },
            },
        },
    },
    rules=[
        {
            "Statement": {
                "ByteMatchStatement": {
                    "SearchString": "/images/products/",
                    "FieldToMatch": {"UriPath": {}},
                    "PositionalConstraint": "STARTS_WITH",
                    "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
                },
            },
            "Label": "LFI_URIPath",
        },
    ],
    # Optional overrides: priority=220, capacity=50 (default 10 WCU),
    # removal_policy=cdk.RemovalPolicy.RETAIN, existing_web_acl_resolution="RETROFIT".
)

# =============================================================================
# Priority 10000 -- WAF default things
# =============================================================================
# Default: DefaultAction Allow + CloudWatch metrics and sampled requests.
waf_bp.WafDefaults()

# Customized: token domains for challenge / CAPTCHA tokens shared across
# subdomains, and longer immunity times.
# waf_bp.WafDefaults(
#     priority=10000,
#     removal_policy=cdk.RemovalPolicy.RETAIN,
#     existing_web_acl_resolution="RETROFIT",
#     fields={
#         "DefaultAction": {"Allow": {}},
#         "VisibilityConfig": {
#             "SampledRequestsEnabled": True,
#             "CloudWatchMetricsEnabled": True,
#             "MetricName": "BestPractice-WafDefaults",
#         },
#         "TokenDomains": [
#             "example.com",
#             "api.example.com",
#         ],
#         "CaptchaConfig": {"ImmunityTimeProperty": {"ImmunityTime": 600}},
#         "ChallengeConfig": {"ImmunityTimeProperty": {"ImmunityTime": 600}},
#     },
# )

app.synth()
