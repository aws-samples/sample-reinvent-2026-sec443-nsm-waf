# SEC443 re:Invent 2026: NSM WAF L3 CDK demo

Code walkthrough of the NSM WAF best-practice L3 CDK module
(`nsm-amr-protection`). Each step is a separate CDK app file, `00_app.py`
through `04_app.py`, so you can deploy one version, then the next, and show
the diff between them.

Use a **sandbox/classroom account**, never production. The classroom stack
creates internet-facing ALBs on HTTP/80, and the CDK steps create NSM
policies that can block traffic.

## Contents

| File | Purpose |
|---|---|
| [resources.yml](resources.yml) | CloudFormation template for the classroom resources (VPC and four ALBs) |
| `00_app.py` to `04_app.py` | The CDK app at each step of the walkthrough |
| [app_full_examples.py](app_full_examples.py) | The app with every construct fully customized (commented out), for reference |
| [steps.md](steps.md) | Speaker notes for the walkthrough |
| [requirements.txt](requirements.txt) | Python dependencies |

## 1. Deploy the classroom resources

Do this first. NSM retrofits WAF onto these ALBs when the CDK steps run.

The template creates a VPC (2 public and 2 private subnets) and four ALBs
that return a static 200:

- Two public ALBs with a WAF web ACL (one blank, one with app-specific rules).
- One public ALB with no WAF.
- One internal ALB.

```bash
aws cloudformation deploy \
  --region us-east-2 \
  --stack-name sec443-classroom \
  --template-file resources.yml
```

No parameters or capabilities are needed. It takes about 3-5 minutes.

## 2. Install the prerequisites (Amazon Linux 2023)

```bash
# System packages: Node.js (for the CDK CLI), Python, git
sudo dnf install -y nodejs20 python3.12 python3.12-pip git
sudo alternatives --set node /usr/bin/node-20 2>/dev/null || true

# AWS CDK CLI
sudo npm install -g aws-cdk
cdk --version

# AWS CLI v2 ships with AL2023. Check it:
aws --version
```

`aws-cdk-lib` needs Python 3.9 or later. AL2023's default `python3` is 3.9,
so these steps use 3.12.

**Git access to the module.** `requirements.txt` installs `nsm-amr-protection`
over SSH from `ssh.gitlab.aws.dev`. Your SSH key must be registered with that
GitLab instance:

```bash
ssh -T git@ssh.gitlab.aws.dev
```

**Python environment:**

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

**AWS credentials and CDK bootstrap.** Use credentials for the account that
manages NSM (your delegated administrator or management account), then
bootstrap each region in `regions`:

```bash
export CDK_DEFAULT_ACCOUNT=<account-id>
cdk bootstrap aws://$CDK_DEFAULT_ACCOUNT/us-east-1 aws://$CDK_DEFAULT_ACCOUNT/us-east-2
```

**Edit the app files for your environment** (they are identical in these
settings):

- `name_prefix`: NSM names are unique per account and region, so use your own.
- `regions`: defaults to `us-east-1` and `us-east-2`. CloudFront protection
  only exists in `us-east-1`.
- `organizational_units` in `prod_scopes` and `dev_scopes`, and the OU in the
  `AppException` scope in `02_app.py` onward: set these to your own OU IDs.

## 3. Run each step

`cdk.json` points at `app.py`, which doesn't exist, so pass the file you
want with `--app`. Always look at the diff before you deploy.

```bash
source .venv/bin/activate
export CDK_DEFAULT_ACCOUNT=<account-id>

cdk synth  --app "python3 00_app.py"
cdk diff   --app "python3 00_app.py"
cdk deploy --app "python3 00_app.py" --all
```

Repeat with `01_app.py`, `02_app.py` and so on. Each step deploys over the
previous one, in the same stacks (`CustomerAmrProtectionStack-<region>`), so
run them in order.

| Step | File | What changes from the previous step |
|---|---|---|
| 0 | `00_app.py` | Starting point: the best-practice constructs with their defaults and the baseline AMRs. |
| 1 | `01_app.py` | Moves more AMR labels to block: XSS, Log4j, SQLi and PHP rules. |
| 2 | `02_app.py` | Adds an `AppException` for the Orders app (`order=0`). It's scoped to that app's ALBs, so the block still applies to everyone else. |
| 3 | `03_app.py` | Rolls the dev AMR version forward to `Version_1.23` (prod stays on `Version_1.22`). |
| 4 | `04_app.py` | Currently identical to `03_app.py`. Update it to bring prod up to `Version_1.23`. |

See [steps.md](steps.md) for the talking points behind each step.

## 4. Tear down

Destroy the CDK stacks first (use the last step's file), then the classroom
stack:

```bash
cdk destroy --app "python3 04_app.py" --all

aws cloudformation delete-stack --region us-east-2 --stack-name sec443-classroom
aws cloudformation wait stack-delete-complete --region us-east-2 --stack-name sec443-classroom
```
