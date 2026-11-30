# Launch the classroom resources (us-east-2)

Deploys [resources.yml](resources.yml): a VPC (2 public + 2 private subnets) and
four ALBs that return a static 200. Two public ALBs have a WAF web ACL (one
blank, one with app-specific rules), one public ALB has none, and one ALB is
internal.

Use a **sandbox/classroom account**, not production. Three ALBs are
internet-facing on HTTP/80.

## Deploy

```bash
aws cloudformation deploy \
  --region us-east-2 \
  --stack-name sec443-classroom \
  --template-file resources.yml
```

No parameters or capabilities are needed. Takes about 3-5 minutes.

## Get the ALB addresses

```bash
aws cloudformation describe-stacks \
  --region us-east-2 \
  --stack-name sec443-classroom \
  --query "Stacks[0].Outputs" \
  --output table
```

## Test

```bash
# Public ALBs: each returns 200
curl -i http://<BlankWafAlbDns>/
curl -i http://<AppRulesWafAlbDns>/
curl -i http://<NoWafAlbDns>/

# App-specific rules (AppRulesWafAlbDns only)
curl -i http://<AppRulesWafAlbDns>/admin                          # 403: missing x-orders-api-key
curl -i http://<AppRulesWafAlbDns>/api/v1/orders                  # 403: retired v1 path
curl -i -A sqlmap http://<AppRulesWafAlbDns>/                     # 403: bad user agent
curl -i "http://<AppRulesWafAlbDns>/?orderid=1%27%20OR%20%271%27=%271"  # 403: SQLi

# Private ALB: only reachable from inside the VPC (not from your laptop)
```

## Tear down

```bash
aws cloudformation delete-stack --region us-east-2 --stack-name sec443-classroom
aws cloudformation wait stack-delete-complete --region us-east-2 --stack-name sec443-classroom
```
