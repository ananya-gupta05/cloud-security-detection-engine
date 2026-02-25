import json
import boto3
import time

# ---------------- AWS CLIENTS ----------------
s3 = boto3.client("s3")
dynamodb = boto3.resource("dynamodb")
sns = boto3.client("sns")

# ---------------- CONFIG ----------------
BUCKET = "cloud-security-rules"
KEY = "iam_rules.json"

DEDUPE_TABLE = "security_dedupe"
IP_BASELINE_TABLE = "security_ip_baseline"
RATE_TABLE = "security_rate_tracker"

SNS_TOPIC_ARN = "arn:aws:sns:us-east-1:969084114620:security-critical-alerts"

dedupe_table = dynamodb.Table(DEDUPE_TABLE)
ip_table = dynamodb.Table(IP_BASELINE_TABLE)
rate_table = dynamodb.Table(RATE_TABLE)

# ---------------- LOAD RULES FROM S3 ----------------
def load_rules():
    response = s3.get_object(Bucket=BUCKET, Key=KEY)
    return json.loads(response["Body"].read())

# ---------------- LAMBDA HANDLER ----------------
def lambda_handler(event, context):
    detail = event.get("detail", {})
    now = int(time.time())

    event_name = detail.get("eventName")
    user_type = detail.get("userIdentity", {}).get("type")
    source_ip = detail.get("sourceIPAddress")
    event_time = detail.get("eventTime")

    # ---------------- DEDUPLICATION ----------------
    dedupe_id = f"{event_name}-{source_ip}-{user_type}-{event_time}"

    try:
        dedupe_table.put_item(
            Item={
                "eventID": dedupe_id,
                "expiresAt": now + 300
            },
            ConditionExpression="attribute_not_exists(eventID)"
        )
    except:
        print("Duplicate event detected, skipping")
        return {"status": "duplicate"}

    # ---------------- CONTEXT FLAGS ----------------
    context_flags = {
        "newSourceIP": False,
        "eventBurst": False
    }

    # ---------------- IP BASELINE LOGIC ----------------
    try:
        ip_table.put_item(
            Item={
                "ipAddress": source_ip,
                "firstSeen": now,
                "expiresAt": now + 86400
            },
            ConditionExpression="attribute_not_exists(ipAddress)"
        )
        context_flags["newSourceIP"] = True
        print("New source IP detected:", source_ip)
    except:
        pass

    # ---------------- RATE / BRUTE FORCE LOGIC ----------------
    rate_key = f"ip:{source_ip}:{event_name}"

    try:
        response = rate_table.get_item(Key={"entityKey": rate_key})
        count = response.get("Item", {}).get("count", 0)
    except:
        count = 0

    count += 1

    rate_table.put_item(
        Item={
            "entityKey": rate_key,
            "count": count,
            "expiresAt": now + 120
        }
    )

    if count >= 5:
        context_flags["eventBurst"] = True
        print("Rate anomaly detected for:", rate_key)

    # ---------------- LOAD RULES ----------------
    rules = load_rules()

    total_risk = 0
    matched_rules = []

    # ---------------- RULE EVALUATION ----------------
    for rule in rules:
        conditions = rule.get("conditions", {})
        matched = True

        for key, value in conditions.items():
            if key == "eventName" and value != event_name:
                matched = False
            elif key == "userType" and value != user_type:
                matched = False
            elif key == "newSourceIP" and context_flags["newSourceIP"] != value:
                matched = False
            elif key == "eventBurst" and context_flags["eventBurst"] != value:
                matched = False

        if matched:
            total_risk += rule.get("risk", 0)
            matched_rules.append(rule.get("rule_id"))

    # ---------------- SEVERITY ----------------
    if total_risk >= 10:
        severity = "CRITICAL"
    elif total_risk >= 5:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    # ---------------- LOG OUTPUT ----------------
    print("EVENT:", event_name)
    print("USER TYPE:", user_type)
    print("SOURCE IP:", source_ip)
    print("CONTEXT FLAGS:", context_flags)
    print("MATCHED RULES:", matched_rules)
    print("TOTAL RISK:", total_risk)
    print("SEVERITY:", severity)

    # ---------------- SNS ALERT ----------------
    if severity == "CRITICAL":
        message = f"""
CRITICAL AWS SECURITY EVENT

Event: {event_name}
User Type: {user_type}
Source IP: {source_ip}
Matched Rules: {matched_rules}
Context Flags: {context_flags}
Risk Score: {total_risk}
"""

        sns.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject="CRITICAL CLOUD SECURITY ALERT",
            Message=message
        )

    return {"status": "ok"}

