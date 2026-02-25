# Cloud Security Detection Engine

A serverless, rule-driven cloud security detection engine built on AWS.  
This system monitors CloudTrail activity in real time, evaluates risk using configurable rules, applies behavioral state tracking, and sends alerts for critical security events.

---

## Architecture

![Architecture Diagram](docs/architecture.png)

---

## Overview

This project implements a real-time cloud security monitoring pipeline using AWS native services:

CloudTrail → EventBridge → Lambda → SNS  
                     ↓  
                DynamoDB (State Layer)

The engine evaluates AWS API activity and assigns a risk score based on:

- Static rule matching (event type, user type)
- IP baseline detection
- Event burst / rate anomaly detection
- Deduplication control

Critical events trigger SNS alerts.

---

## Core Features

### 1. Rule-Based Risk Scoring
Rules are stored externally in S3 (`iam_rules.json`), allowing dynamic security logic updates without modifying Lambda code.

Each rule contains:
- rule_id
- conditions (eventName, userType, behavioral flags)
- risk score

Total risk determines severity:
- CRITICAL (>= 10)
- MEDIUM (>= 5)
- LOW (< 5)

---

### 2. Deduplication Engine

Table: `security_dedupe`

Prevents duplicate processing of identical events using:
- Composite event identifier
- Conditional DynamoDB write
- TTL-based expiration

This avoids alert flooding.

---

### 3. IP Baseline Detection

Table: `security_ip_baseline`

Tracks first-seen IP addresses:
- New IPs are flagged via `newSourceIP = true`
- TTL ensures baseline automatically refreshes over time

---

### 4. Rate / Burst Detection

Table: `security_rate_tracker`

Tracks event frequency per IP + event type:
- Counts events within a short TTL window
- If threshold exceeded → `eventBurst = true`
- Used to detect brute-force or abnormal automation activity

---

### 5. Critical Alerting

SNS Topic: `security-critical-alerts`

If severity = CRITICAL:
- Structured alert is sent via SNS
- Includes matched rules and behavioral context

---

## AWS Services Used

- AWS CloudTrail
- Amazon EventBridge
- AWS Lambda
- Amazon DynamoDB (3 tables)
- Amazon S3
- Amazon SNS

---

## DynamoDB Tables

### 1. security_dedupe
| Attribute  | Purpose |
|------------|----------|
| eventID    | Unique event fingerprint |
| expiresAt  | TTL for cleanup |

### 2. security_ip_baseline
| Attribute  | Purpose |
|------------|----------|
| ipAddress  | Observed source IP |
| firstSeen  | Timestamp |
| expiresAt  | TTL |

### 3. security_rate_tracker
| Attribute  | Purpose |
|------------|----------|
| entityKey  | ip:eventName composite key |
| count      | Event counter |
| expiresAt  | TTL |

---

## Lambda Processing Flow

1. Receive CloudTrail event via EventBridge
2. Generate dedupe key and validate uniqueness
3. Evaluate IP baseline logic
4. Evaluate rate tracking logic
5. Load rule set from S3
6. Match rules + compute risk
7. Determine severity
8. Publish SNS alert if CRITICAL

---

## Project Structure

```
cloud-security-engine/
│
├── lambda/
│   └── lambda_function.py
│
├── rules/
│   └── iam_rules.json
│
├── docs/
│   └── architecture.png
│
├── schemas/
│
├── infra/
│
└── README.md
```

---

## Design Decisions

- TTL used for all state tables to prevent historical amplification of risk.
- Rules stored in S3 for separation of logic and execution.
- DynamoDB chosen for low-latency state evaluation.
- EventBridge used for real-time event routing.
- SNS used for decoupled alerting.

---

## Future Improvements

- Geo-location anomaly detection
- IAM entity behavioral profiling
- Alert throttling control
- Slack / webhook integration
- Automated remediation (Lambda response workflows)

---

## Author

Ananya Gupta  
Cloud Security / AWS Serverless Architecture Project
