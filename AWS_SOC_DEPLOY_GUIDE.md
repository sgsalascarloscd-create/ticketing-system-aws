# Automated AWS SOC Platform — Production Deployment Guide

This guide provides step-by-step instructions for deploying, configuring, and testing the fully automated AWS SOC platform in a production AWS environment.

---

## 1. Prerequisites

Before starting, ensure you have the following tools installed and configured:
1. **AWS CLI** v2 (configured with Administrator credentials/role).
2. **Terraform** >= 1.5.
3. **Docker** and **Docker Compose** v2 (for local verification).
4. **C++20 Compiler** and **CMake** / **Ninja** (if compiling locally without Docker).

---

## 2. Infrastructure Setup (AWS Terraform)

All cloud resources (VPC, CloudTrail, EventBridge rules, SQS DLQ, Lambda, ECS Fargate, ALB, and ECR) are defined as code in the `terraform/` directory.

### Step 2.1: Bootstrap State Storage
To host your remote state safely, first provision the remote S3 bucket and DynamoDB locking table:
```bash
cd terraform/bootstrap
terraform init
terraform apply -auto-approve
```
Save the outputs (bucket name, table name) to configure your main Terraform backend if desired.

### Step 2.2: Deploy Main Infrastructure
Initialize and apply the main Terraform stack:
```bash
cd ..
terraform init
terraform apply -auto-approve
```
**Key Resources Created:**
- **VPC & Load Balancers:** A secure network structure with public and private subnets. The ALB routes HTTP/HTTPS and WebSocket traffic.
- **AWS CloudTrail:** Captures data plane S3 operations and control plane IAM, EC2, STS, and VPC API calls.
- **Amazon EventBridge Rule:** Filters CloudTrail API telemetry and GuardDuty findings, directing them to the Lambda function.
- **AWS SQS DLQ:** Standard queue `${prefix}-lambda-dlq` to collect Lambda execution failures for analysis.
- **AWS Lambda Parser:** The Python runtime function that receives, enriches (via `boto3` SDK), signs (HMAC-SHA256), and POSTs the telemetries.
- **AWS GuardDuty:** Configured to publish findings to the EventBridge bus automatically.

---

## 3. C++ SOC Backend Deployment

The SOC backend is packaged as a container and deployed onto ECS Fargate.

### Step 3.1: Build and Push Container
Retrieve the ECR repository URL from Terraform outputs, then log in and push the compiled Docker image:
```bash
# Log in to Amazon ECR
aws ecr get-login-password --region <YOUR_REGION> | docker login --username AWS --password-stdin <ACCOUNT_ID>.dkr.ecr.<YOUR_REGION>.amazonaws.com

# Build the production target
docker build --target runtime -t incident-backend:latest .

# Tag and push to ECR
docker tag incident-backend:latest <ACCOUNT_ID>.dkr.ecr.<YOUR_REGION>.amazonaws.com/soc-app-ecr:latest
docker push <ACCOUNT_ID>.dkr.ecr.<YOUR_REGION>.amazonaws.com/soc-app-ecr:latest
```

### Step 3.2: Configure Task Environment Variables
The ECS Task definition will draw environment configs dynamically:
- `PORT`: `8080`
- `DB_PATH`: `/data/backend.db` (persisted using ECS Volume mounts)
- `LOG_LEVEL`: `info`
- `WEBHOOK_SECRET`: HMAC key matching the Lambda function's env configs.

---

## 4. Telemetry and Event Ingestion Flow

The SOC ingestion flow operates asynchronously without human intervention:

```text
 [AWS Action / Finding] ──► [EventBridge] ──► [Lambda (boto3 enrichment)] ──► [Backend C++ API (HMAC check)] ──► [Correlation & Ticket]
```

### 4.1. EventBridge Rule Configuration
The EventBridge pattern matches specific events from key services and all GuardDuty findings:
```json
{
  "source": [
    "aws.iam",
    "aws.s3",
    "aws.ec2",
    "aws.sts",
    "aws.vpc",
    "aws.guardduty"
  ],
  "detail-type": [
    "AWS API Call via CloudTrail",
    "AWS Console Sign-In via CloudTrail",
    "GuardDuty Finding"
  ]
}
```

### 4.2. Lambda Parser & SDK Ingestion
The Lambda is configured with a timeout of 15 seconds. If the C++ backend is offline, the Lambda retries with exponential backoff up to 3 times. If the post request still fails, it raises an exception, causing EventBridge to retry the execution and eventually route the raw JSON payload to the **SQS Dead Letter Queue** to prevent telemetry loss.

---

## 5. Testing and Validation

### Step 5.1: Local Compilation Verification
You can build and run unit tests locally to verify compilation:
```bash
cmake --preset ninja-debug
cmake --build --preset ninja-debug
./build/ninja-debug/tests/tests_incident_soc
```

### Step 5.2: Launch Local Dev Stack
Run the containerized backend locally for integration testing:
```bash
docker compose up --build -d
```

### Step 5.3: Run Automated Integration Tests
Execute the Python integration test script to verify endpoint signature checks, S3 exfiltration detection, and GuardDuty finding auto-ingestion:
```bash
python tests/integration_test.py
```

### Step 5.4: Frontend HUD Dashboard Check
1. Open `frontend/index.html` in your web browser.
2. In the top-right corner, check if the server pill shows green and reads `Localhost:8080 (Conectado)`.
3. In your browser's Developer Tools (F12) console, verify that WebSocket connection succeeded:
   `[SISTEMA] WebSocket conectado con éxito.`
4. Navigate to the **Simulador** tab and click **Simular Capital One**.
5. Observe the live floating **Toast Alert** popping up, and see the **Riesgo Acumulado** metric increment dynamically!
