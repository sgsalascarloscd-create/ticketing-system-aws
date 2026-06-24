import os
import json
import hmac
import hashlib
import time
import urllib.request
import urllib.parse
import logging
import boto3
from botocore.exceptions import ClientError

# Set up logging
logger = logging.getLogger()
logger.setLevel(logging.INFO)

def get_ec2_details(instance_id):
    """Enrich event with EC2 instance details using the AWS SDK."""
    if not instance_id:
        return {}
    try:
        ec2 = boto3.client('ec2')
        response = ec2.describe_instances(InstanceIds=[instance_id])
        reservations = response.get('Reservations', [])
        if reservations:
            instances = reservations[0].get('Instances', [])
            if instances:
                inst = instances[0]
                return {
                    "InstanceType": inst.get("InstanceType"),
                    "State": inst.get("State", {}).get("Name"),
                    "SubnetId": inst.get("SubnetId"),
                    "VpcId": inst.get("VpcId"),
                    "Tags": inst.get("Tags", []),
                    "SecurityGroups": inst.get("SecurityGroups", [])
                }
    except ClientError as e:
        logger.warning(f"Could not describe EC2 instance {instance_id}: {str(e)}")
    except Exception as e:
        logger.warning(f"EC2 enrichment failed: {str(e)}")
    return {}

def get_s3_bucket_policy(bucket_name):
    """Enrich S3 events with bucket policy using the AWS SDK."""
    if not bucket_name:
        return {}
    try:
        s3 = boto3.client('s3')
        policy = s3.get_bucket_policy(Bucket=bucket_name)
        return {
            "Policy": json.loads(policy.get('Policy', '{}')),
            "HasPolicy": True
        }
    except ClientError as e:
        logger.warning(f"Could not get policy for S3 bucket {bucket_name}: {str(e)}")
    except Exception as e:
        logger.warning(f"S3 policy enrichment failed: {str(e)}")
    return {"HasPolicy": False}

def get_sts_identity():
    """Verify Lambda caller context using STS."""
    try:
        sts = boto3.client('sts')
        identity = sts.get_caller_identity()
        return {
            "Account": identity.get("Account"),
            "Arn": identity.get("Arn"),
            "UserId": identity.get("UserId")
        }
    except Exception as e:
        logger.warning(f"STS get caller identity failed: {str(e)}")
        return {}

def lambda_handler(event, context):
    logger.info("Received event: " + json.dumps(event))
    
    # 1. Retrieve config from Environment Variables
    backend_url = os.environ.get("SOC_BACKEND_URL", "http://localhost:8080/api/v1/aws/events")
    webhook_secret = os.environ.get("WEBHOOK_SECRET", "lambda-soc-webhook-secret-token-key-2026")
    
    # 2. Identify and Normalize Telemetry Source (CloudTrail vs GuardDuty)
    source = event.get("source", "")
    detail_type = event.get("detail-type", "")
    detail = event.get("detail", {})
    
    if not detail:
        logger.error("Empty detail block in EventBridge record.")
        return {"statusCode": 400, "body": "Invalid EventBridge record structure"}
        
    normalized_payload = {}
    event_severity = "LOW"
    risk_score = 15

    # A. GuardDuty Finding Normalization
    if source == "aws.guardduty" or detail_type == "GuardDuty Finding":
        gd_severity_val = detail.get("severity", 0.0) # Scale 0.0 - 10.0
        
        # Calculate Risk and Severity
        risk_score = int(gd_severity_val * 10)
        if gd_severity_val >= 8.0:
            event_severity = "CRITICAL"
        elif gd_severity_val >= 6.0:
            event_severity = "HIGH"
        elif gd_severity_val >= 4.0:
            event_severity = "MEDIUM"
        else:
            event_severity = "LOW"
            
        # Parse connection IP if available
        src_ip = "0.0.0.0"
        action = detail.get("service", {}).get("action", {})
        network_connection = action.get("networkConnectionAction", {})
        if network_connection:
            src_ip = network_connection.get("remoteIpDetails", {}).get("ipAddressV4", "0.0.0.0")
        else:
            # Fallback checks for other types of actions
            dns_action = action.get("dnsRequestAction", {})
            if dns_action:
                src_ip = "0.0.0.0" # Local machine DNS query
            
        # Attempt to enrich with EC2 details if instance is involved
        resource = detail.get("resource", {})
        instance_details = {}
        if resource.get("resourceType") == "Instance":
            instance_id = resource.get("instanceDetails", {}).get("instanceId")
            if instance_id:
                instance_details = get_ec2_details(instance_id)

        normalized_payload = {
            "eventID": detail.get("id"),
            "eventName": detail.get("type", "GuardDutyFinding"),
            "eventSource": "guardduty.amazonaws.com",
            "eventTime": detail.get("createdAt", event.get("time")),
            "sourceIPAddress": src_ip,
            "userAgent": "AWS GuardDuty",
            "userIdentity": {
                "type": "GuardDutyFinding",
                "arn": resource.get("accessKeyDetails", {}).get("userType", "unknown"),
                "details": resource
            },
            "requestParameters": detail, # Store the raw finding details
            "responseElements": {
                "title": detail.get("title"),
                "description": detail.get("description"),
                "severity": gd_severity_val,
                "enrichedEC2": instance_details
            },
            "riskScore": risk_score,
            "severity": event_severity
        }
        
    # B. CloudTrail API Event Normalization
    else:
        event_name = detail.get("eventName", "Unknown")
        
        # Determine risk score and severity based on EventName
        risk_map = {
            "ListBuckets": 20,
            "GetObject": 30,
            "AssumeRole": 40,
            "CreateAccessKey": 60,
            "AttachUserPolicy": 50,
            "PutUserPolicy": 50,
            "PutBucketPolicy": 50,
            "PassRole": 60,
            "StopLogging": 70,
            "DeleteTrail": 70,
            "CreateUser": 40,
            "DeleteObject": 40,
            "GetCallerIdentity": 15,
            "ListObjects": 20,
            "DeleteAccessKey": 30
        }
        risk_score = risk_map.get(event_name, 15)
        
        if risk_score >= 70:
            event_severity = "CRITICAL"
        elif risk_score >= 50:
            event_severity = "HIGH"
        elif risk_score >= 30:
            event_severity = "MEDIUM"
        else:
            event_severity = "LOW"
            
        # SDK enrichment
        enriched_data = {}
        # S3 GetObject / PutBucketPolicy enrichment
        if detail.get("eventSource") == "s3.amazonaws.com":
            req_params = detail.get("requestParameters", {})
            bucket_name = req_params.get("bucketName", "")
            if bucket_name:
                enriched_data["s3_policy"] = get_s3_bucket_policy(bucket_name)
                
        # EC2 instance related enrichment
        elif detail.get("eventSource") == "ec2.amazonaws.com":
            req_params = detail.get("requestParameters", {})
            instance_id = req_params.get("instanceId") or req_params.get("instancesSet", {}).get("items", [{}])[0].get("instanceId")
            if instance_id:
                enriched_data["ec2_metadata"] = get_ec2_details(instance_id)

        # STS context validation
        elif detail.get("eventSource") == "sts.amazonaws.com":
            enriched_data["sts_caller"] = get_sts_identity()

        normalized_payload = {
            "eventID": detail.get("eventID"),
            "eventName": event_name,
            "eventSource": detail.get("eventSource", "Unknown"),
            "eventTime": detail.get("eventTime"),
            "sourceIPAddress": detail.get("sourceIPAddress", "0.0.0.0"),
            "userAgent": detail.get("userAgent", "Unknown"),
            "userIdentity": detail.get("userIdentity", {}),
            "requestParameters": detail.get("requestParameters", {}),
            "responseElements": detail.get("responseElements", {}),
            "riskScore": risk_score,
            "severity": event_severity
        }
        
        # Merge enrichment into responseElements
        if enriched_data:
            normalized_payload["responseElements"]["sdkEnriched"] = enriched_data

    # 3. Sign payload with HMAC-SHA256
    payload_str = json.dumps(normalized_payload, sort_keys=True)
    signature = hmac.new(
        webhook_secret.encode('utf-8'),
        payload_str.encode('utf-8'),
        hashlib.sha256
    ).hexdigest()
    
    signature_header = f"sha256={signature}"
    logger.info(f"Signed payload with signature: {signature_header}")

    # 4. Post payload to Drogon SOC Backend (with up to 3 retries and backoff)
    req = urllib.request.Request(
        backend_url,
        data=payload_str.encode('utf-8'),
        headers={
            "Content-Type": "application/json",
            "X-SOC-Signature": signature_header
        },
        method="POST"
    )
    
    max_retries = 3
    for attempt in range(max_retries):
        try:
            logger.info(f"Forwarding payload to backend (Attempt {attempt + 1}/{max_retries}) at {backend_url}...")
            with urllib.request.urlopen(req, timeout=5) as response:
                response_body = response.read().decode('utf-8')
                logger.info(f"Backend Response status={response.status}, body={response_body}")
                return {
                    "statusCode": 200,
                    "body": json.dumps({
                        "message": "Event forwarded successfully",
                        "backend_response": response_body
                    })
                }
        except Exception as e:
            logger.warning(f"Attempt {attempt + 1} failed: {str(e)}")
            if attempt < max_retries - 1:
                sleep_time = 2 ** attempt # Exponential sleep: 1s, 2s
                logger.info(f"Sleeping for {sleep_time} seconds before retrying...")
                time.sleep(sleep_time)
            else:
                # Final fail: raise the error so that Lambda triggers retries and eventually fails to SQS DLQ
                logger.error(f"Failed to post to backend after {max_retries} attempts.")
                raise e
