import urllib.request
import json
import hmac
import hashlib
import time
import sys

API_BASE = "http://localhost:8080"
SECRET = "lambda-soc-webhook-secret-token-key-2026"

def sign_payload(payload_str, secret):
    sig = hmac.new(secret.encode('utf-8'), payload_str.encode('utf-8'), hashlib.sha256).hexdigest()
    return f"sha256={sig}"

def send_event(event_dict):
    payload_str = json.dumps(event_dict, sort_keys=True)
    signature = sign_payload(payload_str, SECRET)
    
    url = f"{API_BASE}/api/v1/aws/events"
    req = urllib.request.Request(
        url,
        data=payload_str.encode('utf-8'),
        headers={
            "Content-Type": "application/json",
            "X-SOC-Signature": signature
        },
        method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            body = r.read().decode('utf-8')
            return r.status, json.loads(body)
    except Exception as e:
        print(f"Error sending event: {e}")
        return None, None

def get_incidents():
    url = f"{API_BASE}/api/v1/incidents"
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            body = r.read().decode('utf-8')
            return json.loads(body)
    except Exception as e:
        print(f"Error fetching incidents: {e}")
        return []

def main():
    print("Starting SOC Automated Integration Test...")
    print("Checking backend availability...")
    
    # 1. Check if backend is running
    try:
        urllib.request.urlopen(f"{API_BASE}/api/v1/incidents", timeout=2)
    except Exception as e:
        print(f"Backend at {API_BASE} is not reachable: {e}")
        print("Please make sure the backend server is running (e.g. docker compose up) before starting this test.")
        sys.exit(1)

    initial_incidents_count = len(get_incidents())
    print(f"Connected. Initial incident count: {initial_incidents_count}")

    now = int(time.time())

    # --- Scenario 1: Possible IAM Credential Compromise ---
    print("\nExecuting Scenario 1: Possible IAM Credential Compromise sequence...")
    events_s1 = [
        {"eventID": "c1-ev-1", "eventName": "GetCallerIdentity", "eventSource": "sts.amazonaws.com", "eventTime": now - 5, "sourceIPAddress": "198.51.100.99", "userAgent": "TestCli", "userIdentity": {"type": "IAMUser", "userName": "CompromisedOperator"}},
        {"eventID": "c1-ev-2", "eventName": "ListBuckets", "eventSource": "s3.amazonaws.com", "eventTime": now - 3, "sourceIPAddress": "198.51.100.99", "userAgent": "TestCli", "userIdentity": {"type": "IAMUser", "userName": "CompromisedOperator"}},
        {"eventID": "c1-ev-3", "eventName": "GetBucketPolicy", "eventSource": "s3.amazonaws.com", "eventTime": now, "sourceIPAddress": "198.51.100.99", "userAgent": "TestCli", "userIdentity": {"type": "IAMUser", "userName": "CompromisedOperator"}},
    ]
    for ev in events_s1:
        status, resp = send_event(ev)
        print(f"Sent {ev['eventName']} -> status={status}, resp={resp}")
        time.sleep(0.5)

    # --- Scenario 2: Potential S3 Data Exfiltration ---
    print("\nExecuting Scenario 2: Potential S3 Data Exfiltration sequence...")
    events_s2 = [
        {"eventID": "c2-ev-1", "eventName": "AssumeRole", "eventSource": "sts.amazonaws.com", "eventTime": now - 10, "sourceIPAddress": "203.0.113.111", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:iam::1111:role/HelperRole"}},
        {"eventID": "c2-ev-2", "eventName": "ListBuckets", "eventSource": "s3.amazonaws.com", "eventTime": now - 8, "sourceIPAddress": "203.0.113.111", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:iam::1111:role/HelperRole"}},
        {"eventID": "c2-ev-3", "eventName": "GetObject", "eventSource": "s3.amazonaws.com", "eventTime": now - 6, "sourceIPAddress": "203.0.113.111", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:iam::1111:role/HelperRole"}, "requestParameters": {"bucketName": "data-bucket", "key": "1.csv"}},
        {"eventID": "c2-ev-4", "eventName": "GetObject", "eventSource": "s3.amazonaws.com", "eventTime": now - 4, "sourceIPAddress": "203.0.113.111", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:iam::1111:role/HelperRole"}, "requestParameters": {"bucketName": "data-bucket", "key": "2.csv"}},
        {"eventID": "c2-ev-5", "eventName": "GetObject", "eventSource": "s3.amazonaws.com", "eventTime": now, "sourceIPAddress": "203.0.113.111", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:iam::1111:role/HelperRole"}, "requestParameters": {"bucketName": "data-bucket", "key": "3.csv"}},
    ]
    for ev in events_s2:
        status, resp = send_event(ev)
        print(f"Sent {ev['eventName']} -> status={status}, resp={resp}")
        time.sleep(0.5)

    # --- Scenario 3: AWS GuardDuty Finding Ingestion ---
    print("\nExecuting Scenario 3: GuardDuty finding ingestion...")
    gd_finding = {
        "eventID": "gd-find-prod-999",
        "eventName": "UnauthorizedAccess:EC2/TorIPCaller",
        "eventSource": "guardduty.amazonaws.com",
        "eventTime": now,
        "sourceIPAddress": "198.51.100.12",
        "severity": "CRITICAL",
        "riskScore": 90,
        "requestParameters": {"findingId": "gd-find-prod-999", "type": "UnauthorizedAccess:EC2/TorIPCaller"}
    }
    status, resp = send_event(gd_finding)
    print(f"Sent GuardDuty finding -> status={status}, resp={resp}")

    # --- Validation ---
    print("\nValidating results...")
    time.sleep(1) # wait for DB write
    incidents = get_incidents()
    
    print(f"Current incidents count: {len(incidents)}")
    
    has_iam_compromise = False
    has_s3_exfil = False
    has_guardduty = False

    for inc in incidents:
        print(f"Incident Found: [{inc['ticket_id']}] Title: {inc['title']}, Severity: {inc['severity']}, MITRE: {inc['mitre_attack']}")
        if inc['title'] == "Possible IAM Credential Compromise":
            has_iam_compromise = True
            assert inc['severity'] == "HIGH", "IAM Compromise severity should be HIGH"
        elif inc['title'] == "Potential S3 Data Exfiltration":
            has_s3_exfil = True
            assert inc['severity'] == "CRITICAL", "S3 Exfiltration severity should be CRITICAL"
        elif inc['title'] == "GuardDuty Finding: UnauthorizedAccess:EC2/TorIPCaller":
            has_guardduty = True
            assert inc['severity'] == "CRITICAL", "GuardDuty finding severity should be CRITICAL"

    if has_iam_compromise and has_s3_exfil and has_guardduty:
        print("\n[SUCCESS] All incident correlation and GuardDuty ingestion scenarios passed successfully!")
    else:
        print("\n[FAILURE] Missing simulated incidents in the database validation step.")
        sys.exit(1)

if __name__ == "__main__":
    main()
