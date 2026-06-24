#include "detection_engine.h"

std::string DetectionEngine::map_mitre(const std::string &event_name) {
    if (event_name == "AssumeRole") {
        return "T1078"; // Valid Accounts
    } else if (event_name == "GetObject" || event_name == "ListBuckets" || event_name == "ListObjects") {
        return "T1530"; // Data from Cloud Shared Storage
    } else if (event_name == "CreateAccessKey" || event_name == "AttachUserPolicy" || 
               event_name == "PutUserPolicy" || event_name == "CreateUser" || 
               event_name == "PutBucketPolicy") {
        return "T1098"; // Account Manipulation
    } else if (event_name == "PassRole") {
        return "T1548"; // Abuse Elevation Control Mechanism
    } else if (event_name == "StopLogging" || event_name == "DeleteTrail") {
        return "T1562"; // Impair Defenses
    } else if (event_name == "GetCallerIdentity") {
        return "T1082"; // System Information Discovery
    }
    return "T1082"; // Discovery (generic)
}

int DetectionEngine::get_base_risk_score(const std::string &event_name) {
    if (event_name == "ListBuckets") {
        return 20;
    } else if (event_name == "GetObject") {
        return 30;
    } else if (event_name == "AssumeRole") {
        return 40;
    } else if (event_name == "CreateAccessKey") {
        return 60;
    } else if (event_name == "AttachUserPolicy" || event_name == "PutUserPolicy" || event_name == "PutBucketPolicy") {
        return 50;
    } else if (event_name == "PassRole") {
        return 60;
    } else if (event_name == "StopLogging" || event_name == "DeleteTrail") {
        return 70;
    } else if (event_name == "CreateUser") {
        return 40;
    } else if (event_name == "DeleteObject") {
        return 40;
    } else if (event_name == "GetCallerIdentity") {
        return 15;
    } else if (event_name == "ListObjects") {
        return 20;
    } else if (event_name == "DeleteAccessKey") {
        return 30;
    }
    return 15; // default low-severity action
}

std::string DetectionEngine::map_severity(int risk_score) {
    if (risk_score >= 80) {
        return "CRITICAL";
    } else if (risk_score >= 60) {
        return "HIGH";
    } else if (risk_score >= 40) {
        return "MEDIUM";
    } else if (risk_score >= 15) {
        return "LOW";
    }
    return "INFO";
}
