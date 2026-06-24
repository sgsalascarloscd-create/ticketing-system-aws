#include <catch2/catch_test_macros.hpp>
#include "database.h"
#include "services/soc_service.h"
#include "seed.h"
#include <nlohmann/json.hpp>
#include <ctime>

TEST_CASE("Database and Ingestion Verification", "[ingest]") {
    Database db(":memory:");
    SocService service(db);

    SECTION("Ingest Event successfully") {
        nlohmann::json event_json = {
            {"eventID", "ev-test-1"},
            {"eventName", "GetCallerIdentity"},
            {"eventSource", "sts.amazonaws.com"},
            {"eventTime", std::time(nullptr)},
            {"sourceIPAddress", "203.0.113.50"},
            {"userAgent", "aws-cli/2.0"},
            {"userIdentity", {{"type", "AssumedRole"}}},
            {"riskScore", 15},
            {"severity", "LOW"}
        };
        
        int id = service.ingest_event(event_json);
        REQUIRE(id > 0);
        
        auto events = service.get_all_events();
        REQUIRE(events.size() == 1);
        REQUIRE(events[0].event_id == "ev-test-1");
        REQUIRE(events[0].event_name == "GetCallerIdentity");
        REQUIRE(events[0].risk_score == 15);
        REQUIRE(events[0].severity == "LOW");
    }
}

TEST_CASE("Correlation Rules Engine Match", "[correlation]") {
    Database db(":memory:");
    SocService service(db);
    
    // Seed rules
    seed_correlation_rules(db);
    
    SECTION("Match Caso 1 - Possible IAM Credential Compromise") {
        std::time_t now = std::time(nullptr);
        
        nlohmann::json ev1 = {
            {"eventID", "ev-c1-1"},
            {"eventName", "GetCallerIdentity"},
            {"eventSource", "sts.amazonaws.com"},
            {"eventTime", now - 10},
            {"sourceIPAddress", "203.0.113.50"},
            {"userIdentity", {{"type", "IAMUser"}, {"userName", "CloudAdmin"}}}
        };
        
        nlohmann::json ev2 = {
            {"eventID", "ev-c1-2"},
            {"eventName", "ListBuckets"},
            {"eventSource", "s3.amazonaws.com"},
            {"eventTime", now - 5},
            {"sourceIPAddress", "203.0.113.50"},
            {"userIdentity", {{"type", "IAMUser"}, {"userName", "CloudAdmin"}}}
        };
        
        nlohmann::json ev3 = {
            {"eventID", "ev-c1-3"},
            {"eventName", "GetBucketPolicy"},
            {"eventSource", "s3.amazonaws.com"},
            {"eventTime", now},
            {"sourceIPAddress", "203.0.113.50"},
            {"userIdentity", {{"type", "IAMUser"}, {"userName", "CloudAdmin"}}}
        };
        
        service.ingest_event(ev1);
        service.ingest_event(ev2);
        
        auto incidents_before = db.get_all();
        bool has_iam_compromise = false;
        for (const auto &inc : incidents_before) {
            if (inc.title == "Possible IAM Credential Compromise") has_iam_compromise = true;
        }
        REQUIRE_FALSE(has_iam_compromise);
        
        service.ingest_event(ev3);
        
        auto incidents_after = db.get_all();
        bool has_iam_compromise_after = false;
        for (const auto &inc : incidents_after) {
            if (inc.title == "Possible IAM Credential Compromise") {
                has_iam_compromise_after = true;
                REQUIRE(inc.severity == "HIGH");
                REQUIRE(inc.mitre_attack == "TA0006, TA0007");
            }
        }
        REQUIRE(has_iam_compromise_after);
    }

    SECTION("Match Caso 2 - Potential S3 Data Exfiltration") {
        std::time_t now = std::time(nullptr);
        
        nlohmann::json ev1 = {
            {"eventID", "ev-c2-1"},
            {"eventName", "AssumeRole"},
            {"eventSource", "sts.amazonaws.com"},
            {"eventTime", now - 20},
            {"sourceIPAddress", "203.0.113.50"},
            {"userIdentity", {{"type", "AssumedRole"}, {"arn", "arn:aws:iam::1111:role/Test"}}}
        };
        
        nlohmann::json ev2 = {
            {"eventID", "ev-c2-2"},
            {"eventName", "ListBuckets"},
            {"eventSource", "s3.amazonaws.com"},
            {"eventTime", now - 15},
            {"sourceIPAddress", "203.0.113.50"},
            {"userIdentity", {{"type", "AssumedRole"}, {"arn", "arn:aws:iam::1111:role/Test"}}}
        };
        
        nlohmann::json ev3 = {
            {"eventID", "ev-c2-3"},
            {"eventName", "GetObject"},
            {"eventSource", "s3.amazonaws.com"},
            {"eventTime", now - 10},
            {"sourceIPAddress", "203.0.113.50"},
            {"userIdentity", {{"type", "AssumedRole"}, {"arn", "arn:aws:iam::1111:role/Test"}}},
            {"requestParameters", {{"bucketName", "test-bucket"}}}
        };

        nlohmann::json ev4 = ev3;
        ev4["eventID"] = "ev-c2-4";
        ev4["eventTime"] = now - 5;
        
        nlohmann::json ev5 = ev3;
        ev5["eventID"] = "ev-c2-5";
        ev5["eventTime"] = now;

        service.ingest_event(ev1);
        service.ingest_event(ev2);
        service.ingest_event(ev3);
        service.ingest_event(ev4);
        service.ingest_event(ev5);

        auto incidents = db.get_all();
        bool has_exfil = false;
        for (const auto &inc : incidents) {
            if (inc.title == "Potential S3 Data Exfiltration") {
                has_exfil = true;
                REQUIRE(inc.severity == "CRITICAL");
                REQUIRE(inc.mitre_attack == "TA0010");
            }
        }
        REQUIRE(has_exfil);
    }

    SECTION("Match Caso 3 - Potential Capital One Style Attack Chain") {
        std::time_t now = std::time(nullptr);
        
        // Phase 1: Temporary credentials obtained (AssumeRole)
        nlohmann::json ev1 = {
            {"eventID", "ev-c3-1"},
            {"eventName", "AssumeRole"},
            {"eventSource", "sts.amazonaws.com"},
            {"eventTime", now - 40},
            {"sourceIPAddress", "203.0.113.50"}, // Attacker IP
            {"userIdentity", {{"type", "AssumedRole"}, {"arn", "arn:aws:iam::1111:role/EC2WafInstanceRole"}, {"sessionName", "i-123"}}}
        };
        
        // Phase 2: Enumeration of buckets (ListBuckets)
        nlohmann::json ev2 = {
            {"eventID", "ev-c3-2"},
            {"eventName", "ListBuckets"},
            {"eventSource", "s3.amazonaws.com"},
            {"eventTime", now - 30},
            {"sourceIPAddress", "203.0.113.50"},
            {"userIdentity", {{"type", "AssumedRole"}, {"arn", "arn:aws:iam::1111:role/EC2WafInstanceRole"}, {"sessionName", "i-123"}, {"accessKeyId", "ASIAXX"}}}
        };
        
        // Phase 3: Access to sensitive bucket & download multiple files
        nlohmann::json ev3 = {
            {"eventID", "ev-c3-3"},
            {"eventName", "GetObject"},
            {"eventSource", "s3.amazonaws.com"},
            {"eventTime", now - 20},
            {"sourceIPAddress", "203.0.113.50"},
            {"userIdentity", {{"type", "AssumedRole"}, {"arn", "arn:aws:iam::1111:role/EC2WafInstanceRole"}, {"sessionName", "i-123"}, {"accessKeyId", "ASIAXX"}}},
            {"requestParameters", {{"bucketName", "capital-one-sensitive-data"}, {"key", "file1.csv"}}}
        };

        nlohmann::json ev4 = ev3;
        ev4["eventID"] = "ev-c3-4";
        ev4["eventTime"] = now - 10;
        ev4["requestParameters"]["key"] = "file2.csv";

        nlohmann::json ev5 = ev3;
        ev5["eventID"] = "ev-c3-5";
        ev5["eventTime"] = now;
        ev5["requestParameters"]["key"] = "file3.csv";

        service.ingest_event(ev1);
        service.ingest_event(ev2);
        service.ingest_event(ev3);
        service.ingest_event(ev4);
        service.ingest_event(ev5);

        auto incidents = db.get_all();
        bool has_c1_chain = false;
        for (const auto &inc : incidents) {
            if (inc.title == "Potential Capital One Style Attack Chain") {
                has_c1_chain = true;
                REQUIRE(inc.severity == "CRITICAL");
                REQUIRE(inc.mitre_attack == "TA0001, TA0006, TA0007, TA0010");
            }
        }
        REQUIRE(has_c1_chain);
    }

    SECTION("GuardDuty auto-ticket ingestion") {
        nlohmann::json gd_event = {
            {"eventID", "gd-finding-123"},
            {"eventName", "UnauthorizedAccess:EC2/TorClient"},
            {"eventSource", "guardduty.amazonaws.com"},
            {"eventTime", std::time(nullptr)},
            {"sourceIPAddress", "198.51.100.12"},
            {"severity", "HIGH"},
            {"riskScore", 80},
            {"requestParameters", {{"findingId", "gd-finding-123"}, {"details", "EC2 Tor communication"}}}
        };

        service.ingest_event(gd_event);

        auto incidents = db.get_all();
        bool has_gd_ticket = false;
        for (const auto &inc : incidents) {
            if (inc.title == "GuardDuty Finding: UnauthorizedAccess:EC2/TorClient") {
                has_gd_ticket = true;
                REQUIRE(inc.severity == "HIGH");
                REQUIRE(inc.mitre_attack == "TA0001");
            }
        }
        REQUIRE(has_gd_ticket);
    }
}
