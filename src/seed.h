#pragma once
#include "database.h"
#include "models/soc_models.h"
#include <cstdlib>
#include <spdlog/spdlog.h>
#include <vector>
#include <algorithm>

inline void seed_correlation_rules(Database &db) {
  auto existing = db.storage().get_all<CorrelationRule>();
  if (!existing.empty()) {
    spdlog::info("Database already has {} correlation rules, skipping rules seed",
                 existing.size());
    return;
  }

  auto make = [](const char *name, const char *desc, const char *cond,
                 int window, const char *sev) {
    CorrelationRule r;
    r.name = name;
    r.description = desc;
    r.conditions = cond;
    r.time_window = window;
    r.severity = sev;
    r.active = 1;
    return r;
  };

  std::vector<CorrelationRule> rules;
  rules.push_back(make("Possible IAM Credential Compromise",
                       "Secuencia sospechosa: GetCallerIdentity -> ListBuckets -> GetBucketPolicy (posible compromiso IAM)",
                       "{\"type\":\"sequence\",\"events\":[\"GetCallerIdentity\",\"ListBuckets\",\"GetBucketPolicy\"]}",
                       60, "High"));

  rules.push_back(make("Potential S3 Data Exfiltration",
                       "Secuencia sospechosa: AssumeRole -> ListBuckets -> GetObject -> GetObject -> GetObject (posible exfiltracion S3)",
                       "{\"type\":\"sequence\",\"events\":[\"AssumeRole\",\"ListBuckets\",\"GetObject\",\"GetObject\",\"GetObject\"]}",
                       60, "Critical"));

  rules.push_back(make("SSRF contra EC2 Metadata Service",
                       "Uso de credenciales temporales EC2 desde una IP externa (posible compromiso por SSRF)",
                       "{\"type\":\"property\",\"event_name\":\"AssumeRole\",\"ec2_role\":true,\"external_ip\":true}",
                       60, "Critical"));

  rules.push_back(make("Uso anómalo de credenciales temporales IAM",
                       "Acceso anómalo detectado mediante credenciales temporales IAM desde IP pública",
                       "{\"type\":\"property\",\"temp_creds\":true,\"external_ip\":true}",
                       60, "High"));

  rules.push_back(make("Possible S3 Data Exfiltration",
                       "Detección de comandos secuenciales de enumeración (GetCallerIdentity + ListBuckets + GetObject) - cloud_breach_s3",
                       "{\"type\":\"sequence\",\"events\":[\"GetCallerIdentity\",\"ListBuckets\",\"GetObject\"]}",
                       60, "Critical"));

  rules.push_back(make("Acceso a buckets S3 sensibles",
                       "Acceso no autorizado a buckets S3 sensibles utilizando credenciales temporales desde IP externa",
                       "{\"type\":\"property\",\"event_name\":\"GetObject\",\"bucket\":\"capital-one-sensitive-data\",\"temp_creds\":true,\"external_ip\":true}",
                       60, "Critical"));

  rules.push_back(make("Descarga masiva de archivos S3",
                       "Descarga masiva de archivos desde buckets S3 en un corto periodo de tiempo (posible exfiltración)",
                       "{\"type\":\"threshold\",\"event_name\":\"GetObject\",\"limit\":5}",
                       10, "High"));

  rules.push_back(make("Modificación crítica de Security Group",
                       "Apertura crítica de puertos en Security Groups permitiendo tráfico global (0.0.0.0/0)",
                       "{\"type\":\"property\",\"event_name\":\"AuthorizeSecurityGroupIngress\",\"cidr\":\"0.0.0.0/0\"}",
                       60, "High"));

  rules.push_back(make("Cambios sospechosos en IAM",
                       "Creación de usuarios o asignación de permisos administrativos sospechosos en IAM",
                       "{\"type\":\"any_of\",\"events\":[\"CreateUser\",\"CreateAccessKey\",\"AttachUserPolicy\",\"PutUserPolicy\"]}",
                       60, "High"));

  rules.push_back(make("Evasión de defensas en CloudTrail",
                       "Intento de desactivar o eliminar registros de auditoría de CloudTrail",
                       "{\"type\":\"any_of\",\"events\":[\"StopLogging\",\"DeleteTrail\"]}",
                       60, "Critical"));

  rules.push_back(make("Tampering de directivas S3",
                       "Modificación de políticas de acceso público a buckets S3",
                       "{\"type\":\"any_of\",\"events\":[\"PutBucketPolicy\"]}",
                       60, "High"));

  rules.push_back(make("Creación de llaves de acceso en IAM",
                       "Creación de nuevas Access Keys para persistencia o exfiltración de credenciales",
                       "{\"type\":\"any_of\",\"events\":[\"CreateAccessKey\"]}",
                       60, "High"));

  rules.push_back(make("Uso de privilegios PassRole",
                       "Intento de delegar o transferir roles IAM a recursos como EC2",
                       "{\"type\":\"any_of\",\"events\":[\"PassRole\"]}",
                       60, "High"));

  for (auto &r : rules) {
    db.storage().insert(r);
  }
  spdlog::info("Seeded {} correlation rules into the database", rules.size());
}

inline void seed_incidents(Database &db) {
  // Seed the rules first
  seed_correlation_rules(db);

  const char *env = std::getenv("SEED_DB");
  if (!env || std::string(env) != "true") {
    spdlog::info("SEED_DB not set or not 'true', skipping seed");
    return;
  }

  auto existing = db.get_all();
  if (!existing.empty()) {
    spdlog::info("Database already has {} incidents, skipping seed",
                 existing.size());
    return;
  }

  auto make = [](const char *title, const char *desc, const char *severity,
                 const char *status, int risk, const char *service,
                 const char *user, const char *ip, const char *mitre, const char *tkt) {
    Incident inc;
    inc.title = title;
    inc.description = desc;
    inc.severity = severity;
    inc.status = status;
    inc.risk_score = risk;
    inc.aws_service = service;
    inc.aws_user = user;
    inc.source_ip = ip;
    inc.first_seen = std::time(nullptr) - 3600; // 1 hour ago
    inc.last_seen = std::time(nullptr);
    inc.mitre_attack = mitre;
    inc.ticket_id = tkt;
    return inc;
  };

  std::vector<Incident> seeds;
  seeds.push_back(make("SQL injection attempt", "SQL injection detected on login endpoint", "CRITICAL", "OPEN", 85, "EC2", "anonymous", "203.0.113.50", "T1190", "TKT-2026-10001"));
  seeds.push_back(make("Unauthorized credential creation", "CreateAccessKey execution detected by Operator user", "HIGH", "IN_PROGRESS", 65, "IAM", "Operator", "198.51.100.12", "T1098", "TKT-2026-10002"));
  seeds.push_back(make("EC2 Metadata Access Anomalous", "SSRF attempt targeting metadata endpoint", "MEDIUM", "CLOSED", 45, "STS", "EC2WafInstanceRole", "203.0.113.50", "T1078", "TKT-2026-10003"));

  for (auto &inc : seeds) {
    db.create(inc);
  }
  spdlog::info("Seeded {} incidents into the database", seeds.size());
}


