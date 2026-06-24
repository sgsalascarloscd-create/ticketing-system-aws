#pragma once
#include <ctime>
#include <sqlite_orm/sqlite_orm.h>
#include <string>

struct Incident {
  int id = 0;
  std::string title;
  std::string description;
  std::string severity;      // INFO, LOW, MEDIUM, HIGH, CRITICAL
  std::string status;        // OPEN, IN_PROGRESS, CLOSED
  int risk_score = 0;        // 0-100
  std::string aws_service;
  std::string aws_user;
  std::string source_ip;
  std::time_t first_seen = 0;
  std::time_t last_seen = 0;
  std::string mitre_attack;  // MITRE technique (e.g. T1530)
  std::string ticket_id;     // Format: TKT-YYYY-XXXXX
  
  // Compatibility fields for Database class compilation
  std::time_t created_at = 0;
  std::time_t updated_at = 0;
};

inline auto make_incident_table() {
  using namespace sqlite_orm;
  return make_table(
      "incidents",
      make_column("id", &Incident::id, primary_key().autoincrement()),
      make_column("title", &Incident::title),
      make_column("description", &Incident::description),
      make_column("severity", &Incident::severity),
      make_column("status", &Incident::status),
      make_column("risk_score", &Incident::risk_score),
      make_column("aws_service", &Incident::aws_service),
      make_column("aws_user", &Incident::aws_user),
      make_column("source_ip", &Incident::source_ip),
      make_column("first_seen", &Incident::first_seen),
      make_column("last_seen", &Incident::last_seen),
      make_column("mitre_attack", &Incident::mitre_attack),
      make_column("ticket_id", &Incident::ticket_id));
}

