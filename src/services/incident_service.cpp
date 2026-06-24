#include "incident_service.h"

IncidentService::IncidentService(Database &db) : db_(db) {}

std::vector<Incident> IncidentService::getAll() { return db_.get_all(); }

std::optional<Incident> IncidentService::getById(int id) {
  return db_.get_by_id(id);
}

int IncidentService::create(const nlohmann::json &body) {
  Incident inc;
  
  // Backwards compatibility validation
  if (body.contains("description") && body["description"].is_string()) {
    inc.description = body["description"].get<std::string>();
  } else {
    inc.description = "Manual Incident Entry";
  }

  // Map fields with fallback
  inc.title = body.contains("title") && body["title"].is_string()
                 ? body["title"].get<std::string>()
                 : (body.contains("threat") && body["threat"].is_string()
                        ? body["threat"].get<std::string>()
                        : "Manual Alert");

  inc.severity = body.contains("severity") && body["severity"].is_string()
                    ? body["severity"].get<std::string>()
                    : "MEDIUM";
  // Convert old priority field if present
  if (body.contains("priority") && body["priority"].is_number_integer()) {
    int pri = body["priority"].get<int>();
    if (pri == 5) inc.severity = "CRITICAL";
    else if (pri == 4) inc.severity = "HIGH";
    else if (pri == 3) inc.severity = "MEDIUM";
    else if (pri == 2) inc.severity = "LOW";
    else inc.severity = "INFO";
  }

  inc.status = body.contains("status") && body["status"].is_string()
                  ? body["status"].get<std::string>()
                  : "OPEN";
  // Standardize status string to uppercase
  std::transform(inc.status.begin(), inc.status.end(), inc.status.begin(), ::toupper);

  inc.risk_score = body.contains("risk_score") && body["risk_score"].is_number_integer()
                      ? body["risk_score"].get<int>()
                      : (inc.severity == "CRITICAL" ? 85 : (inc.severity == "HIGH" ? 65 : (inc.severity == "MEDIUM" ? 45 : 25)));

  inc.aws_service = body.contains("aws_service") && body["aws_service"].is_string()
                       ? body["aws_service"].get<std::string>()
                       : "Manual";

  inc.aws_user = body.contains("aws_user") && body["aws_user"].is_string()
                    ? body["aws_user"].get<std::string>()
                    : (body.contains("responsible") && body["responsible"].is_string()
                           ? body["responsible"].get<std::string>()
                           : "admin");

  inc.source_ip = body.contains("source_ip") && body["source_ip"].is_string()
                     ? body["source_ip"].get<std::string>()
                     : (body.contains("actor") && body["actor"].is_string()
                            ? body["actor"].get<std::string>()
                            : "127.0.0.1");

  inc.first_seen = body.contains("first_seen") && body["first_seen"].is_number_integer()
                      ? body["first_seen"].get<std::time_t>()
                      : std::time(nullptr);

  inc.last_seen = body.contains("last_seen") && body["last_seen"].is_number_integer()
                     ? body["last_seen"].get<std::time_t>()
                     : std::time(nullptr);

  inc.mitre_attack = body.contains("mitre_attack") && body["mitre_attack"].is_string()
                        ? body["mitre_attack"].get<std::string>()
                        : "";

  inc.ticket_id = ""; // generated below

  int incident_id = db_.create(inc);
  inc.id = incident_id;

  inc.ticket_id = "TKT-2026-" + std::to_string(10000 + incident_id);
  db_.update(inc);

  return incident_id;
}

void IncidentService::update(int id, const nlohmann::json &body) {
  auto inc = db_.get_by_id(id);
  if (!inc) {
    throw std::runtime_error("Incident not found");
  }

  if (body.contains("title") && body["title"].is_string())
    inc->title = body["title"].get<std::string>();
  if (body.contains("threat") && body["threat"].is_string())
    inc->title = body["threat"].get<std::string>();
  if (body.contains("description") && body["description"].is_string())
    inc->description = body["description"].get<std::string>();
  if (body.contains("severity") && body["severity"].is_string())
    inc->severity = body["severity"].get<std::string>();
  if (body.contains("status") && body["status"].is_string()) {
    inc->status = body["status"].get<std::string>();
    std::transform(inc->status.begin(), inc->status.end(), inc->status.begin(), ::toupper);
  }
  if (body.contains("risk_score") && body["risk_score"].is_number_integer())
    inc->risk_score = body["risk_score"].get<int>();
  if (body.contains("aws_service") && body["aws_service"].is_string())
    inc->aws_service = body["aws_service"].get<std::string>();
  if (body.contains("aws_user") && body["aws_user"].is_string())
    inc->aws_user = body["aws_user"].get<std::string>();
  if (body.contains("responsible") && body["responsible"].is_string())
    inc->aws_user = body["responsible"].get<std::string>();
  if (body.contains("source_ip") && body["source_ip"].is_string())
    inc->source_ip = body["source_ip"].get<std::string>();
  if (body.contains("actor") && body["actor"].is_string())
    inc->source_ip = body["actor"].get<std::string>();
  if (body.contains("mitre_attack") && body["mitre_attack"].is_string())
    inc->mitre_attack = body["mitre_attack"].get<std::string>();

  db_.update(*inc);
}

void IncidentService::remove(int id) {
  auto inc = db_.get_by_id(id);
  if (!inc) {
    throw std::runtime_error("Incident not found");
  }
  db_.remove(id);
}
