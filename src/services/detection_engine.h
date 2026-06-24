#pragma once
#include <string>

class DetectionEngine {
public:
    static std::string map_mitre(const std::string &event_name);
    static int get_base_risk_score(const std::string &event_name);
    static std::string map_severity(int risk_score);
};
