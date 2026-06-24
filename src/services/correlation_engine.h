#pragma once
#include "models/soc_models.h"
#include "database.h"
#include <string>
#include <vector>

struct IdentityDetails {
    std::string user_name;
    std::string role_name;
    std::string session_name;
};

class CorrelationEngine {
public:
    static IdentityDetails parse_identity(const std::string &identity_json);
    
    static std::vector<AwsEvent> find_correlated_events(
        Database &db,
        const AwsEvent &trigger_event,
        int time_window_seconds,
        bool correlate_by_ip,
        bool correlate_by_user,
        bool correlate_by_role,
        bool correlate_by_session
    );
};
