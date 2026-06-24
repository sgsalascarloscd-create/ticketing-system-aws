#include "correlation_engine.h"
#include <nlohmann/json.hpp>
#include <spdlog/spdlog.h>
#include <algorithm>

IdentityDetails CorrelationEngine::parse_identity(const std::string &identity_json) {
    IdentityDetails details;
    if (identity_json.empty() || identity_json == "{}")
        return details;
    try {
        auto js = nlohmann::json::parse(identity_json);
        std::string type = js.value("type", "");
        
        if (type == "IAMUser") {
            details.user_name = js.value("userName", "");
            if (details.user_name.empty()) {
                std::string arn = js.value("arn", "");
                auto pos = arn.rfind('/');
                if (pos != std::string::npos) {
                    details.user_name = arn.substr(pos + 1);
                }
            }
        } else if (type == "AssumedRole") {
            details.session_name = js.value("sessionName", "");
            std::string arn = js.value("arn", "");
            auto pos_role = arn.find("assumed-role/");
            if (pos_role != std::string::npos) {
                auto role_part = arn.substr(pos_role + 13);
                auto pos_slash = role_part.find('/');
                if (pos_slash != std::string::npos) {
                    details.role_name = role_part.substr(0, pos_slash);
                    if (details.session_name.empty()) {
                        details.session_name = role_part.substr(pos_slash + 1);
                    }
                } else {
                    details.role_name = role_part;
                }
            } else {
                auto pos_slash = arn.rfind('/');
                if (pos_slash != std::string::npos) {
                    details.role_name = arn.substr(pos_slash + 1);
                }
            }
            if (js.contains("sessionContext") && js["sessionContext"].contains("sessionIssuer")) {
                auto issuer = js["sessionContext"]["sessionIssuer"];
                details.role_name = issuer.value("userName", details.role_name);
            }
        } else {
            std::string arn = js.value("arn", "");
            if (!arn.empty()) {
                auto pos = arn.rfind('/');
                if (pos != std::string::npos) {
                    details.user_name = arn.substr(pos + 1);
                }
            }
        }
    } catch (...) {}
    return details;
}

std::vector<AwsEvent> CorrelationEngine::find_correlated_events(
    Database &db,
    const AwsEvent &trigger_event,
    int time_window_seconds,
    bool correlate_by_ip,
    bool correlate_by_user,
    bool correlate_by_role,
    bool correlate_by_session
) {
    using namespace sqlite_orm;
    std::time_t start_time = trigger_event.event_time - time_window_seconds;
    
    // Get all events in the time window
    auto events = db.storage().get_all<AwsEvent>(
        where(c(&AwsEvent::event_time) >= start_time && c(&AwsEvent::event_time) <= trigger_event.event_time),
        order_by(&AwsEvent::event_time).asc()
    );
    
    auto trigger_identity = parse_identity(trigger_event.user_identity);
    std::vector<AwsEvent> results;
    
    for (const auto &ev : events) {
        bool match = false;
        
        if (correlate_by_ip && !ev.source_ip_address.empty() && ev.source_ip_address == trigger_event.source_ip_address) {
            match = true;
        }
        
        if (!match && (correlate_by_user || correlate_by_role || correlate_by_session)) {
            auto ev_identity = parse_identity(ev.user_identity);
            
            if (correlate_by_user && !trigger_identity.user_name.empty() && trigger_identity.user_name == ev_identity.user_name) {
                match = true;
            }
            if (correlate_by_role && !trigger_identity.role_name.empty() && trigger_identity.role_name == ev_identity.role_name) {
                match = true;
            }
            if (correlate_by_session && !trigger_identity.session_name.empty() && trigger_identity.session_name == ev_identity.session_name) {
                match = true;
            }
        }
        
        if (match) {
            results.push_back(ev);
        }
    }
    return results;
}
