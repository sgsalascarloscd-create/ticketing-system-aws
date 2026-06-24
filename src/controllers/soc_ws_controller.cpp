#include "soc_ws_controller.h"
#include <spdlog/spdlog.h>
#include <algorithm>

std::mutex SocWebSocketController::connections_mutex_;
std::vector<drogon::WebSocketConnectionPtr> SocWebSocketController::connections_;

void SocWebSocketController::handleNewConnection(const drogon::HttpRequestPtr &req, const drogon::WebSocketConnectionPtr &wsConnPtr) {
    std::lock_guard<std::mutex> lock(connections_mutex_);
    connections_.push_back(wsConnPtr);
    spdlog::info("New SOC WebSocket connection established. Total connections: {}", connections_.size());
}

void SocWebSocketController::handleNewMessage(const drogon::WebSocketConnectionPtr &wsConnPtr, std::string &&message, const drogon::WebSocketMessageType &type) {
    // Drop incoming client messages or echo if necessary.
}

void SocWebSocketController::handleConnectionClosed(const drogon::WebSocketConnectionPtr &wsConnPtr) {
    std::lock_guard<std::mutex> lock(connections_mutex_);
    auto it = std::find(connections_.begin(), connections_.end(), wsConnPtr);
    if (it != connections_.end()) {
        connections_.erase(it);
    }
    spdlog::info("SOC WebSocket connection closed. Total connections: {}", connections_.size());
}

void SocWebSocketController::broadcast_alert(const std::string &message) {
    std::lock_guard<std::mutex> lock(connections_mutex_);
    for (auto &conn : connections_) {
        if (conn && conn->connected()) {
            conn->send(message, drogon::WebSocketMessageType::Text);
        }
    }
}
