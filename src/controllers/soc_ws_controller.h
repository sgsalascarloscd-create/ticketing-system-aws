#pragma once
#include <drogon/WebSocketController.h>
#include <mutex>
#include <vector>

class SocWebSocketController : public drogon::WebSocketController<SocWebSocketController> {
public:
    WS_PATH_LIST_BEGIN
    WS_PATH_ADD("/api/v1/soc/ws", drogon::Get);
    WS_PATH_LIST_END

    void handleNewConnection(const drogon::HttpRequestPtr &req, const drogon::WebSocketConnectionPtr &wsConnPtr) override;
    void handleNewMessage(const drogon::WebSocketConnectionPtr &wsConnPtr, std::string &&message, const drogon::WebSocketMessageType &type) override;
    void handleConnectionClosed(const drogon::WebSocketConnectionPtr &wsConnPtr) override;

    static void broadcast_alert(const std::string &message);
    
private:
    static std::mutex connections_mutex_;
    static std::vector<drogon::WebSocketConnectionPtr> connections_;
};
