# Add test runner using Catch2
find_package(Catch2 CONFIG REQUIRED)

# Glob test sources
file(GLOB TEST_SRC_FILES *.cpp)

# Also need the actual backend source files except main.cpp
file(GLOB_RECURSE BACKEND_SRC_FILES ../src/*.cpp)
list(REMOVE_ITEM BACKEND_SRC_FILES "${CMAKE_CURRENT_SOURCE_DIR}/../src/main.cpp")

add_executable(tests_incident_soc ${TEST_SRC_FILES} ${BACKEND_SRC_FILES})
target_include_directories(tests_incident_soc PRIVATE ../src)

target_link_libraries(tests_incident_soc PRIVATE
    Drogon::Drogon
    spdlog::spdlog
    nlohmann_json::nlohmann_json
    sqlite_orm::sqlite_orm
    Catch2::Catch2WithMain
    OpenSSL::SSL
    OpenSSL::Crypto
)

# Enable C++20
set_target_properties(tests_incident_soc PROPERTIES CXX_STANDARD 20)
