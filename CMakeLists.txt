cmake_minimum_required(VERSION 3.16)

project(CyberForce)

set(CMAKE_TOOLCHAIN_FILE C:/vcpkg/scripts/buildsystems/vcpkg.cmake)
set(CMAKE_PREFIX_PATH "C:/vcpkg/packages/nlohmann-json_x86-mingw-static/share;C:/vcpkg/packages/curl_x86-mingw-static/share")

find_package(nlohmann_json CONFIG REQUIRED)
find_package(CURL CONFIG REQUIRED)

set(CMAKE_CXX_STANDARD 20)
add_compile_definitions(_CRT_SECURE_NO_WARNINGS NOMINMAX)

add_executable(CyberForce main.cpp
        view/Banner.cpp
        view/Banner.h
        view/Mainview.cpp
        view/Mainview.h
        detection/UrlScanner.cpp
    detection/NetworkSecurityMonitor.cpp
    detection/NetworkSecurityMonitor.h
        view/Phishing.cpp
        view/Phishing.h
        view/Authentication.cpp
        view/Authentication.h
        view/Menu.cpp
        view/Menu.h
        analyze/PasswordAnalyzer.cpp
        analyze/PasswordAnalyzer.h
        view/Password.cpp
        view/Password.h)

if(TARGET nlohmann_json::nlohmann_json AND TARGET CURL::libcurl)
    target_link_libraries(CyberForce PRIVATE nlohmann_json::nlohmann_json CURL::libcurl ws2_32 iphlpapi bcrypt)
endif()