//
// Defensive network and system security monitor (Windows-focused)
//

#pragma once

#include <string>
#include <vector>
#include <map>
#include <filesystem>
#include <optional>
#include <chrono>

#include <nlohmann/json.hpp>

class NetworkSecurityMonitor {
public:
    NetworkSecurityMonitor();

    void run();

private:
    struct PortFinding {
        std::string ip;
        uint16_t port{};
        std::string service;
        std::string risk;
        bool open{false};
    };

    struct DeviceInfo {
        std::string ip;
        std::string mac;
        std::string vendor;
        bool known{false};
    };

    struct ArpAlert {
        std::string ip;
        std::string mac;
        std::string previousMac;
    };

    struct IntegrityFinding {
        std::string path;
        std::string status;
        std::string expectedHash;
        std::string currentHash;
    };

    // Orchestration helpers
    std::vector<PortFinding> performPortScan();
    std::vector<DeviceInfo> detectDevices();
    std::vector<ArpAlert> detectArpSpoof(const std::vector<DeviceInfo> &devices);
    std::vector<IntegrityFinding> checkIntegrity();

    // Port scan internals
    std::vector<std::string> enumerateTargets() const;
    std::vector<uint16_t> portsToScan() const;
    std::map<uint16_t, std::string> portServices() const;
    std::string riskForPort(uint16_t port) const;
    bool tryConnect(const std::string &ip, uint16_t port, int timeoutMs) const;

    // Device/ARP utilities
    std::string formatMac(const unsigned char *mac, size_t len) const;
    std::string lookupVendor(const std::string &mac) const;
    nlohmann::json loadJson(const std::filesystem::path &file, const nlohmann::json &fallback) const;
    void saveJson(const std::filesystem::path &file, const nlohmann::json &data) const;

    // Integrity helpers
    std::optional<std::string> sha256File(const std::filesystem::path &file) const;
    std::vector<std::filesystem::path> criticalFiles() const;

    // Logging/rendering
    void logEvent(const std::string &component, const std::string &severity, const std::string &message) const;
    void printPortResults(const std::vector<PortFinding> &findings) const;
    void printDeviceResults(const std::vector<DeviceInfo> &devices) const;
    void printArpAlerts(const std::vector<ArpAlert> &alerts) const;
    void printIntegrityResults(const std::vector<IntegrityFinding> &findings) const;

    std::filesystem::path baselineFile_;
    std::filesystem::path knownDevicesFile_;
    std::filesystem::path logFile_;
    std::map<std::string, std::string> arpBaseline_;
};
