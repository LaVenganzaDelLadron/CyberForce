//
// Windows-focused defensive network and system security monitor.
// Uses lightweight heuristics to provide port scanning, device discovery,
// ARP inconsistency checks, and file integrity validation.

#include "NetworkSecurityMonitor.h"

#include <iostream>
#include <fstream>
#include <sstream>
#include <set>
#include <unordered_map>
#include <iomanip>
#include <cstring>
#include <ctime>

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <bcrypt.h>

#pragma comment(lib, "Ws2_32.lib")
#pragma comment(lib, "Iphlpapi.lib")
#pragma comment(lib, "Bcrypt.lib")

using json = nlohmann::json;

namespace {
    constexpr int kConnectTimeoutMs = 250;
    constexpr int kScanThreads = 64; // serial in this implementation; kept for future use

    std::string toHex(const std::vector<unsigned char> &bytes) {
        static const char *digits = "0123456789abcdef";
        std::string out;
        out.reserve(bytes.size() * 2);
        for (unsigned char b : bytes) {
            out.push_back(digits[(b >> 4) & 0x0F]);
            out.push_back(digits[b & 0x0F]);
        }
        return out;
    }
}

NetworkSecurityMonitor::NetworkSecurityMonitor() {
    baselineFile_ = std::filesystem::path("integrity_baseline.json");
    knownDevicesFile_ = std::filesystem::path("known_devices.json");
    logFile_ = std::filesystem::path("security.log");

    // Prime ARP baseline from current table so we only alert on changes after startup.
    auto devices = detectDevices();
    for (const auto &d : devices) {
        arpBaseline_[d.ip] = d.mac;
    }
}

void NetworkSecurityMonitor::run() {
    std::cout << "================ SECURITY MONITOR ================\n";

    auto ports = performPortScan();
    printPortResults(ports);

    auto devices = detectDevices();
    printDeviceResults(devices);

    auto arpAlerts = detectArpSpoof(devices);
    printArpAlerts(arpAlerts);

    auto integrity = checkIntegrity();
    printIntegrityResults(integrity);
}

std::vector<std::string> NetworkSecurityMonitor::enumerateTargets() const {
    std::vector<std::string> hosts;
    for (int i = 1; i <= 10; ++i) {
        hosts.push_back("192.168.1." + std::to_string(i));
    }
    return hosts;
}

std::vector<uint16_t> NetworkSecurityMonitor::portsToScan() const {
    return {22, 23, 53, 80, 123, 135, 139, 443, 445, 3306, 3389, 5432, 5900, 8080};
}

std::map<uint16_t, std::string> NetworkSecurityMonitor::portServices() const {
    return {
        {22, "SSH"}, {23, "TELNET"}, {53, "DNS"}, {80, "HTTP"}, {123, "NTP"},
        {135, "RPC"}, {139, "NetBIOS"}, {443, "HTTPS"}, {445, "SMB"},
        {3306, "MySQL"}, {3389, "RDP"}, {5432, "PostgreSQL"}, {5900, "VNC"}, {8080, "HTTP-ALT"}
    };
}

std::string NetworkSecurityMonitor::riskForPort(uint16_t port) const {
    switch (port) {
        case 23: return "CRITICAL"; // Telnet
        case 445: return "CRITICAL"; // SMB exposure
        case 3389: return "CRITICAL"; // RDP
        case 22: return "HIGH"; // SSH
        case 3306:
        case 5432:
        case 5900: return "HIGH";
        case 135:
        case 139:
        case 8080: return "MEDIUM";
        case 80:
        case 443:
        case 53:
        case 123: return "LOW";
        default: return "MEDIUM";
    }
}

bool NetworkSecurityMonitor::tryConnect(const std::string &ip, uint16_t port, int timeoutMs) const {
    SOCKET sock = INVALID_SOCKET;
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        return false;
    }

    sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET) {
        WSACleanup();
        return false;
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, ip.c_str(), &addr.sin_addr) != 1) {
        closesocket(sock);
        WSACleanup();
        return false;
    }

    u_long nonBlocking = 1;
    ioctlsocket(sock, FIONBIO, &nonBlocking);

    connect(sock, reinterpret_cast<sockaddr *>(&addr), sizeof(addr));

    fd_set writeSet;
    FD_ZERO(&writeSet);
    FD_SET(sock, &writeSet);

    timeval tv{};
    tv.tv_sec = timeoutMs / 1000;
    tv.tv_usec = (timeoutMs % 1000) * 1000;

    int sel = select(0, nullptr, &writeSet, nullptr, &tv);
    if (sel <= 0) {
        closesocket(sock);
        WSACleanup();
        return false;
    }

    int err = 0;
    int len = sizeof(err);
    getsockopt(sock, SOL_SOCKET, SO_ERROR, reinterpret_cast<char *>(&err), &len);
    closesocket(sock);
    WSACleanup();
    return err == 0;
}

std::vector<NetworkSecurityMonitor::PortFinding> NetworkSecurityMonitor::performPortScan() {
    std::set<uint16_t> safePorts = {53, 80, 123, 443};
    std::vector<PortFinding> results;
    auto targets = enumerateTargets();
    auto ports = portsToScan();
    auto services = portServices();

    for (const auto &ip : targets) {
        for (auto port : ports) {
            if (safePorts.count(port)) {
                continue; // ignore common safe ports by requirement
            }
            bool open = tryConnect(ip, port, kConnectTimeoutMs);
            if (open) {
                PortFinding f{ip, port, services[port], riskForPort(port), true};
                results.push_back(f);
                logEvent("PORT_SCAN", "INFO", ip + ":" + std::to_string(port) + " open risk=" + f.risk);
            }
        }
    }
    return results;
}

std::string NetworkSecurityMonitor::formatMac(const unsigned char *mac, size_t len) const {
    std::ostringstream oss;
    for (size_t i = 0; i < len; ++i) {
        if (i) oss << ":";
        oss << std::hex;
        oss.width(2);
        oss.fill('0');
        oss << static_cast<int>(mac[i]);
    }
    return oss.str();
}

std::string NetworkSecurityMonitor::lookupVendor(const std::string &mac) const {
    static const std::unordered_map<std::string, std::string> oui = {
        {"00:1a:79", "Cisco"},
        {"f4:5c:89", "Hewlett Packard"},
        {"8c:aa:b5", "Apple"},
        {"d4:6d:6d", "Dell"}
    };
    if (mac.size() < 8) return "Unknown";
    auto prefix = mac.substr(0, 8);
    auto it = oui.find(prefix);
    return it == oui.end() ? "Unknown" : it->second;
}

std::vector<NetworkSecurityMonitor::DeviceInfo> NetworkSecurityMonitor::detectDevices() {
    std::vector<DeviceInfo> devices;

    MIB_IPNET_TABLE2 *table = nullptr;
    if (GetIpNetTable2(AF_INET, &table) != NO_ERROR) {
        logEvent("DEVICE", "WARN", "Unable to read ARP table");
        return devices;
    }

    json known = loadJson(knownDevicesFile_, json::object({{"devices", json::array()}}));
    std::set<std::string> knownMacs;
    for (auto &d : known["devices"]) {
        knownMacs.insert(d.value("mac", ""));
    }

    for (ULONG i = 0; i < table->NumEntries; ++i) {
        const auto &row = table->Table[i];
        if (row.State != NlnsReachable && row.State != NlnsPermanent) {
            continue;
        }

        char ipBuf[INET_ADDRSTRLEN]{};
        InetNtopA(AF_INET, &row.Address.Ipv4.sin_addr, ipBuf, sizeof(ipBuf));
        std::string ip(ipBuf);

        unsigned char macBytes[6];
        memcpy(macBytes, row.PhysicalAddress, row.PhysicalAddressLength);
        auto mac = formatMac(macBytes, row.PhysicalAddressLength);
        auto vendor = lookupVendor(mac);

        bool knownDevice = knownMacs.count(mac) > 0;
        devices.push_back({ip, mac, vendor, knownDevice});

        if (!knownDevice) {
            known["devices"].push_back({{"ip", ip}, {"mac", mac}, {"vendor", vendor}});
            logEvent("DEVICE", "HIGH", "Unknown device " + mac + " at " + ip);
        }
    }

    saveJson(knownDevicesFile_, known);
    FreeMibTable(table);
    return devices;
}

std::vector<NetworkSecurityMonitor::ArpAlert> NetworkSecurityMonitor::detectArpSpoof(const std::vector<DeviceInfo> &devices) {
    std::vector<ArpAlert> alerts;
    std::map<std::string, std::string> current;
    for (const auto &d : devices) {
        current[d.ip] = d.mac;
    }

    // Detect duplicates in current snapshot
    std::unordered_map<std::string, std::set<std::string>> ipToMacs;
    for (const auto &kv : current) {
        ipToMacs[kv.first].insert(kv.second);
    }
    for (const auto &kv : ipToMacs) {
        if (kv.second.size() > 1) {
            alerts.push_back({kv.first, *kv.second.begin(), "multiple MACs"});
            logEvent("ARP", "CRITICAL", "Duplicate MACs for IP " + kv.first);
        }
    }

    // Compare against baseline for changes
    for (const auto &kv : current) {
        auto it = arpBaseline_.find(kv.first);
        if (it != arpBaseline_.end() && it->second != kv.second) {
            alerts.push_back({kv.first, kv.second, it->second});
            logEvent("ARP", "CRITICAL", "ARP change for " + kv.first + " from " + it->second + " to " + kv.second);
        }
        arpBaseline_[kv.first] = kv.second;
    }
    return alerts;
}

std::optional<std::string> NetworkSecurityMonitor::sha256File(const std::filesystem::path &file) const {
    if (!std::filesystem::exists(file)) return std::nullopt;

    std::ifstream in(file, std::ios::binary);
    if (!in) return std::nullopt;

    std::vector<unsigned char> buffer((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    NTSTATUS status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    if (status != 0) return std::nullopt;

    DWORD objLen = 0, cbData = 0, hashLen = 0;
    status = BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objLen), sizeof(DWORD), &cbData, 0);
    if (status != 0) { BCryptCloseAlgorithmProvider(hAlg, 0); return std::nullopt; }
    status = BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hashLen), sizeof(DWORD), &cbData, 0);
    if (status != 0) { BCryptCloseAlgorithmProvider(hAlg, 0); return std::nullopt; }

    std::vector<unsigned char> hashObject(objLen);
    std::vector<unsigned char> hash(hashLen);

    status = BCryptCreateHash(hAlg, &hHash, hashObject.data(), objLen, nullptr, 0, 0);
    if (status != 0) { BCryptCloseAlgorithmProvider(hAlg, 0); return std::nullopt; }

    status = BCryptHashData(hHash, buffer.data(), static_cast<ULONG>(buffer.size()), 0);
    if (status != 0) { BCryptDestroyHash(hHash); BCryptCloseAlgorithmProvider(hAlg, 0); return std::nullopt; }

    status = BCryptFinishHash(hHash, hash.data(), hashLen, 0);
    BCryptDestroyHash(hHash);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    if (status != 0) return std::nullopt;

    return toHex(hash);
}

std::vector<std::filesystem::path> NetworkSecurityMonitor::criticalFiles() const {
    return {
        "CMakeLists.txt",
        "main.cpp",
        "users.json",
        "view/Authentication.cpp",
        "view/Menu.cpp"
    };
}

std::vector<NetworkSecurityMonitor::IntegrityFinding> NetworkSecurityMonitor::checkIntegrity() {
    json baseline = loadJson(baselineFile_, json::object({{"hashes", json::object()}}));
    auto &hashes = baseline["hashes"];
    bool baselineChanged = false;
    std::vector<IntegrityFinding> findings;

    for (const auto &file : criticalFiles()) {
        auto currentHash = sha256File(file);
        if (!currentHash) {
            findings.push_back({file.string(), "missing", hashes.value(file.string(), ""), ""});
            logEvent("INTEGRITY", "WARN", file.string() + " missing");
            continue;
        }

        std::string expected = hashes.value(file.string(), "");
        if (expected.empty()) {
            hashes[file.string()] = *currentHash;
            baselineChanged = true;
            logEvent("INTEGRITY", "INFO", "Baseline added " + file.string());
        } else if (expected != *currentHash) {
            findings.push_back({file.string(), "modified", expected, *currentHash});
            logEvent("INTEGRITY", "CRITICAL", file.string() + " hash mismatch");
        }
    }

    if (baselineChanged) {
        saveJson(baselineFile_, baseline);
    }
    return findings;
}

json NetworkSecurityMonitor::loadJson(const std::filesystem::path &file, const json &fallback) const {
    std::ifstream in(file);
    if (!in) return fallback;
    json data{};
    try {
        in >> data;
    } catch (...) {
        return fallback;
    }
    return data;
}

void NetworkSecurityMonitor::saveJson(const std::filesystem::path &file, const json &data) const {
    std::ofstream out(file);
    if (!out) return;
    out << data.dump(2);
}

void NetworkSecurityMonitor::logEvent(const std::string &component, const std::string &severity, const std::string &message) const {
    std::ofstream out(logFile_, std::ios::app);
    if (!out) return;
    auto now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    out << component << "|" << severity << "|" << std::put_time(std::localtime(&now), "%F %T") << "|" << message << "\n";
}

void NetworkSecurityMonitor::printPortResults(const std::vector<PortFinding> &findings) const {
    std::cout << "\n[PORT SCAN]\n";
    if (findings.empty()) {
        std::cout << "No high-risk ports discovered (safe ports ignored).\n";
        return;
    }

    std::string currentIp;
    for (const auto &f : findings) {
        if (f.ip != currentIp) {
            currentIp = f.ip;
            std::cout << "\nIP: " << currentIp << "\n";
        }
        std::cout << "  - Port " << f.port << " (" << f.service << ")"
                  << " -> OPEN  [RISK: " << f.risk << "]\n";
    }
}

void NetworkSecurityMonitor::printDeviceResults(const std::vector<DeviceInfo> &devices) const {
    std::cout << "\n[DEVICE MONITOR]\n";
    for (const auto &d : devices) {
        if (!d.known) {
            std::cout << "New device detected!\n";
            std::cout << "IP Address : " << d.ip << "\n";
            std::cout << "MAC Address: " << d.mac << "\n";
            std::cout << "Vendor     : " << d.vendor << "\n";
            std::cout << "Risk Level : HIGH\n";
        }
    }
    if (devices.empty()) {
        std::cout << "No devices observed in ARP table.\n";
    }
}

void NetworkSecurityMonitor::printArpAlerts(const std::vector<ArpAlert> &alerts) const {
    std::cout << "\n[ARP PROTECTION]\n";
    if (alerts.empty()) {
        std::cout << "ARP table stable. No anomalies detected.\n";
        return;
    }
    for (const auto &a : alerts) {
        std::cout << "Possible ARP poisoning detected!\n";
        std::cout << "IP           : " << a.ip << "\n";
        std::cout << "New MAC      : " << a.mac << "\n";
        std::cout << "Previous MAC : " << a.previousMac << "\n";
    }
}

void NetworkSecurityMonitor::printIntegrityResults(const std::vector<IntegrityFinding> &findings) const {
    std::cout << "\n[SYSTEM INTEGRITY]\n";
    if (findings.empty()) {
        std::cout << "Baseline intact. No unauthorized changes detected.\n";
        return;
    }
    for (const auto &f : findings) {
        std::cout << f.path << " -> " << f.status << "\n";
        if (!f.expectedHash.empty()) {
            std::cout << "  expected: " << f.expectedHash << "\n";
        }
        if (!f.currentHash.empty()) {
            std::cout << "  current : " << f.currentHash << "\n";
        }
    }
}
