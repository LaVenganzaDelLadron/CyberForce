//
// Created by kali on 1/10/26.
//

#include <curl/curl.h>
#include "UrlScanner.h"

#include <iostream>
#include <ostream>


static size_t WriteCallback(void *contents, size_t size, size_t nmemb, void *userp) {
    ((std::string *) userp)->append((char*) contents, size * nmemb);
    return size * nmemb;
}


UrlScanner::UrlScanner(string apiKey) {
    this->apiKey = apiKey;
}

void UrlScanner::scanVirustotalUrl(string url) {
    CURL *curl = curl_easy_init();
    if (curl) {
        struct curl_slist *headers = NULL;
        headers = curl_slist_append(headers, "accept: application/json");
        headers = curl_slist_append(headers, "content-type: application/x-www-form-urlencoded");
        headers = curl_slist_append(
            headers,
            ("x-apikey: " + apiKey).c_str()
            );


        string postData = "url=" + url;
        string response;

        curl_easy_setopt(curl, CURLOPT_URL, "https://www.virustotal.com/api/v3/urls");
        curl_easy_setopt(curl, CURLOPT_POST, 1L);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, postData.c_str());
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);

        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, WriteCallback);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response);

        CURLcode ret = curl_easy_perform(curl);

        if (ret != CURLE_OK) {
            cerr << "Curl Error: " << curl_easy_strerror(ret) << endl;
        }else {
            string rawId;
            size_t idKey = response.find("\"id\"");
            if (idKey != string::npos) {
                size_t colon = response.find(":", idKey);
                if (colon != string::npos) {
                    size_t pos = colon + 1;
                    while (pos < response.size() && isspace((unsigned char) response[pos])) pos++;
                    if (pos < response.size() && response[pos] == '"') {
                        pos++;
                        size_t end = response.find('"', pos);
                        if (end != string::npos) {
                            rawId = response.substr(pos, end - pos);
                        }
                    }
                }
            }

            if (!rawId.empty()) {
                string coreId = rawId;
                if (coreId.rfind("u-",0) == 0) {
                    coreId = coreId.substr(2);
                    size_t dash = coreId.find("-");
                    if (dash != string::npos) coreId = coreId.substr(0, dash);
                }
                cout << "ID: " << coreId << endl;
                reportVirustotalUrl(coreId);
            } else {
                cerr << "No core ID found." << endl;
                cout << "Response : " << response << endl;
            }
        }

        curl_slist_free_all(headers);
        curl_easy_cleanup(curl);
    }
}


void UrlScanner::reportVirustotalUrl(string id) {
    if (id.empty()) {
        cerr << "No id provided." << endl;
        return;
    }

    CURL *curl = curl_easy_init();
    if (curl) {
        struct curl_slist *headers = NULL;

        headers = curl_slist_append(headers, "accept: application/json");
        headers = curl_slist_append(
            headers,
            ("x-apikey: " + apiKey).c_str()
        );

        string url = "https://www.virustotal.com/api/v3/analyses/" + id;
        string response;

        curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);

        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, WriteCallback);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response);

        CURLcode ret = curl_easy_perform(curl);

        if (ret != CURLE_OK) {
            cerr << "Curl Error: " << curl_easy_strerror(ret) << endl;
        } else {
            // Initialize values!
            int malicious = 0;
            int suspicious = 0;

            // ---- Parse malicious ----
            size_t posM = response.find("\"malicious\":");
            if (posM != string::npos) {
                posM += 12; // length of "malicious":
                while (posM < response.size() && !isdigit((unsigned char)response[posM]))
                    posM++;

                size_t end = posM;
                while (end < response.size() && isdigit((unsigned char)response[end]))
                    end++;

                if (end > posM) {
                    malicious = stoi(response.substr(posM, end - posM));
                }
            }

            // ---- Parse suspicious ----
            size_t posS = response.find("\"suspicious\":");
            if (posS != string::npos) {
                posS += 13; // length of "suspicious":
                while (posS < response.size() && !isdigit((unsigned char)response[posS]))
                    posS++;

                size_t end = posS;
                while (end < response.size() && isdigit((unsigned char)response[end]))
                    end++;

                if (end > posS) {
                    suspicious = stoi(response.substr(posS, end - posS));
                }
            }

            // Prefer authoritative last_analysis_stats counts if present
            size_t posStats = response.find("\"last_analysis_stats\"");
            if (posStats != string::npos) {
                size_t posLM = response.find("\"malicious\":", posStats);
                if (posLM != string::npos) {
                    posLM += 12;
                    while (posLM < response.size() && !isdigit((unsigned char)response[posLM])) posLM++;
                    size_t end = posLM;
                    while (end < response.size() && isdigit((unsigned char)response[end])) end++;
                    if (end > posLM) {
                        malicious = stoi(response.substr(posLM, end - posLM));
                    }
                }
                size_t posLS = response.find("\"suspicious\":", posStats);
                if (posLS != string::npos) {
                    posLS += 13;
                    while (posLS < response.size() && !isdigit((unsigned char)response[posLS])) posLS++;
                    size_t endS = posLS;
                    while (endS < response.size() && isdigit((unsigned char)response[endS])) endS++;
                    if (endS > posLS) {
                        suspicious = stoi(response.substr(posLS, endS - posLS));
                    }
                }
            }

            cout << "Malicious: " << malicious << endl;
            cout << "Suspicious: " << suspicious << endl;

            // Check for vendor results explicitly indicating phishing (e.g., "result":"phishing")
            bool vendorPhishing = false;
            if (response.find("\"result\":\"phishing\"") != string::npos ||
                response.find("\"result\": \"phishing\"") != string::npos) {
                vendorPhishing = true;
            }

            if (malicious > 0 || suspicious > 0 || vendorPhishing) {
                cout << "Phishing: Yes" << endl;
            } else {
                cout << "Phishing: No" << endl;
            }

        }

    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    }
}

