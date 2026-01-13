//
// Created by kali on 1/10/26.
//

#ifndef CYBERFORCE_PHISHINGDETECTION_H
#define CYBERFORCE_PHISHINGDETECTION_H
#include <string>

using namespace std;

class UrlScanner {
private:
    string apiKey;
public:
    UrlScanner();
    UrlScanner(string apiKey);

    void scanVirustotalUrl(string url);
    void reportVirustotalUrl(string id);

};


#endif //CYBERFORCE_PHISHINGDETECTION_H