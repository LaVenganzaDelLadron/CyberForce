//
// Created by kali on 1/11/26.
//

#include "Phishing.h"

#include <iostream>
#include <string>
#include "../detection/UrlScanner.h"



using namespace std;


Phishing::Phishing() {
    UrlScanner detection = UrlScanner("f93bdb9d70760aac17eb460077babb63908b6f0097f1f6a5e568a60371ca1b7b");
    string url;

    cout << R"(
         ____  _  _  __  ____   ___  __  __ _   ___  ____  ____  ____  ____  ___  ____  __  __   __ _
        (  _ \/ )( \(  )/ ___) / __)(  )(  ( \ / __)(    \(  __)(_  _)(  __)/ __)(_  _)(  )/  \ (  ( \
         ) __/) __ ( )( \___ \( (_ \ )( /    /( (_ \ ) D ( ) _)   )(   ) _)( (__   )(   )((  O )/    /
        (__)  \_)(_/(__)(____/ \___/(__)\_)__) \___/(____/(____) (__) (____)\___) (__) (__)\__/ \_)__)
)" << endl;
    cout << "Note: This is a phishing detection just input a url or domain but this \n"
            "is not more accurate because it's using an api of VirusTotal. \n"
            "if you see malicious and suspicious have a value greater than 0 it might be a phishing site...\n\n" << endl;
    cout << "Enter domain or url (example.com): ";
    cin >> url;

    detection.scanVirustotalUrl(url);

}

