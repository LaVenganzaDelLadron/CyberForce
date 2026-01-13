//
// Created by DarkGlitch on 1/14/2026.
//

#ifndef CYBERFORCE_PASSWORDANALYZER_H
#define CYBERFORCE_PASSWORDANALYZER_H
#include <iostream>

using namespace std;

class PasswordAnalyzer {
public:
    PasswordAnalyzer();
    void analyze_password(string password);
    void save_password(string password);
};


#endif //CYBERFORCE_PASSWORDANALYZER_H