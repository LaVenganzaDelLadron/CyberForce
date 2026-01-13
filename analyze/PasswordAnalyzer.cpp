//
// Created by DarkGlitch on 1/14/2026.
//

#include "PasswordAnalyzer.h"
#include  <iostream>
#include <fstream>

using namespace std;

string FILENAME = "password.txt";


PasswordAnalyzer::PasswordAnalyzer() {}


void PasswordAnalyzer::analyze_password(string password) {
    getline(cin, password);

    bool has_lower = false, has_upper = false, has_digit = false, has_symbol = false;

    for (char c : password) {
        if (islower(c)) has_lower = true;
        else if (isupper(c)) has_upper = true;
        else if (isdigit(c)) has_digit = true;
        else if (isspace(c)) has_symbol = true;
        else has_symbol = true;
    }

    // Şifre detaylı analiz çıktısı
    cout << "\nPassword: " << password << endl;
    cout << "Contains: "
         << "Lowercase " << (has_lower ? "/  " : "X  ")
         << "Uppercase " << (has_upper ? "/  " : "X  ")
         << "Digit "     << (has_digit  ? "/  " : "X  ")
         << "Symbol "    << (has_symbol ? "/ "   : "X") << endl;

    int score = has_lower + has_upper + has_digit + has_symbol;
    if (score < 3) {
        cout << "Strength: Weak\n";
    } else if (score == 3) {
        cout << "Strength: Medium\n";
    } else if (score == 4) {
        cout << "Strength: Strong\n";
    } else {
        cout << "Strength: Very Strong\n";
    }

    save_password(password);

    cout << "\nPassword saved securely. Program exiting...\n";

}

void PasswordAnalyzer::save_password(string password) {
    ofstream outfile(FILENAME, ios::app);
    if (!outfile) {
        cerr << "File open error.\n";
        return;
    }

    outfile.close();
}

