//
// Created by DarkGlitch on 1/14/2026.
//

#include "Password.h"
#include <iostream>
#include "../analyze/PasswordAnalyzer.h"

using namespace std;

Password::Password() {
    PasswordAnalyzer analyzer;

    string password;

    cout << R"(
__________                                               .___ _____                .__
\______   \_____    ______ ________  _  _____________  __| _//  _  \   ____ _____  |  | ___.__.________ ___________
 |     ___/\__  \  /  ___//  ___/\ \/ \/ /  _ \_  __ \/ __ |/  /_\  \ /    \\__  \ |  |<   |  |\___   // __ \_  __ \
 |    |     / __ \_\___ \ \___ \  \     (  <_> )  | \/ /_/ /    |    \   |  \/ __ \|  |_\___  | /    /\  ___/|  | \/
 |____|    (____  /____  >____  >  \/\_/ \____/|__|  \____ \____|__  /___|  (____  /____/ ____|/_____ \\___  >__|
                \/     \/     \/                          \/       \/     \/     \/     \/           \/    \/
)" << endl;

    cout << "Password: ";
    cin >> password;

    analyzer.analyze_password(password);

}
