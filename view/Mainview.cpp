//
// Created by kali on 1/10/26.
//

#include "Mainview.h"
#include <iostream>
#include "Authentication.h"
#include "Banner.h"

Mainview::Mainview() {
    Authentication auth;
    Banner b;
    int choose;

    b.shuffleBanner();


    while (true) {
        cout<<"+++++++++++MENU+++++++++++"<<endl;
        cout << "1. Login" << endl;
        cout << "2. Register" << endl;
        cout << "3. Exit" << endl;
        cout << "Choose: ";
        cin >> choose;


        switch (choose) {
            case 1:
                auth.login();
                break;
            case 2:
                auth.signup();
                break;
            case 3: {
                string isExit;
                cout << "Are you sure you want to exit: Y/n: ";
                cin >> isExit;
                if (isExit == "Y" || isExit == "y") {
                    exit(0);
                }
            }
            default:
                cout << "Invalid Operation" << endl;
        }
    }

}
