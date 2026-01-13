//
// Created by kali on 1/13/26.
//

#include "Menu.h"
#include "Phishing.h"
#include <iostream>
#include <ostream>
#include "Banner.h"
#include "Password.h"

using namespace std;


Menu::Menu() {
    Banner b;
    int choose;


    while (true) {
        cout <<"\n \n" << endl;
        b.shuffleBanner();
        cout << "1. Phishing" << endl;
        cout << "2. Encryptor" << endl;
        cout << "3. Password Checker" << endl;
        cout << "4. Exit" << endl;
        cout<<"Enter your choice: ";
        cin >> choose;

        switch (choose) {
            case 1:
                Phishing();
                break;
            case 2:
                break;
            case 3:
                Password();
                break;
            case 4:
                exit(0);

        }




    }







}

