//
// Created by kali on 1/11/26.
//

#include "Authentication.h"
#include "Menu.h"
#include <string>
#include <iostream>
#include <fstream>

using json = nlohmann::json;
using namespace std;

string FILE_NAME = "users.json";

Authentication::Authentication() {}

json Authentication::loadUsers() {
    ifstream file(FILE_NAME);
    json data;

    if (file.is_open()) {
        file >> data;
        file.close();
    }else {
        data["users"] = json::array();
    }
    return data;
}


void Authentication::saveUsers(const json &data) {
    ofstream file(FILE_NAME);
    file << data.dump((4));
    file.close();
}


void Authentication::signup() {
    json data = loadUsers();
    string username, password;

    cout << "++++++SIGNUP++++++" << endl;
    cout << "Username: ";
    cin >> username;
    cout << "Password: ";
    cin >> password;

    for (auto& user : data["users"]) {
        if (user["username"] == username) {
            cout << "Username is already exist";
            return;
        }
    }
    data["users"].push_back({
    {"username",username},
    {"password",password}
    });

    saveUsers(data);
    cout << "Account Created Successfully" << endl;

}


void Authentication::login() {
    json data = loadUsers();
    string username, password;

    cout << "++++++LOGIN++++++" << endl;
    cout << "Username: ";
    cin >> username;
    cout << "Password: ";
    cin >> password;

    for (auto& user : data["users"]) {
        if (user["username"] == username && user["password"] == password) {
            cout << "Login Successfully \n \n \n" << endl;
            Menu();
            return;
        }
    }
    cout << "Invalid username or password" << endl;
}

