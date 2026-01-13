//
// Created by kali on 1/11/26.
//

#ifndef CYBERFORCE_AUTHENTICATION_H
#define CYBERFORCE_AUTHENTICATION_H
#include <nlohmann/json.hpp>


using json = nlohmann::json;

class Authentication {
public:
    Authentication();

    json loadUsers();
    void saveUsers(const json& data);
    void signup();
    void login();
};


#endif //CYBERFORCE_AUTHENTICATION_H