/*
// Copyright (c) 2022 Phytium Corporation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
*/

#pragma once

#include <systemd/sd-journal.h>

#include <phosphor-logging/log.hpp>
#include <sstream>
using namespace phosphor::logging;

namespace command
{

using ipmiMessage =
    std::variant<std::string, std::function<void(const std::vector<uint8_t>&,
                                                 std::string&)>>;

using valStrMap = std::map<uint32_t, std::string>;

const valStrMap powerControlVals = {{0x00, "Down/Off"}, {0x01, "Up/On"},
                                    {0x02, "Cycle"},    {0x03, "Reset"},
                                    {0x04, "Diag"},     {0x05, "Soft"}};

std::string hexToStr(int value)
{
    std::stringstream out;
    std::string str;
    out << std::hex << value;
    out >> str;
    return str;
}

void chassisControl(const std::vector<uint8_t>& commandData,
                    std::string& ipmiMsg)
{
    uint8_t data = commandData.front() & 0x0f;
    auto valStr = powerControlVals.find(data);
    ipmiMsg = "Chassis Power control: ";
    if (valStr != powerControlVals.end())
    {
        ipmiMsg += valStr->second;
    }
    else
    {
        ipmiMsg += "Unknown (0x" + hexToStr(data) + ")";
    }
}

const valStrMap privLimits = {{0x1, "Callback"},        {0x2, "User"},
                              {0x3, "Operator"},        {0x4, "Administrator"},
                              {0x5, "OEM Proprietary"}, {0xf, "NO ACCESS"}};

void setUserAccess(const std::vector<uint8_t>& commandData,
                   std::string& ipmiMsg)
{
    uint8_t channelNumber = commandData[0] & 0x0f;
    uint8_t uid = commandData[1] & 0x3f;
    uint8_t userLimits = commandData[2] & 0x0f;
    auto privMap = privLimits.find(userLimits);
    if (privMap != privLimits.end())
    {
        ipmiMsg = "Set privilege limit (" + privMap->second + ") in channel " +
                  std::to_string(channelNumber) + " (user " +
                  std::to_string(uid) + ")";
    }
}

void setUserName(const std::vector<uint8_t>& commandData, std::string& ipmiMsg)
{

    uint8_t uid = commandData[0] & 0x3f;
    char name[17] = "\0";
    int i = 0;
    ipmiMsg = "Set user " + std::to_string(uid) + " name: ";

    // Set user name is NULL
    if (commandData[1] == 0x0)
    {
        ipmiMsg += "(Null)";
    }
    else
    {
        std::for_each(commandData.cbegin() + 1, commandData.cend(),
                      [&name, &i](const uint8_t n) {
                          if (n == 0x0)
                              return;
                          name[i++] = n;
                      });
        ipmiMsg += name;
    }
}

void setUserStatus(const std::vector<uint8_t>& commandData,
                   std::string& ipmiMsg)
{
    uint8_t uid = commandData[0] & 0x3f;
    uint8_t operation = commandData[1] & 0x03;
    if (operation == 0x00 || operation == 0x01)
    {
        ipmiMsg = (operation) ? "Enable user " : "Disable user ";
        ipmiMsg += std::to_string(uid);
    }
}
/**
 * @map ipmiMsgTable
 *
 * Ipmi commands to be recorded.
 */
const std::map<uint32_t, ipmiMessage> ipmiMsgTable = {
    {0x0002, std::move(chassisControl)},
    {0x0643, std::move(setUserAccess)},
    {0x0645, std::move(setUserName)},
    {0x0647, std::move(setUserStatus)},
    {0x0a47, "clear sel entry"}};

void auditLog(std::shared_ptr<session::Session> session, uint32_t ipmiCmd,
              const std::vector<uint8_t>& commandData)
{
    auto ipmiMsgMap = ipmiMsgTable.find(ipmiCmd);

    if (ipmiMsgMap == ipmiMsgTable.end())
    {
        return;
    }

    char ipAddrStr[20] = "";
    uint32_t ipAddr = session->remoteIPAddr();
    inet_ntop(AF_INET, (void*)&ipAddr, ipAddrStr, 16);
    std::size_t index = ipmiMsgMap->second.index();
    std::string ipmiMsg;
    try
    {
        if (index == 0)
        {
            ipmiMsg = std::get<0>(ipmiMsgMap->second);
        }
        if (index == 1)
        {
            auto handleFunc = std::get<1>(ipmiMsgMap->second);
            handleFunc(commandData, ipmiMsg);
        }
    }
    catch (std::bad_variant_access const& ex)
    {
        log<level::ERR>(ex.what());
        return;
    }
    if (!ipmiMsg.empty())
        sd_journal_send("MESSAGE=%s", ipmiMsg.c_str(), "LOGTYPE=audit",
                        "INTERFACE=ipmi", "HOST=%s",
                        static_cast<const char*>(ipAddrStr), "USER=%s",
                        session->userName.c_str(), NULL);
}
}
