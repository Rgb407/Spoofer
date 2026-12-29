#pragma once
#include <windows.h>
#include <string>
#include <array>
#include <cstdint>

struct SpooferConfig
{
    uint32_t volumeSerial = 0;
    std::string machineGuid;
    std::array<uint8_t, 6> mac = { 0, 0, 0, 0, 0, 0 };
    std::string smbiosUuid;
    std::string computerName;
};

SpooferConfig GenerateSpoofConfig();
bool ApplyMachineGuidToRegistry(const std::string& newGuid);