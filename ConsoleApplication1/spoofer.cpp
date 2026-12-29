#include "spoofer.h"
#include <windows.h>
#include <random>
#include <sstream>
#include <iomanip>
#include <chrono>

static std::mt19937_64& Rng()
{
    static std::mt19937_64 rng(
        (uint64_t)std::chrono::high_resolution_clock::now().time_since_epoch().count()
    );
    return rng;
}

static std::string GuidToString(const uint8_t bytes[16])
{
    std::ostringstream oss;
    oss << std::hex << std::setfill('0') << std::nouppercase;

    for (int i = 0; i < 4; ++i) oss << std::setw(2) << (int)bytes[i];
    oss << "-";
    for (int i = 4; i < 6; ++i) oss << std::setw(2) << (int)bytes[i];
    oss << "-";
    for (int i = 6; i < 8; ++i) oss << std::setw(2) << (int)bytes[i];
    oss << "-";
    for (int i = 8; i < 10; ++i) oss << std::setw(2) << (int)bytes[i];
    oss << "-";
    for (int i = 10; i < 16; ++i) oss << std::setw(2) << (int)bytes[i];

    return oss.str();
}

SpooferConfig GenerateSpoofConfig()
{
    SpooferConfig cfg{};
    auto& rng = Rng();

    cfg.volumeSerial = (uint32_t)(rng() & 0xFFFFFFFF);

    uint8_t guid[16];
    for (int i = 0; i < 16; ++i)
        guid[i] = (uint8_t)(rng() & 0xFF);
    guid[6] = (guid[6] & 0x0F) | 0x40;
    guid[8] = (guid[8] & 0x3F) | 0x80;
    cfg.machineGuid = GuidToString(guid);

    for (int i = 0; i < 6; ++i)
        cfg.mac[i] = (uint8_t)(rng() & 0xFF);
    cfg.mac[0] &= 0xFE;
    cfg.mac[0] |= 0x02;

    uint8_t smbios[16];
    for (int i = 0; i < 16; ++i)
        smbios[i] = (uint8_t)(rng() & 0xFF);
    cfg.smbiosUuid = GuidToString(smbios);

    std::ostringstream cn;
    cn << "DESKTOP-" << std::uppercase << std::hex << (rng() & 0xFFFF);
    cfg.computerName = cn.str();

    return cfg;
}

bool ApplyMachineGuidToRegistry(const std::string& newGuid)
{
    HKEY hKey = nullptr;
    LSTATUS st = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Cryptography",
        0, KEY_SET_VALUE, &hKey);
    if (st != ERROR_SUCCESS)
        return false;

    wchar_t wGuid[256] = {};
    MultiByteToWideChar(CP_UTF8, 0, newGuid.c_str(), -1, wGuid, 256);

    st = RegSetValueExW(hKey, L"MachineGuid", 0, REG_SZ,
        (const BYTE*)wGuid,
        (DWORD)((wcslen(wGuid) + 1) * sizeof(wchar_t)));

    RegCloseKey(hKey);
    return st == ERROR_SUCCESS;
}