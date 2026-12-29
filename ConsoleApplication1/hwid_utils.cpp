#include "config.h"
#include "hwid_utils.h"

#include <windows.h>
#include <cstdio>
#include <string>

uint32_t GetRealVolumeSerial(const wchar_t* root)
{
    DWORD serial = 0;
    GetVolumeInformationW(root, nullptr, 0, &serial, nullptr, nullptr, nullptr, 0);
    return serial;
}

std::string GetRealMachineGuid()
{
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Cryptography",
        0, KEY_READ, &hKey) != ERROR_SUCCESS)
        return "";

    wchar_t buf[256] = {};
    DWORD size = sizeof(buf);
    DWORD type = REG_SZ;
    LSTATUS st = RegQueryValueExW(hKey, L"MachineGuid", nullptr, &type,
        (LPBYTE)buf, &size);
    RegCloseKey(hKey);

    if (st != ERROR_SUCCESS) return "";

    char out[256] = {};
    WideCharToMultiByte(CP_UTF8, 0, buf, -1, out, sizeof(out), nullptr, nullptr);
    return std::string(out);
}

std::string GetRealSmbiosUuid()
{
    DWORD size = GetSystemFirmwareTable('RSMB', 0, nullptr, 0);
    if (size == 0) return "";

    std::string buf(size, '\0');
    if (GetSystemFirmwareTable('RSMB', 0, &buf[0], size) != size)
        return "";

    if (size < 8) return "";

    BYTE* table = reinterpret_cast<BYTE*>(&buf[0]) + 8;
    DWORD length = *reinterpret_cast<DWORD*>(&buf[4]);

    DWORD offset = 0;
    while (offset + 4 < length)
    {
        BYTE type = table[offset];
        BYTE len = table[offset + 1];

        if (type == 1 && len >= 0x19)
        {
            const uint8_t* u = table + offset + 0x08;
            char out[64];
            sprintf_s(out, sizeof(out),
                "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7],
                u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
            return std::string(out);
        }
        if (len == 0) break;
        offset += len;
        while (offset + 1 < length && !(table[offset] == 0 && table[offset + 1] == 0))
            ++offset;
        offset += 2;
    }
    return "";
}

void PrintHwidInfo()
{
    printf("    VolumeSerial : %08X\n", GetRealVolumeSerial(L"C:\\"));
    printf("    MachineGuid  : %s\n", GetRealMachineGuid().c_str());
    std::string uuid = GetRealSmbiosUuid();
    printf("    SMBIOS UUID  : %s\n", uuid.empty() ? "(unavailable)" : uuid.c_str());
}