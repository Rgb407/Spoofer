#include "config.h"
#include "hooks.h"

#include <string>
#include <cstring>
#include <vector>

#include "MinHook.h"

#include <windows.h>
#include <winternl.h>
#include <iphlpapi.h>

#pragma comment(lib, "iphlpapi.lib")

static SpooferConfig g_cfg;
static bool g_installed = false;

typedef BOOL(WINAPI* fnGetVolumeInformationW)(
    LPCWSTR, LPWSTR, DWORD, LPDWORD, LPDWORD, LPDWORD, LPWSTR, DWORD);
typedef DWORD(WINAPI* fnGetAdaptersInfo)(PIP_ADAPTER_INFO, PULONG);
typedef LSTATUS(WINAPI* fnRegQueryValueExW)(
    HKEY, LPCWSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
typedef NTSTATUS(NTAPI* fnNtQuerySystemInformation)(
    SYSTEM_INFORMATION_CLASS, PVOID, ULONG, PULONG);
typedef DWORD(WINAPI* fnGetSystemFirmwareTable)(
    DWORD, DWORD, PVOID, DWORD);

static fnGetVolumeInformationW    pGetVolumeInformationW = nullptr;
static fnGetAdaptersInfo           pGetAdaptersInfo = nullptr;
static fnRegQueryValueExW          pRegQueryValueExW = nullptr;
static fnNtQuerySystemInformation  pNtQuerySystemInformation = nullptr;
static fnGetSystemFirmwareTable    pGetSystemFirmwareTable = nullptr;

static BOOL WINAPI Hook_GetVolumeInformationW(
    LPCWSTR lpRootPathName, LPWSTR lpVolumeNameBuffer, DWORD nVolumeNameSize,
    LPDWORD lpVolumeSerialNumber, LPDWORD lpMaximumComponentLength,
    LPDWORD lpFileSystemFlags, LPWSTR lpFileSystemNameBuffer, DWORD nFileSystemNameSize)
{
    BOOL r = pGetVolumeInformationW(
        lpRootPathName, lpVolumeNameBuffer, nVolumeNameSize,
        lpVolumeSerialNumber, lpMaximumComponentLength,
        lpFileSystemFlags, lpFileSystemNameBuffer, nFileSystemNameSize);

    if (lpVolumeSerialNumber)
        *lpVolumeSerialNumber = g_cfg.volumeSerial;

    return r;
}

static DWORD WINAPI Hook_GetAdaptersInfo(PIP_ADAPTER_INFO pAdapterInfo, PULONG pOutBufLen)
{
    DWORD ret = pGetAdaptersInfo(pAdapterInfo, pOutBufLen);

    if (ret == NO_ERROR && pAdapterInfo)
    {
        for (PIP_ADAPTER_INFO cur = pAdapterInfo; cur; cur = cur->Next)
        {
            if (cur->AddressLength >= 6)
                std::memcpy(cur->Address, g_cfg.mac.data(), 6);
        }
    }
    return ret;
}

static LSTATUS WINAPI Hook_RegQueryValueExW(
    HKEY hKey, LPCWSTR lpValueName, LPDWORD lpReserved,
    LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData)
{
    LSTATUS st = pRegQueryValueExW(
        hKey, lpValueName, lpReserved, lpType, lpData, lpcbData);

    if (st == ERROR_SUCCESS && lpValueName &&
        _wcsicmp(lpValueName, L"MachineGuid") == 0 &&
        lpData && lpcbData)
    {
        wchar_t wGuid[256] = {};
        MultiByteToWideChar(CP_UTF8, 0, g_cfg.machineGuid.c_str(), -1, wGuid, 256);
        DWORD needed = (DWORD)((wcslen(wGuid) + 1) * sizeof(wchar_t));
        if (*lpcbData >= needed)
        {
            std::memcpy(lpData, wGuid, needed);
            *lpcbData = needed;
        }
    }
    return st;
}

static uint8_t HexCharToByte(char c)
{
    if (c >= '0' && c <= '9') return (uint8_t)(c - '0');
    if (c >= 'a' && c <= 'f') return (uint8_t)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (uint8_t)(c - 'A' + 10);
    return 0;
}

static void PatchSmbiosUuid(BYTE* table, DWORD length, const std::string& guid)
{
    std::string hex;
    for (char c : guid) if (c != '-') hex += c;

    uint8_t uuid[16] = {};
    for (int i = 0; i < 16 && (size_t)(i * 2 + 1) < hex.size(); ++i)
        uuid[i] = (uint8_t)((HexCharToByte(hex[i * 2]) << 4) | HexCharToByte(hex[i * 2 + 1]));

    DWORD offset = 0;
    while (offset + 4 < length)
    {
        BYTE type = table[offset];
        BYTE len = table[offset + 1];

        if (type == 1 && len >= 0x19)
        {
            std::memcpy(table + offset + 0x08, uuid, 16);
            return;
        }

        if (len == 0) break;
        offset += len;

        while (offset + 1 < length &&
            !(table[offset] == 0 && table[offset + 1] == 0))
            ++offset;
        offset += 2;
    }
}

static NTSTATUS NTAPI Hook_NtQuerySystemInformation(
    SYSTEM_INFORMATION_CLASS cls, PVOID info, ULONG len, PULONG retLen)
{
    NTSTATUS st = pNtQuerySystemInformation(cls, info, len, retLen);

    if (NT_SUCCESS(st) && (ULONG)cls == 76 && info && len >= 8)
    {
        BYTE* raw = reinterpret_cast<BYTE*>(info);
        DWORD length = *reinterpret_cast<DWORD*>(raw + 4);
        if (length > 0)
            PatchSmbiosUuid(raw + 8, length, g_cfg.smbiosUuid);
    }
    return st;
}

static DWORD WINAPI Hook_GetSystemFirmwareTable(
    DWORD FirmwareTableProviderSignature,
    DWORD FirmwareTableID,
    PVOID pFirmwareTableBuffer,
    DWORD BufferSize)
{
    DWORD ret = pGetSystemFirmwareTable(
        FirmwareTableProviderSignature, FirmwareTableID,
        pFirmwareTableBuffer, BufferSize);

    if (FirmwareTableProviderSignature == 'RSMB' &&
        pFirmwareTableBuffer && ret > 8)
    {
        BYTE* raw = reinterpret_cast<BYTE*>(pFirmwareTableBuffer);
        DWORD length = *reinterpret_cast<DWORD*>(raw + 4);
        PatchSmbiosUuid(raw + 8, length, g_cfg.smbiosUuid);
    }
    return ret;
}

bool InstallHooks(const SpooferConfig& cfg)
{
    if (g_installed) return true;
    g_cfg = cfg;

    HMODULE hKernel = GetModuleHandleW(L"kernel32.dll");
    HMODULE hIpHlp = LoadLibraryW(L"iphlpapi.dll");
    HMODULE hAdvapi = GetModuleHandleW(L"advapi32.dll");
    HMODULE hNt = GetModuleHandleW(L"ntdll.dll");

    if (!hKernel || !hIpHlp || !hAdvapi || !hNt)
        return false;

    pGetVolumeInformationW = (fnGetVolumeInformationW)GetProcAddress(hKernel, "GetVolumeInformationW");
    pGetAdaptersInfo = (fnGetAdaptersInfo)GetProcAddress(hIpHlp, "GetAdaptersInfo");
    pRegQueryValueExW = (fnRegQueryValueExW)GetProcAddress(hAdvapi, "RegQueryValueExW");
    pNtQuerySystemInformation = (fnNtQuerySystemInformation)GetProcAddress(hNt, "NtQuerySystemInformation");
    pGetSystemFirmwareTable = (fnGetSystemFirmwareTable)GetProcAddress(hKernel, "GetSystemFirmwareTable");

    if (!pGetVolumeInformationW || !pGetAdaptersInfo ||
        !pRegQueryValueExW || !pNtQuerySystemInformation ||
        !pGetSystemFirmwareTable)
        return false;

    if (MH_Initialize() != MH_OK)
        return false;

    if (MH_CreateHook(pGetVolumeInformationW, &Hook_GetVolumeInformationW,
        (LPVOID*)&pGetVolumeInformationW) != MH_OK)
        return false;
    if (MH_CreateHook(pGetAdaptersInfo, &Hook_GetAdaptersInfo,
        (LPVOID*)&pGetAdaptersInfo) != MH_OK)
        return false;
    if (MH_CreateHook(pRegQueryValueExW, &Hook_RegQueryValueExW,
        (LPVOID*)&pRegQueryValueExW) != MH_OK)
        return false;
    if (MH_CreateHook(pNtQuerySystemInformation, &Hook_NtQuerySystemInformation,
        (LPVOID*)&pNtQuerySystemInformation) != MH_OK)
        return false;
    if (MH_CreateHook(pGetSystemFirmwareTable, &Hook_GetSystemFirmwareTable,
        (LPVOID*)&pGetSystemFirmwareTable) != MH_OK)
        return false;

    if (MH_EnableHook(MH_ALL_HOOKS) != MH_OK)
        return false;

    LOG("[hooks] MinHook: hooks installed.");
    g_installed = true;
    return true;
}

void UninstallHooks()
{
    if (!g_installed) return;
    MH_DisableHook(MH_ALL_HOOKS);
    MH_Uninitialize();
    g_installed = false;
}