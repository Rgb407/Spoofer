#include "config.h"
#include "spoofer.h"
#include "hooks.h"
#include "hwid_utils.h"

#include <windows.h>
#include <iphlpapi.h>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <conio.h>

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "advapi32.lib")

static void Pause()
{
    printf("\n[*] Press Enter to exit...");
    (void)_getch();
}

static bool IsAdmin()
{
    BOOL isAdmin = FALSE;
    PSID adminGroup = nullptr;
    SID_IDENTIFIER_AUTHORITY ntAuthority = SECURITY_NT_AUTHORITY;

    if (AllocateAndInitializeSid(&ntAuthority, 2,
        SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
        0, 0, 0, 0, 0, 0, &adminGroup))
    {
        CheckTokenMembership(nullptr, adminGroup, &isAdmin);
        FreeSid(adminGroup);
    }
    return isAdmin != FALSE;
}

int main(int argc, char** argv)
{
    (void)argc;
    (void)argv;

    SetConsoleOutputCP(CP_UTF8);
    SetConsoleTitleW(L"SWILL HWID Spoofer - Console");

    printf("=============================================\n");
    printf("   SWILL HWID Spoofer (Console Edition)\n");
    printf("   Team: Swill Way | Date: 26.09.2025\n");
    printf("=============================================\n\n");

    if (!IsAdmin())
    {
        printf("[-] Administrator rights required.\n");
        printf("    Restart the program as Administrator.\n");
        Pause();
        return 1;
    }

    printf("[+] Administrator rights confirmed.\n\n");

    // -------- 1. Current HWID --------
    printf("[*] Current HWID:\n");
    PrintHwidInfo();
    printf("\n");

    // -------- 2. New HWID --------
    SpooferConfig cfg = GenerateSpoofConfig();

    printf("[*] New HWID:\n");
    printf("    VolumeSerial : %08X\n", cfg.volumeSerial);
    printf("    MachineGuid  : %s\n", cfg.machineGuid.c_str());
    printf("    MAC          : %02X:%02X:%02X:%02X:%02X:%02X\n",
        cfg.mac[0], cfg.mac[1], cfg.mac[2],
        cfg.mac[3], cfg.mac[4], cfg.mac[5]);
    printf("    SMBIOS UUID  : %s\n", cfg.smbiosUuid.c_str());
    printf("    ComputerName : %s\n\n", cfg.computerName.c_str());

    // -------- 3. Apply MachineGuid to registry --------
    printf("[*] Applying MachineGuid to registry...\n");
    if (ApplyMachineGuidToRegistry(cfg.machineGuid))
        printf("[+] MachineGuid updated successfully.\n");
    else
        printf("[-] Failed to update MachineGuid (admin rights required).\n");

    // -------- 4. Install hooks --------
    printf("\n[*] Installing hooks in current process...\n");
    if (InstallHooks(cfg))
        printf("[+] Hooks installed.\n");
    else
        printf("[-] Failed to install hooks.\n");

    // -------- 5. Verify ALL hooks in this process --------
    printf("\n[*] Verifying all HWID hooks:\n");

    // VolumeSerial
    {
        DWORD serial = 0;
        GetVolumeInformationW(L"C:\\", nullptr, 0, &serial, nullptr, nullptr, nullptr, 0);
        printf("    VolumeSerial  : %08X  (expected %08X)  %s\n",
            serial, cfg.volumeSerial,
            serial == cfg.volumeSerial ? "[OK]" : "[FAIL]");
    }

    // MAC
    {
        PIP_ADAPTER_INFO pInfo = (PIP_ADAPTER_INFO)malloc(sizeof(IP_ADAPTER_INFO));
        ULONG bufLen = sizeof(IP_ADAPTER_INFO);
        if (GetAdaptersInfo(pInfo, &bufLen) == NO_ERROR && pInfo)
        {
            bool ok = (memcmp(pInfo->Address, cfg.mac.data(), 6) == 0);
            printf("    MAC           : %02X:%02X:%02X:%02X:%02X:%02X  (expected %02X:%02X:%02X:%02X:%02X:%02X)  %s\n",
                pInfo->Address[0], pInfo->Address[1], pInfo->Address[2],
                pInfo->Address[3], pInfo->Address[4], pInfo->Address[5],
                cfg.mac[0], cfg.mac[1], cfg.mac[2],
                cfg.mac[3], cfg.mac[4], cfg.mac[5],
                ok ? "[OK]" : "[FAIL]");
        }
        free(pInfo);
    }

    // SMBIOS UUID
    {
        std::string uuid = GetRealSmbiosUuid();
        printf("    SMBIOS UUID   : %s  (expected %s)  %s\n",
            uuid.c_str(), cfg.smbiosUuid.c_str(),
            uuid == cfg.smbiosUuid ? "[OK]" : "[FAIL]");
    }

    // MachineGuid (registry)
    {
        std::string guid = GetRealMachineGuid();
        printf("    MachineGuid   : %s  (expected %s)  %s\n",
            guid.c_str(), cfg.machineGuid.c_str(),
            guid == cfg.machineGuid ? "[OK]" : "[FAIL]");
    }

    // -------- 6. After spoof --------
    printf("\n[*] HWID after spoof (in this process):\n");
    PrintHwidInfo();

    printf("\n[!] NOTE: hooks work only in this process.\n");
    printf("    MachineGuid in registry is changed globally - Steam will pick it up\n");
    printf("    on next launch.\n");

    Pause();

    UninstallHooks();
    return 0;
}