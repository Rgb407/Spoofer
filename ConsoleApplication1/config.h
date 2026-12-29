#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

// Отключаем C26495 (неинициализированные члены) — инициализация уже есть в spoofer.h
#pragma warning(disable : 26495)

#define DEBUG_LOG 1

#if DEBUG_LOG
#include <cstdio>
#define LOG(fmt, ...) printf("[SWILL] " fmt "\n", ##__VA_ARGS__)
#else
#define LOG(fmt, ...) ((void)0)
#endif

#define SPOOF_VOLUME_SERIAL   1
#define SPOOF_MACHINE_GUID    1
#define SPOOF_MAC             1
#define SPOOF_SMBIOS_UUID     1
#define SPOOF_COMPUTER_NAME   1