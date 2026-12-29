#pragma once
#include <string>
#include <cstdint>

uint32_t GetRealVolumeSerial(const wchar_t* root);
std::string GetRealMachineGuid();
std::string GetRealSmbiosUuid();
void PrintHwidInfo();