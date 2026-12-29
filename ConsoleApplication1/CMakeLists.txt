cmake_minimum_required(VERSION 3.15)
project(hwid_spoofer_console CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(hwid_spoofer_console
    1. main.cpp
    3. spoofer.cpp
    5. hooks.cpp
    7. hwid_utils.cpp
)

target_include_directories(hwid_spoofer_console PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

target_link_libraries(hwid_spoofer_console PRIVATE
    iphlpapi
    advapi32
    ntdll
    kernel32
    user32
)

if(MSVC)
    target_compile_options(hwid_spoofer_console PRIVATE /W3 /O2 /utf-8)
else()
    target_compile_options(hwid_spoofer_console PRIVATE -Wall -O2)
endif()