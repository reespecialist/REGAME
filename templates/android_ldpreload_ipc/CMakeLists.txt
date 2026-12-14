cmake_minimum_required(VERSION 3.18)
project(RegameAndroidBridge LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

add_library(regame_bridge SHARED
    src/main.c
)

target_include_directories(regame_bridge PRIVATE include)
target_link_libraries(regame_bridge PRIVATE log dl)
target_compile_options(regame_bridge PRIVATE -O2 -fvisibility=hidden -Wall -Wextra)
target_link_options(regame_bridge PRIVATE -Wl,--strip-all -Wl,-soname,libregame_bridge.so)
