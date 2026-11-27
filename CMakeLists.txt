cmake_minimum_required(VERSION 3.20)
project(clipshield VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(CLIPSHIELD_ENABLE_ASAN "Enable AddressSanitizer" OFF)

if(CLIPSHIELD_ENABLE_ASAN AND MSVC)
    # MSVC rejects combining /RTC1 (default in Debug) with /fsanitize=address (D8016).
    foreach(flag_var CMAKE_CXX_FLAGS_DEBUG CMAKE_C_FLAGS_DEBUG)
        if(DEFINED ${flag_var})
            string(REGEX REPLACE "/RTC(1|s|u|c)" "" ${flag_var} "${${flag_var}}")
            set(${flag_var} "${${flag_var}}" CACHE STRING "" FORCE)
        endif()
    endforeach()
endif()

function(clipshield_configure_target target_name is_executable)
    if(MSVC)
        target_compile_options(${target_name} PRIVATE /W4 /WX /utf-8)
        if(CLIPSHIELD_ENABLE_ASAN)
            target_compile_options(${target_name} PRIVATE /fsanitize=address /Zi)
            if(is_executable)
                target_link_options(${target_name} PRIVATE /INCREMENTAL:NO /DEBUG)
            endif()
        endif()
    else()
        target_compile_options(${target_name} PRIVATE -Wall -Wextra -Wpedantic -Werror)
        if(CLIPSHIELD_ENABLE_ASAN)
            target_compile_options(${target_name} PRIVATE -fsanitize=address -fno-omit-frame-pointer)
            if(is_executable)
                target_link_options(${target_name} PRIVATE -fsanitize=address)
            endif()
        endif()
    endif()
endfunction()

# Pure C++20 detection & sanitization engine (zero Win32 / <windows.h> dependencies).
add_library(clipshield_core STATIC
    core/src/validators.cpp
    core/src/detector.cpp
)

target_include_directories(clipshield_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/core/include
)
clipshield_configure_target(clipshield_core FALSE)

# Cross-platform CLI using clipshield_core.
add_executable(clipshield
    cli/src/main.cpp
)
target_link_libraries(clipshield PRIVATE clipshield_core)
clipshield_configure_target(clipshield TRUE)

# Pure-core unit tests, false-positive suite, and latency benchmark.
enable_testing()
add_executable(clipshield_tests
    tests/test_detector.cpp
)
target_link_libraries(clipshield_tests PRIVATE clipshield_core)
clipshield_configure_target(clipshield_tests TRUE)

add_test(NAME clipshield_unit_tests COMMAND clipshield_tests)

if(WIN32)
    add_library(clipshield_daemon_lib STATIC
        daemon/src/clipboard_daemon.cpp
        daemon/src/foreground_app.cpp
        daemon/src/config_store.cpp
    )
    target_include_directories(clipshield_daemon_lib PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/daemon/src
    )
    target_link_libraries(clipshield_daemon_lib PUBLIC
        clipshield_core
        user32
        wtsapi32
        shell32
        ole32
    )
    clipshield_configure_target(clipshield_daemon_lib FALSE)

    add_executable(clipshield_daemon
        daemon/src/main.cpp
    )
    target_link_libraries(clipshield_daemon PRIVATE clipshield_daemon_lib)
    clipshield_configure_target(clipshield_daemon TRUE)

    add_executable(clipshield_daemon_tests
        tests/test_daemon_win32.cpp
    )
    target_link_libraries(clipshield_daemon_tests PRIVATE clipshield_daemon_lib)
    clipshield_configure_target(clipshield_daemon_tests TRUE)

    add_test(NAME clipshield_daemon_unit_tests COMMAND clipshield_daemon_tests)
endif()
