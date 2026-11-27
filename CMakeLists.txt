cmake_minimum_required(VERSION 3.20)
project(clipshield VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(CLIPSHIELD_ENABLE_ASAN "Enable AddressSanitizer" OFF)
option(CLIPSHIELD_STATIC_CRT "Link MSVC static C/C++ runtime (/MT) when ASan is disabled" OFF)

if(MSVC)
    if(CLIPSHIELD_ENABLE_ASAN AND CLIPSHIELD_STATIC_CRT)
        message(STATUS "Disabling CLIPSHIELD_STATIC_CRT because MSVC ASan requires dynamic CRT (/MD).")
    elseif(CLIPSHIELD_STATIC_CRT)
        set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    endif()
endif()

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
    set(CLIPSHIELD_WEBVIEW2_VERSION "1.0.4370.26")
    set(CLIPSHIELD_WEBVIEW2_SHA256 "1c0dacac84b70109b3fd42f90c53a0ba942abc3a87590d7a4e0ccd86e4a06cf4")
    set(CLIPSHIELD_WEBVIEW2_DIR "" CACHE PATH "Optional local path to unpacked Microsoft.Web.WebView2 SDK")

    set(_wv2_native_dir "")
    if(NOT "${CLIPSHIELD_WEBVIEW2_DIR}" STREQUAL "")
        if(EXISTS "${CLIPSHIELD_WEBVIEW2_DIR}/include/WebView2.h")
            set(_wv2_native_dir "${CLIPSHIELD_WEBVIEW2_DIR}")
        elseif(EXISTS "${CLIPSHIELD_WEBVIEW2_DIR}/build/native/include/WebView2.h")
            set(_wv2_native_dir "${CLIPSHIELD_WEBVIEW2_DIR}/build/native")
        else()
            message(FATAL_ERROR "CLIPSHIELD_WEBVIEW2_DIR does not contain include/WebView2.h: ${CLIPSHIELD_WEBVIEW2_DIR}")
        endif()
    elseif(DEFINED ENV{USERPROFILE} AND
           EXISTS "$ENV{USERPROFILE}/.nuget/packages/microsoft.web.webview2/${CLIPSHIELD_WEBVIEW2_VERSION}/build/native/include/WebView2.h")
        set(_wv2_native_dir "$ENV{USERPROFILE}/.nuget/packages/microsoft.web.webview2/${CLIPSHIELD_WEBVIEW2_VERSION}/build/native")
    elseif(EXISTS "${CMAKE_BINARY_DIR}/_deps/webview2/build/native/include/WebView2.h")
        set(_wv2_native_dir "${CMAKE_BINARY_DIR}/_deps/webview2/build/native")
    else()
        set(_wv2_root "${CMAKE_BINARY_DIR}/_deps/webview2")
        set(_wv2_nupkg "${CMAKE_BINARY_DIR}/_deps/microsoft.web.webview2.${CLIPSHIELD_WEBVIEW2_VERSION}.nupkg")
        set(_wv2_url "https://api.nuget.org/v3-flatcontainer/microsoft.web.webview2/${CLIPSHIELD_WEBVIEW2_VERSION}/microsoft.web.webview2.${CLIPSHIELD_WEBVIEW2_VERSION}.nupkg")
        message(STATUS "Downloading Microsoft.Web.WebView2 ${CLIPSHIELD_WEBVIEW2_VERSION} (SHA-256 verified)...")
        file(DOWNLOAD "${_wv2_url}" "${_wv2_nupkg}"
            EXPECTED_HASH "SHA256=${CLIPSHIELD_WEBVIEW2_SHA256}"
            STATUS _wv2_dl_status
            TLS_VERIFY ON)
        list(GET _wv2_dl_status 0 _wv2_dl_code)
        if(NOT _wv2_dl_code EQUAL 0)
            list(GET _wv2_dl_status 1 _wv2_dl_msg)
            message(FATAL_ERROR "Failed to download Microsoft.Web.WebView2 SDK: ${_wv2_dl_msg}. Provide -DCLIPSHIELD_WEBVIEW2_DIR=<path> for offline builds.")
        endif()
        file(MAKE_DIRECTORY "${_wv2_root}")
        file(ARCHIVE_EXTRACT INPUT "${_wv2_nupkg}" DESTINATION "${_wv2_root}")
        set(_wv2_native_dir "${_wv2_root}/build/native")
    endif()

    set(_wv2_header "${_wv2_native_dir}/include/WebView2.h")
    set(_wv2_static_lib "${_wv2_native_dir}/x64/WebView2LoaderStatic.lib")
    if(NOT EXISTS "${_wv2_header}" OR NOT EXISTS "${_wv2_static_lib}")
        message(FATAL_ERROR "WebView2 SDK incomplete in ${_wv2_native_dir}")
    endif()

    set(CLIPSHIELD_GENERATED_DIR "${CMAKE_CURRENT_BINARY_DIR}/generated")
    set(CLIPSHIELD_SETTINGS_HTML_HEADER "${CLIPSHIELD_GENERATED_DIR}/ui_settings_html.hpp")
    add_custom_command(
        OUTPUT "${CLIPSHIELD_SETTINGS_HTML_HEADER}"
        COMMAND ${CMAKE_COMMAND}
            "-DINPUT_FILE=${CMAKE_CURRENT_SOURCE_DIR}/ui/assets/settings.html"
            "-DOUTPUT_FILE=${CLIPSHIELD_SETTINGS_HTML_HEADER}"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/embed_asset.cmake"
        DEPENDS
            "${CMAKE_CURRENT_SOURCE_DIR}/ui/assets/settings.html"
            "${CMAKE_CURRENT_SOURCE_DIR}/cmake/embed_asset.cmake"
        COMMENT "Embedding ui/assets/settings.html into generated C++ header"
        VERBATIM
    )

    add_library(clipshield_webview2 INTERFACE)
    target_include_directories(clipshield_webview2 SYSTEM INTERFACE
        "${_wv2_native_dir}/include"
    )
    target_link_libraries(clipshield_webview2 INTERFACE
        "${_wv2_static_lib}"
        advapi32
        version
        shlwapi
        oleaut32
    )

    add_library(clipshield_daemon_lib STATIC
        daemon/src/clipboard_daemon.cpp
        daemon/src/foreground_app.cpp
        daemon/src/config_store.cpp
        daemon/src/single_instance.cpp
        daemon/src/startup_registry.cpp
        ui/src/ui_bridge.cpp
        ui/src/settings_window.cpp
        "${CLIPSHIELD_SETTINGS_HTML_HEADER}"
    )
    target_include_directories(clipshield_daemon_lib PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/daemon/src
        ${CMAKE_CURRENT_SOURCE_DIR}/daemon/resources
        ${CMAKE_CURRENT_SOURCE_DIR}/ui/src
    )
    target_include_directories(clipshield_daemon_lib PRIVATE
        "${CLIPSHIELD_GENERATED_DIR}"
    )
    target_link_libraries(clipshield_daemon_lib PUBLIC
        clipshield_core
        clipshield_webview2
        user32
        wtsapi32
        shell32
        ole32
    )
    clipshield_configure_target(clipshield_daemon_lib FALSE)

    add_executable(clipshield_daemon WIN32
        daemon/src/main.cpp
        daemon/resources/clipshield_daemon.rc
        daemon/resources/clipshield_daemon.manifest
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
