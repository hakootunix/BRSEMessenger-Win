cmake_minimum_required(VERSION 3.24)
project(BRSEMessengerWin LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
    add_compile_options(/utf-8 /W3 /O2 /EHsc)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

if(NOT DEFINED WEBVIEW2_DIR)
    include(FetchContent)
    FetchContent_Declare(
        webview2_nuget
        URL https://nuget.org
        DOWNLOAD_NAME Microsoft.Web.WebView2.zip
        DOWNLOAD_EXTRACT_TIMESTAMP TRUE
    )
    FetchContent_MakeAvailable(webview2_nuget)
    set(WEBVIEW2_DIR "${webview2_nuget_SOURCE_DIR}")
endif()

set(WV2_INC "${WEBVIEW2_DIR}/build/native/include")
if(CMAKE_SIZEOF_VOID_P EQUAL 8)
    set(WV2_LIB "${WEBVIEW2_DIR}/build/native/x64/WebView2LoaderStatic.lib")
else()
    set(WV2_LIB "${WEBVIEW2_DIR}/build/native/x86/WebView2LoaderStatic.lib")
endif()

add_executable(BRSEMessengerWin WIN32
    src/main.cpp
    src/BrseCryptoEngine.cpp
    assets/resources.rc
)

target_include_directories(BRSEMessengerWin PRIVATE
    include
    "${WV2_INC}"
)

target_link_libraries(BRSEMessengerWin PRIVATE
    "${WV2_LIB}"
    bcrypt
    crypt32
    winhttp
    comdlg32
    ole32
    oleaut32
    shell32
    shlwapi
    dwmapi
    user32
    gdi32
)

# ui.html embutido via RCDATA em assets/resources.rc
