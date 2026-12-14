cmake_minimum_required(VERSION 3.24)

project(ChronoZip VERSION 1.1.3 LANGUAGES CXX RC)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(ChronoZip WIN32
    main.cpp
    shell_drop.cpp
    archive.cpp
    crypto.cpp
    challenge.cpp
    app.rc
)

target_include_directories(ChronoZip PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${CMAKE_CURRENT_SOURCE_DIR}/vendor/blst/bindings"
)

target_compile_definitions(ChronoZip PRIVATE
    UNICODE
    _UNICODE
    NOMINMAX
    WIN32_LEAN_AND_MEAN
    _WIN32_WINNT=0x0A00
)

target_compile_options(ChronoZip PRIVATE
    $<$<AND:$<COMPILE_LANGUAGE:CXX>,$<CONFIG:Release>>:-O3>
    $<$<CONFIG:Release>:-DNDEBUG>
)

target_link_options(ChronoZip PRIVATE
    -municode
    -static
    $<$<CONFIG:Release>:-s>
)

target_link_libraries(ChronoZip PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/vendor/blst/libblst.a"
    crypto
    zstd
    lzma
    ws2_32
    crypt32
    bcrypt
    gdi32
    comctl32
    shell32
    ole32
    uuid
    comdlg32
    dwmapi
    uxtheme
    shlwapi
    oleaut32
    msimg32
    gdiplus
)

set_target_properties(ChronoZip PROPERTIES
    OUTPUT_NAME "ChronoZip"
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_SOURCE_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_RELEASE "${CMAKE_SOURCE_DIR}"
)
