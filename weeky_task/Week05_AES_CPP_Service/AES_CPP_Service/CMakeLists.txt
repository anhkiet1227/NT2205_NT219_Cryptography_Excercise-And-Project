cmake_minimum_required(VERSION 3.20)

# ============================================================
# Project
# ============================================================
project(AES_CPP_Service
    VERSION 1.0.0
    LANGUAGES C CXX
)

# ============================================================
# C / C++ standard
# ============================================================
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# ============================================================
# Build options
# ============================================================
option(AESLAB_BUILD_CLI
    "Build command-line executable"
    ON
)

option(AESLAB_BUILD_SHARED
    "Build shared C ABI library"
    ON
)

option(AESLAB_BUILD_QT_GUI
    "Build optional Qt6 Widgets GUI"
    ON
)

option(AESLAB_BUILD_TESTS
    "Build tests"
    ON
)

# ============================================================
# Cross-compilation information
#
# These are normally supplied through a CMake toolchain file:
#
#   cmake -S . -B build \
#       -DCMAKE_TOOLCHAIN_FILE=toolchain.cmake
#
# The compiler variables can also be supplied directly:
#
#   -DCMAKE_C_COMPILER=...
#   -DCMAKE_CXX_COMPILER=...
#
# ============================================================

message(STATUS "==============================================")
message(STATUS "AESLAB build configuration")
message(STATUS "==============================================")
message(STATUS "System name       : ${CMAKE_SYSTEM_NAME}")
message(STATUS "System processor  : ${CMAKE_SYSTEM_PROCESSOR}")
message(STATUS "C compiler        : ${CMAKE_C_COMPILER}")
message(STATUS "C++ compiler      : ${CMAKE_CXX_COMPILER}")
message(STATUS "C++ compiler ID   : ${CMAKE_CXX_COMPILER_ID}")
message(STATUS "C++ compiler ver. : ${CMAKE_CXX_COMPILER_VERSION}")
message(STATUS "Build type        : ${CMAKE_BUILD_TYPE}")
message(STATUS "==============================================")

# ============================================================
# Compiler warnings
# ============================================================
if(MSVC)

    target_compile_options(aeslab_core PRIVATE
        /W4
        /permissive-
    )

else()

    # GCC / Clang / cross GCC / cross Clang
    add_compile_options(
        -Wall
        -Wextra
        -Wpedantic
    )

endif()

# ============================================================
# OpenSSL
#
# IMPORTANT:
# In a cross build, CMake must find OpenSSL belonging to
# the TARGET platform, not the host machine.
#
# The toolchain file should therefore configure:
#   CMAKE_FIND_ROOT_PATH
#   CMAKE_PREFIX_PATH
#   OPENSSL_ROOT_DIR
# as appropriate.
# ============================================================
find_package(OpenSSL REQUIRED COMPONENTS Crypto)

message(STATUS "OpenSSL version    : ${OPENSSL_VERSION}")

# ============================================================
# AESLAB core
# ============================================================
set(AESLAB_CORE_SOURCES
    src/crypto_types.cpp
    src/key_expansion.cpp
    src/AES.cpp
    src/modes.cpp
    src/aes_service.cpp
)

add_library(aeslab_core STATIC
    ${AESLAB_CORE_SOURCES}
)

target_include_directories(aeslab_core
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(aeslab_core
    PUBLIC
        OpenSSL::Crypto
)

# ============================================================
# Shared C ABI library
# ============================================================
if(AESLAB_BUILD_SHARED)

    add_library(aeslab SHARED
        src/aeslab_c_api.cpp
    )

    target_include_directories(aeslab
        PUBLIC
            ${CMAKE_CURRENT_SOURCE_DIR}/include
    )

    target_link_libraries(aeslab
        PRIVATE
            aeslab_core
    )

    target_compile_definitions(aeslab
        PRIVATE
            AESLAB_BUILD_DLL
            AESLAB_EXPORTS
            aeslab_EXPORTS
    )

    set_target_properties(aeslab PROPERTIES
        OUTPUT_NAME aeslab
        VERSION ${PROJECT_VERSION}
        SOVERSION 1
        WINDOWS_EXPORT_ALL_SYMBOLS OFF
    )

endif()

# ============================================================
# CLI
# ============================================================
if(AESLAB_BUILD_CLI)

    add_executable(aeslab_cli
        src/cli.cpp
    )

    target_link_libraries(aeslab_cli
        PRIVATE
            aeslab_core
    )

endif()

# ============================================================
# Qt6 GUI
# ============================================================
if(AESLAB_BUILD_QT_GUI)

    find_package(Qt6
        COMPONENTS Widgets
        QUIET
    )

    if(Qt6_FOUND)

        qt_standard_project_setup()

        add_executable(aeslab_gui
            src/qt_gui.cpp
        )

        target_link_libraries(aeslab_gui
            PRIVATE
                aeslab_core
                Qt6::Widgets
        )

    else()

        message(STATUS
            "Qt6 Widgets not found: aeslab_gui will not be built"
        )

    endif()

endif()

# ============================================================
# Tests
# ============================================================
if(AESLAB_BUILD_TESTS)

    enable_testing()

    add_executable(aeslab_tests
        tests/test_service.cpp
    )

    target_link_libraries(aeslab_tests
        PRIVATE
            aeslab_core
    )

    if(AESLAB_BUILD_SHARED)
        target_link_libraries(aeslab_tests
            PRIVATE
                aeslab
        )
    endif()

    add_test(
        NAME aeslab_tests
        COMMAND aeslab_tests
    )

endif()

# ============================================================
# Installation
# ============================================================
include(GNUInstallDirs)

install(
    TARGETS aeslab_core
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
)

if(TARGET aeslab)

    install(
        TARGETS aeslab
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    )

endif()

if(TARGET aeslab_cli)

    install(
        TARGETS aeslab_cli
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    )

endif()

if(TARGET aeslab_gui)

    install(
        TARGETS aeslab_gui
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    )

endif()

install(
    DIRECTORY include/
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/aeslab
)