# AES All-Modes Driver — C++17 CLI, Shared Library, Optional Qt6 GUI, Cross-Compilation, Container

This project is the C++17 port of the Python `AES_project_all_modes_PyQt6.py` driver.

It preserves the original operation-first design and provides:

* ECB, CBC, CFB, OFB, CTR
* GCM, GMAC, CCM, GCM-SIV (when supported by the local OpenSSL backend/provider)
* XTS
* AES-KW and AES-KWP
* AES-128/192/256 key expansion display
* Binary file input/output
* Command-line interface (CLI)
* Portable C ABI shared library for use from other languages
* Optional Qt6 Widgets GUI
* Native builds on Linux, macOS, and Windows
* Cross-compilation through CMake toolchain files
* Docker/OCI container build

The classic AES modes use the teaching AES implementation. Modern AEAD,
storage, and key-wrapping modes use OpenSSL EVP, following the original
Python project's use of vetted backend primitives for these constructions.

---

## 1. Project structure

```text
AES_CPP_Service/
├── CMakeLists.txt
├── README.md
├── Dockerfile
├── include/
│   ├── AES.h
│   ├── aes_service.h
│   └── aeslab_c_api.h
├── src/
│   ├── AES.cpp
│   ├── aes_service.cpp
│   ├── aeslab_c_api.cpp
│   ├── cli.cpp
│   ├── crypto_types.cpp
│   ├── key_expansion.cpp
│   ├── modes.cpp
│   └── qt_gui.cpp
├── tests/
│   └── test_service.cpp
├── examples/
│   └── python_ctypes.py
└── toolchain-aarch64.cmake
```

The `toolchain-aarch64.cmake` file is used only when cross-compiling to
an AArch64 target. It is not required for normal native builds.

---

# 2. Build on Linux/macOS

## Dependencies

Required:

* C++17 compiler
* CMake 3.20 or newer
* OpenSSL development package
* Ninja or another supported CMake generator

Optional:

* Qt6 Widgets for the native GUI

Typical Linux dependencies include a compiler, CMake, Ninja, and the
OpenSSL development package.

## Configure and build

```bash
cmake -S . -B build \
    -G Ninja \
    -DCMAKE_BUILD_TYPE=Release

cmake --build build -j
```

Run tests:

```bash
ctest --test-dir build --output-on-failure
```

The main products are:

```text
build/aeslab_cli
build/libaeslab.so       Linux
build/libaeslab.dylib    macOS
build/libaeslab.dylib    macOS
build/aeslab_gui         only when Qt6 Widgets is found
```

The exact library/executable naming depends on the host platform and
CMake generator.

---

# 3. Native Windows build

There are several possible native Windows compiler environments.

## Visual Studio 2022

With Visual Studio 2022 and the appropriate OpenSSL development
libraries:

```powershell
cmake -S . -B build `
    -A x64 `
    -DAESLAB_BUILD_QT_GUI=OFF
```

Build:

```powershell
cmake --build build --config Release
```

Run tests:

```powershell
ctest --test-dir build `
    -C Release `
    --output-on-failure
```

The shared library is:

```text
aeslab.dll
```

The public C ABI header is:

```text
include/aeslab_c_api.h
```

## MinGW/MSYS2

A native MinGW-w64 build can also be configured explicitly:

```bat
cmake -S . -B build-mingw ^
    -G Ninja ^
    -DCMAKE_C_COMPILER=D:/msys64/mingw64/bin/gcc.exe ^
    -DCMAKE_CXX_COMPILER=D:/msys64/mingw64/bin/g++.exe ^
    -DAESLAB_BUILD_QT_GUI=OFF
```

Build:

```bat
cmake --build build-mingw -j
```

This is a **native Windows build**.

The compiler:

```text
D:\msys64\mingw64\bin\gcc.exe
```

targets the host Windows/MinGW environment. It is **not an AArch64
cross compiler**.

---

# 4. Windows compiler selection

On a typical Windows development machine, commands such as:

```bat
where gcc
where g++
where cl
where clang
```

may show several compilers.

For example:

```text
D:\msys64\mingw64\bin\gcc.exe
C:\Strawberry\c\bin\gcc.exe
C:\Program Files\Microsoft Visual Studio\...\cl.exe
D:\msys64\mingw64\bin\clang.exe
```

These are normally native Windows x64 compiler installations.

The existence of `gcc.exe`, `g++.exe`, or `clang.exe` does **not** by
itself mean that an AArch64 cross compiler is installed.

For AArch64 cross-compilation, the compiler must target AArch64, for
example:

```text
aarch64-linux-gnu-gcc
aarch64-linux-gnu-g++
```

or another AArch64-compatible compiler/toolchain.

---

# 5. Cross-compilation with CMake

Cross-compilation is configured through a CMake toolchain file.

Do not normally hard-code the cross compiler into `CMakeLists.txt`.

Instead:

```text
CMakeLists.txt
       |
       +---- native build
       |
       +---- toolchain-aarch64.cmake
                    |
                    +---- AArch64 compiler
                    +---- target sysroot
                    +---- target libraries
                    +---- target OpenSSL
```

This keeps the project `CMakeLists.txt` reusable for different
platforms.

---

# 6. AArch64 Linux cross-compilation

The following example assumes an AArch64 Linux target and a GCC-style
cross compiler.

The required compiler names are:

```text
aarch64-linux-gnu-gcc
aarch64-linux-gnu-g++
```

Create:

```text
toolchain-aarch64.cmake
```

with:

```cmake
set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR aarch64)

set(CMAKE_C_COMPILER
    aarch64-linux-gnu-gcc
)

set(CMAKE_CXX_COMPILER
    aarch64-linux-gnu-g++
)

set(CMAKE_AR
    aarch64-linux-gnu-ar
)

set(CMAKE_RANLIB
    aarch64-linux-gnu-ranlib
)

set(CMAKE_STRIP
    aarch64-linux-gnu-strip
)

# Do not search the host for target libraries/includes/packages.
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
```

Before configuring CMake, verify that the cross compiler is available:

```bat
where aarch64-linux-gnu-gcc
where aarch64-linux-gnu-g++
```

and:

```bat
aarch64-linux-gnu-gcc --version
aarch64-linux-gnu-g++ --version
```

If these commands cannot find the compiler, install an AArch64
cross-compilation toolchain or add its `bin` directory to `PATH`.

---

# 7. Configure an AArch64 build from Windows

First remove any previous failed CMake configuration:

```bat
rmdir /s /q build-aarch64
```

Then configure explicitly with the toolchain file:

```bat
C:\Strawberry\c\bin\cmake.exe -S . -B build-aarch64 ^
    -G Ninja ^
    -DCMAKE_TOOLCHAIN_FILE="%CD%\toolchain-aarch64.cmake" ^
    -DCMAKE_BUILD_TYPE=Release ^
    -DAESLAB_BUILD_QT_GUI=OFF ^
    -DAESLAB_BUILD_TESTS=OFF
```

Build:

```bat
C:\Strawberry\c\bin\cmake.exe --build build-aarch64 -j
```

A successful configuration should report an AArch64/Linux target rather
than selecting the native MSVC x64 compiler.

For example, the compiler should resemble:

```text
aarch64-linux-gnu-gcc
aarch64-linux-gnu-g++
```

rather than:

```text
Hostx64/x64/cl.exe
```

---

# 8. AArch64 sysroot and OpenSSL

A compiler alone is generally not sufficient for a complete Linux
cross-build.

The target environment normally requires an AArch64 Linux sysroot
containing the target headers and libraries:

```text
aarch64-sysroot/
├── lib/
├── usr/
│   ├── include/
│   └── lib/
└── ...
```

The toolchain can specify the sysroot:

```cmake
set(CMAKE_SYSROOT
    "C:/path/to/aarch64-sysroot"
)

set(CMAKE_FIND_ROOT_PATH
    "${CMAKE_SYSROOT}"
)
```

For this project, the target OpenSSL installation is especially
important because the build uses:

```cmake
find_package(OpenSSL REQUIRED COMPONENTS Crypto)
```

The OpenSSL library must belong to the **target architecture**.

For example, an AArch64 build needs an AArch64-compatible:

```text
libcrypto.so
```

and OpenSSL headers.

Do not accidentally link a host x86-64 or Windows OpenSSL library into
the AArch64 binary.

A complete cross-compilation environment therefore looks like:

```text
Windows x86-64 host
        |
        | CMake + Ninja
        |
        v
AArch64 cross compiler
        |
        v
AArch64 Linux sysroot
        |
        +-- libc
        +-- libstdc++
        +-- OpenSSL
        |
        v
AArch64 AESLAB binaries
```

---

# 9. Optional Qt6 GUI

The GUI is optional.

CMake attempts to find:

```text
Qt6::Widgets
```

when:

```text
AESLAB_BUILD_QT_GUI=ON
```

If Qt6 Widgets is unavailable, the GUI is skipped.

To disable it explicitly:

```bash
cmake -S . -B build \
    -DAESLAB_BUILD_QT_GUI=OFF
```

On Windows, if Qt6 is installed separately, provide its prefix path:

```powershell
cmake -S . -B build `
    -DCMAKE_PREFIX_PATH="C:\Qt\6.x.x\msvc2022_64"
```

For cross-compilation, Qt6 must also be available for the **target
architecture**. A host Windows Qt installation should not be used as
the target AArch64 Qt environment.

For this reason, the GUI is normally disabled during simple Linux
AArch64 cross-compilation:

```text
-DAESLAB_BUILD_QT_GUI=OFF
```

---

# 10. CLI examples

## CBC text

```bash
./build/aeslab_cli \
    --mode CBC \
    --operation encrypt \
    --key hex:000102030405060708090a0b0c0d0e0f \
    --iv R \
    --input text:"Hello AES from C++"
```

CBC/CFB/OFB/CTR output uses the same teaching-token convention as the
Python driver:

```text
IV/counter || ciphertext
```

---

## GCM binary file

```bash
./build/aeslab_cli \
    --mode GCM \
    --operation encrypt \
    --key R \
    --key-size 32 \
    --nonce R \
    --input-file picture.png \
    --input-file-format raw \
    --aad text:image/png \
    --output-file picture.png.aes \
    --output-format raw
```

The GCM token is:

```text
12-byte nonce || ciphertext || 16-byte tag
```

---

## Decrypt a raw GCM token

```bash
./build/aeslab_cli \
    --mode GCM \
    --operation decrypt \
    --key hex:<KEY> \
    --input-file picture.png.aes \
    --input-file-format raw \
    --aad text:image/png \
    --has-prefix yes \
    --output-file recovered.png \
    --output-format raw
```

---

## Key expansion

```bash
./build/aeslab_cli \
    --show-key-expansion \
    --key hex:000102030405060708090a0b0c0d0e0f
```

Run:

```bash
aeslab_cli --help
```

for the complete CLI interface.

---

# 11. Shared-library API

The C ABI is intentionally byte-oriented rather than C++-class-oriented.
This makes it suitable for:

* Python `ctypes` / `cffi`
* Java JNA
* Go cgo
* Rust FFI
* C#
* MATLAB MEX
* Node FFI
* C/C++ applications
* Other language runtimes supporting native libraries

The main entry point is:

```c
int aeslab_run(
    const char* mode,
    const char* operation,

    const uint8_t* key,
    size_t key_len,

    const uint8_t* xts_key,
    size_t xts_key_len,

    const uint8_t* input,
    size_t input_len,

    const uint8_t* iv,
    size_t iv_len,

    const uint8_t* nonce,
    size_t nonce_len,

    const uint8_t* tweak,
    size_t tweak_len,

    const uint8_t* aad,
    size_t aad_len,

    int has_prefix,
    int segment_size,
    int tag_length,
    int ccm_nonce_length,

    uint8_t** output,
    size_t* output_len,

    char* error_buffer,
    size_t error_buffer_len
);
```

On success, release the returned buffer with:

```c
aeslab_free_buffer(output);
```

The ABI does not expose C++ objects across the shared-library boundary.

---

# 12. Python loading of the shared library

See:

```text
examples/python_ctypes.py
```

Run:

```bash
python examples/python_ctypes.py
```

If the library is located elsewhere, set:

```bash
AESLAB_LIBRARY=/path/to/libaeslab.so
```

On Windows, set the corresponding environment variable to the
location of `aeslab.dll`.

---

# 13. Container build

Build the container image:

```bash
docker build -t aeslab:week4 .
```

Run the CLI:

```bash
docker run --rm aeslab:week4 --help
```

Process host files by mounting a directory:

```bash
docker run --rm \
    -v "$PWD/data:/data" \
    aeslab:week4 \
    --mode GCM \
    --operation encrypt \
    --key hex:<KEY> \
    --nonce hex:<NONCE> \
    --input-file /data/photo.png \
    --input-file-format raw \
    --output-file /data/photo.aes \
    --output-format raw
```

The container provides a reproducible Linux environment for the CLI.
Container architecture should match the intended image/runtime
architecture, or an appropriate multi-platform build mechanism should
be used.

---

# 14. Architecture

```text
                     AES / KeyExpansion / AESModes
                                  |
                                  v
                         aes_service.cpp
                                  |
                 +----------------+----------------+
                 |                |                |
                 v                v                v
          CLI executable    Qt6 GUI          C ABI adapter
          aeslab_cli        optional               |
                                                 v
                                            aeslab library
                                           libaeslab.so
                                           libaeslab.dll
                                           libaeslab.dylib
                                                 |
                    +------------+---------------+-------------+
                    |            |               |             |
                  Python       Java            Go           Rust
                    |            |               |             |
                   C ABI        JNA             cgo           FFI
```

The separation keeps command-line, UI, and file parsing outside the
cryptographic service layer while providing a stable language-neutral
native API.

---

# 15. Build targets

The project provides the following logical CMake targets:

| Target         | Type           | Purpose                         |
| -------------- | -------------- | ------------------------------- |
| `aeslab_core`  | Static library | Core AES/service implementation |
| `aeslab`       | Shared library | C ABI interface                 |
| `aeslab_cli`   | Executable     | Command-line driver             |
| `aeslab_gui`   | Executable     | Optional Qt6 GUI                |
| `aeslab_tests` | Executable     | Test suite                      |

The shared library depends on:

```text
aeslab
    |
    +-- aeslab_core
            |
            +-- OpenSSL::Crypto
```

---

# 16. Security notes

* ECB is retained for teaching purposes only.
* CBC, CFB, OFB, CTR, and XTS provide confidentiality but do not by
  themselves provide message authentication.
* Prefer an authenticated encryption mode such as GCM, CCM, or
  GCM-SIV for new authenticated-message use cases when supported by the
  backend and appropriate for the application.
* Never reuse a GCM nonce with the same key.
* GCM-SIV availability is backend/provider dependent.
* XTS is intended for storage/data-unit encryption rather than general
  network-message AEAD.
* AES-KW and AES-KWP are key-wrapping constructions and should be used
  for their intended key-management purposes.
* Cryptographic security also depends on key generation, nonce/IV
  generation, key management, authentication, and correct application
  protocol design.

---

# 17. Quick command reference

## Native Linux/macOS

```bash
cmake -S . -B build \
    -G Ninja \
    -DCMAKE_BUILD_TYPE=Release

cmake --build build -j

ctest --test-dir build --output-on-failure
```

## Native Windows / MSVC

```powershell
cmake -S . -B build -A x64
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

## Native Windows / MinGW

```bat
cmake -S . -B build-mingw ^
    -G Ninja ^
    -DCMAKE_C_COMPILER=D:/msys64/mingw64/bin/gcc.exe ^
    -DCMAKE_CXX_COMPILER=D:/msys64/mingw64/bin/g++.exe

cmake --build build-mingw -j
```

## AArch64 Linux cross-build

```bat
rmdir /s /q build-aarch64

cmake -S . -B build-aarch64 ^
    -G Ninja ^
    -DCMAKE_TOOLCHAIN_FILE="%CD%\toolchain-aarch64.cmake" ^
    -DCMAKE_BUILD_TYPE=Release ^
    -DAESLAB_BUILD_QT_GUI=OFF ^
    -DAESLAB_BUILD_TESTS=OFF

cmake --build build-aarch64 -j
```

The AArch64 command requires an installed AArch64 cross compiler and,
for a complete build, an appropriate AArch64 Linux sysroot and target
OpenSSL installation.
