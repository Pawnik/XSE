cmake_minimum_required(VERSION 3.25)

project(XSE
    VERSION 0.2.0
    DESCRIPTION "Xbox Series S Emulator"
    LANGUAGES C CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(UNICORN_INCLUDE_DIR "C:/msys64/ucrt64/include")
set(UNICORN_LIBRARY "C:/msys64/ucrt64/lib/libunicorn.dll.a")

add_executable(XSE
    src/main.cpp
    src/platform/platform.cpp
    src/gpu/d3d12_backend.cpp
    src/core/cpu_state.cpp
    src/core/guest_memory.cpp
    src/core/kernel_runtime.cpp
    src/core/kernel_api.cpp
    src/core/kernel_object_api.cpp
    src/core/kernel_objects.cpp
    src/core/kernel_threads.cpp
    src/core/kernel_services.cpp
    src/core/import_dispatcher.cpp
    src/core/cpu_interpreter.cpp
    src/core/emulator.cpp
    src/core/guest_crt.cpp
    src/core/pe_loader.cpp
    src/core/module_manager.cpp
    src/core/msixvc_manifest.cpp
    src/core/ntfs_reader.cpp
    src/core/xvd_reader.cpp
    src/core/xvc_region_reader.cpp
    src/core/msixvc_userdata.cpp
)

target_include_directories(XSE PRIVATE include "${UNICORN_INCLUDE_DIR}")

target_compile_definitions(XSE PRIVATE
    UNICODE
    _UNICODE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
)

target_link_libraries(XSE PRIVATE
    unicorn
    d3d12
    dxgi
    dxguid
    d3dcompiler
)

if(MSVC)
    target_compile_options(XSE PRIVATE /W4 /permissive-)
else()
    target_compile_options(XSE PRIVATE -Wall -Wextra)
endif()



# XVD AES-XTS cryptographic primitive
target_sources(XSE PRIVATE src/core/xvd_crypto.cpp)
target_link_libraries(XSE PRIVATE bcrypt)
















