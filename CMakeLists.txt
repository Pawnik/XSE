cmake_minimum_required(VERSION 3.25)

project(XSE
    VERSION 0.2.0
    DESCRIPTION "Xbox Series S Emulator"
    LANGUAGES C CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(UNICORN_INCLUDE_DIR "C:/msys64/ucrt64/include" CACHE PATH "Unicorn include directory")
set(UNICORN_LIBRARY "C:/msys64/ucrt64/lib/libunicorn.dll.a" CACHE FILEPATH "Unicorn import library")

add_library(xse_core STATIC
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
    src/core/cpu_avx.cpp
    src/core/emulator.cpp
    src/core/guest_crt.cpp
    src/core/guest_environment.cpp
    src/core/guest_heap.cpp
    src/core/guest_printf.cpp
    src/core/guest_sync.cpp
    src/core/guest_library.cpp
    src/core/guest_threads.cpp
    src/core/guest_unwind.cpp
    src/core/pe_loader.cpp
    src/core/module_manager.cpp
)
target_include_directories(xse_core PUBLIC include "${UNICORN_INCLUDE_DIR}")
target_link_libraries(xse_core PUBLIC "${UNICORN_LIBRARY}")

add_executable(XSE
    src/main.cpp
    src/platform/platform.cpp
    src/gpu/d3d12_backend.cpp
    src/core/msixvc_manifest.cpp
    src/core/ntfs_reader.cpp
    src/core/xvd_reader.cpp
    src/core/xvc_region_reader.cpp
    src/core/msixvc_userdata.cpp
    src/core/xvd_crypto.cpp
)

target_compile_definitions(XSE PRIVATE
    UNICODE
    _UNICODE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
)

target_link_libraries(XSE PRIVATE
    xse_core
    d3d12
    dxgi
    dxguid
    d3dcompiler
    bcrypt
)

if(MSVC)
    target_compile_options(XSE PRIVATE /W4 /permissive-)
    target_compile_options(xse_core PRIVATE /W4 /permissive-)
else()
    target_compile_options(XSE PRIVATE -Wall -Wextra)
    target_compile_options(xse_core PRIVATE -Wall -Wextra)
endif()

include(CTest)
if(BUILD_TESTING)
    foreach(test IN ITEMS cpu_state cpu_interpreter emulator guest_memory pe_loader)
        add_executable(${test}_tests tests/${test}_tests.cpp)
        target_link_libraries(${test}_tests PRIVATE xse_core)
        add_test(NAME ${test} COMMAND ${test}_tests)
    endforeach()
endif()
















