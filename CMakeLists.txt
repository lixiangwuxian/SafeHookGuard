cmake_minimum_required(VERSION 3.22)
project(SafeHookGuard VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(SHG_BUILD_TESTS "Build unit/runtime test binary" ON)

# Shared patcher logic (static library reused by both the mod and tests)
add_library(safehookguard_core STATIC
    src/patcher.cpp
)
set_target_properties(safehookguard_core PROPERTIES
    POSITION_INDEPENDENT_CODE ON
)
target_include_directories(safehookguard_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_compile_options(safehookguard_core PRIVATE
    -Wall
    -Wextra
    -Wpedantic
    -fvisibility=hidden
    -fno-exceptions
    -fno-rtti
    -ffunction-sections
    -fdata-sections
)
target_link_libraries(safehookguard_core PUBLIC
    ${CMAKE_DL_LIBS}
)
if(ANDROID)
    target_link_libraries(safehookguard_core PUBLIC log)
endif()

# Quest scotland2 early mod shared library: libSafeHookGuard.so
add_library(SafeHookGuard SHARED
    src/main.cpp
)
target_link_libraries(SafeHookGuard PRIVATE
    safehookguard_core
)
target_compile_definitions(SafeHookGuard PRIVATE
    MOD_ID="SafeHookGuard"
    MOD_VERSION="${PROJECT_VERSION}"
)
target_compile_options(SafeHookGuard PRIVATE
    -Wall
    -Wextra
    -Wpedantic
    -fvisibility=hidden
    -fno-exceptions
    -fno-rtti
    -ffunction-sections
    -fdata-sections
)
target_link_options(SafeHookGuard PRIVATE
    -Wl,--gc-sections
    -Wl,--exclude-libs,ALL
)

if(SHG_BUILD_TESTS)
    add_executable(test_patcher
        tests/test_patcher.cpp
    )
    target_link_libraries(test_patcher PRIVATE
        safehookguard_core
    )
    target_compile_options(test_patcher PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -fno-exceptions
        -fno-rtti
    )
endif()
