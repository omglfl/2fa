cmake_minimum_required(VERSION 3.16)
project(twofa_rust)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

get_filename_component(REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../.." ABSOLUTE)
set(RUST_WORKSPACE_DIR "${REPO_ROOT}/core/rust")
set(RUST_TARGET "aarch64-unknown-linux-ohos")
set(RUST_STATIC_LIB "${RUST_WORKSPACE_DIR}/target/${RUST_TARGET}/release/libtwofa_core.a")
find_program(CARGO_EXECUTABLE cargo HINTS "$ENV{HOME}/.cargo/bin" REQUIRED)
file(GLOB_RECURSE RUST_SOURCE_FILES CONFIGURE_DEPENDS
    "${RUST_WORKSPACE_DIR}/Cargo.toml"
    "${RUST_WORKSPACE_DIR}/Cargo.lock"
    "${RUST_WORKSPACE_DIR}/crates/twofa-core/Cargo.toml"
    "${RUST_WORKSPACE_DIR}/crates/twofa-core/src/*.rs"
)

if(DEFINED ENV{DEVECO_SDK_HOME})
    set(DEVECO_SDK_HOME "$ENV{DEVECO_SDK_HOME}")
else()
    set(DEVECO_SDK_HOME "/Applications/DevEco-Studio.app/Contents/sdk")
endif()
set(OHOS_CLANG "${DEVECO_SDK_HOME}/default/openharmony/native/llvm/bin/aarch64-unknown-linux-ohos-clang")

add_custom_command(
    OUTPUT "${RUST_STATIC_LIB}"
    COMMAND "${CMAKE_COMMAND}" -E env
        "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_OHOS_LINKER=${OHOS_CLANG}"
        "${CARGO_EXECUTABLE}" build -p twofa-core --target "${RUST_TARGET}" --release
    WORKING_DIRECTORY "${RUST_WORKSPACE_DIR}"
    DEPENDS ${RUST_SOURCE_FILES}
    COMMENT "Building twofa-core Rust static library for HarmonyOS"
    VERBATIM
)

add_custom_target(twofa_core_rust DEPENDS "${RUST_STATIC_LIB}")

add_library(twofa_rust SHARED
    napi_init.cpp
    twofa_core_bridge.cpp
)
add_dependencies(twofa_rust twofa_core_rust)

target_include_directories(twofa_rust PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
)

target_link_libraries(twofa_rust PUBLIC
    "${RUST_STATIC_LIB}"
    libace_napi.z.so
)
