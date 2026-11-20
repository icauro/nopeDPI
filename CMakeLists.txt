cmake_minimum_required(VERSION 3.21)
project(nopeDPI LANGUAGES C)

if(NOT WIN32 OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8 OR
   NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(AMD64|amd64|x86_64|X86_64)$")
    message(FATAL_ERROR "nopeDPI requires Windows x64.")
endif()
enable_language(RC)

set(WINDIVERT_ROOT "" CACHE PATH "Path to the extracted WinDivert 2.2.2-A distribution")
foreach(file IN ITEMS include/windivert.h x64/WinDivert.lib x64/WinDivert.dll x64/WinDivert64.sys)
    if(NOT EXISTS "${WINDIVERT_ROOT}/${file}")
        message(FATAL_ERROR "Set WINDIVERT_ROOT to the extracted WinDivert x64 distribution (missing ${file}).")
    endif()
endforeach()

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED YES)
set(CMAKE_C_EXTENSIONS NO)
if(MSVC)
    add_compile_options("$<$<COMPILE_LANGUAGE:C>:/W4>")
else()
    add_compile_options("$<$<COMPILE_LANGUAGE:C>:-Wall;-Wextra;-Wpedantic>")
endif()

add_executable(nopeDPI src/main.c src/packet.c src/replies.c src/discord_process.c src/nopeDPI.rc)
target_compile_definitions(nopeDPI PRIVATE WIN32_LEAN_AND_MEAN)
target_include_directories(nopeDPI PRIVATE src)
target_include_directories(nopeDPI SYSTEM PRIVATE "${WINDIVERT_ROOT}/include")
target_link_libraries(nopeDPI PRIVATE iphlpapi "${WINDIVERT_ROOT}/x64/WinDivert.lib")
set_source_files_properties(src/nopeDPI.rc PROPERTIES
    OBJECT_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/src/nopeDPI.manifest")
if(MSVC)
    # The resource already supplies the application's manifest.
    target_link_options(nopeDPI PRIVATE /MANIFEST:NO)
elseif(MINGW AND CMAKE_C_COMPILER_ID STREQUAL "GNU")
    # Some GCC distributions add a conflicting default manifest.
    set(manifest_script "${CMAKE_CURRENT_SOURCE_DIR}/src/mingw_manifest.ld")
    target_link_options(nopeDPI PRIVATE "LINKER:-T,${manifest_script}")
    set_property(TARGET nopeDPI APPEND PROPERTY LINK_DEPENDS "${manifest_script}")
endif()

add_executable(nopeDPI-proxy src/proxy.c src/discord_dns.c src/discord_launcher.c src/packet.c)
target_compile_definitions(nopeDPI-proxy PRIVATE WIN32_LEAN_AND_MEAN)
target_link_libraries(nopeDPI-proxy PRIVATE ws2_32 winhttp)

add_custom_target(nopeDPI_runtime ALL
    COMMAND "${CMAKE_COMMAND}" -E copy_if_different
        "${WINDIVERT_ROOT}/x64/WinDivert.dll"
        "${WINDIVERT_ROOT}/x64/WinDivert64.sys"
        "$<TARGET_FILE_DIR:nopeDPI>"
    DEPENDS nopeDPI
    VERBATIM
)

include(CTest)
if(BUILD_TESTING)
    add_executable(nopeDPI_packet_test tests/packet_test.c src/packet.c)
    target_compile_definitions(nopeDPI_packet_test PRIVATE WIN32_LEAN_AND_MEAN)
    target_include_directories(nopeDPI_packet_test PRIVATE src)
    target_include_directories(nopeDPI_packet_test SYSTEM PRIVATE "${WINDIVERT_ROOT}/include")
    target_link_libraries(nopeDPI_packet_test PRIVATE "${WINDIVERT_ROOT}/x64/WinDivert.lib")
    add_dependencies(nopeDPI_packet_test nopeDPI_runtime)
    add_test(NAME packet_split COMMAND nopeDPI_packet_test)
    add_test(NAME filter_compiles COMMAND nopeDPI_packet_test --check-filter)
    add_test(NAME proxy_help COMMAND nopeDPI-proxy --help)
endif()
