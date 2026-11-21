cmake_minimum_required(VERSION 3.21)
project(nopeDPI LANGUAGES C)

if(NOT WIN32 OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8 OR
   NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(AMD64|amd64|x86_64|X86_64)$")
    message(FATAL_ERROR "nopeDPI requires Windows x64.")
endif()
if(NOT CMAKE_C_COMPILER_ID STREQUAL "Clang" OR
   NOT CMAKE_C_COMPILER_FRONTEND_VARIANT STREQUAL "GNU")
    message(FATAL_ERROR "nopeDPI builds with clang. Configure with: cmake --preset clang")
endif()

set(WINDIVERT_ROOT "${CMAKE_SOURCE_DIR}/.builds/dependencies/WinDivert-2.2.2-A"
    CACHE PATH "Path to the extracted WinDivert 2.2.2-A distribution")
foreach(file IN ITEMS include/windivert.h x64/WinDivert.lib x64/WinDivert.dll x64/WinDivert64.sys)
    if(NOT EXISTS "${WINDIVERT_ROOT}/${file}")
        message(FATAL_ERROR "Set WINDIVERT_ROOT to the extracted WinDivert x64 distribution (missing ${file}).")
    endif()
endforeach()
add_library(WinDivert SHARED IMPORTED)
set_target_properties(WinDivert PROPERTIES
    IMPORTED_IMPLIB "${WINDIVERT_ROOT}/x64/WinDivert.lib"
    IMPORTED_LOCATION "${WINDIVERT_ROOT}/x64/WinDivert.dll"
    INTERFACE_INCLUDE_DIRECTORIES "${WINDIVERT_ROOT}/include")

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED YES)
set(CMAKE_C_EXTENSIONS NO)
add_compile_options("$<$<COMPILE_LANGUAGE:C>:-Wall;-Wextra;-Wpedantic>")
# The standard C string and file functions are used with checked sizes.
add_compile_definitions("$<$<COMPILE_LANGUAGE:C>:WIN32_LEAN_AND_MEAN;_CRT_SECURE_NO_WARNINGS>")
add_link_options(-fuse-ld=lld)

# Parsing and console helpers shared by the program and the tests.
add_library(nopedpi_common STATIC src/console.c src/hostname.c src/packet.c src/sites.c
    src/doh.c)
target_include_directories(nopedpi_common PUBLIC src)
target_link_libraries(nopedpi_common PUBLIC winhttp)

add_executable(nopeDPI src/main.c src/divert.c src/dns_fix.c src/flows.c src/replies.c
    src/owner.c src/records.c)
target_link_libraries(nopeDPI PRIVATE nopedpi_common WinDivert iphlpapi dnsapi)
# WinDivert needs administrator rights, so the embedded manifest asks for them.
target_link_options(nopeDPI PRIVATE "LINKER:/MANIFESTUAC:level='requireAdministrator'")
add_custom_command(TARGET nopeDPI POST_BUILD
    COMMAND "${CMAKE_COMMAND}" -E copy_if_different
        "${WINDIVERT_ROOT}/x64/WinDivert.dll"
        "${WINDIVERT_ROOT}/x64/WinDivert64.sys"
        "${CMAKE_SOURCE_DIR}/src/presets.txt"
        "$<TARGET_FILE_DIR:nopeDPI>"
    VERBATIM
)

include(CTest)
if(BUILD_TESTING)
    add_executable(nopeDPI_packet_test tests/packet_test.c src/divert.c src/flows.c
        src/records.c)
    target_link_libraries(nopeDPI_packet_test PRIVATE nopedpi_common WinDivert)
    # The test loads WinDivert.dll, which the nopeDPI build copies beside it.
    add_dependencies(nopeDPI_packet_test nopeDPI)
    add_test(NAME packet_split COMMAND nopeDPI_packet_test)
    add_test(NAME filter_compiles COMMAND nopeDPI_packet_test --check-filter)
endif()
