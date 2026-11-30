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
# Reproducible output: the same sources and toolchain give the same bytes,
# whatever folder they are built in and whenever.
add_compile_options("$<$<COMPILE_LANGUAGE:C>:-ffile-prefix-map=${CMAKE_SOURCE_DIR}/=;-ffile-prefix-map=${CMAKE_BINARY_DIR}/=>")
add_link_options(-fuse-ld=lld "LINKER:/Brepro")

# Parsing, logging and console helpers shared by the programs and the tests.
add_library(nopedpi_common STATIC src/console.c src/hostname.c src/log.c src/packet.c
    src/sites.c src/stats.c src/doh.c)
target_include_directories(nopedpi_common PUBLIC src)
target_link_libraries(nopedpi_common PUBLIC winhttp)

# The capture loop and DNS checks that the console and tray programs share.
add_library(nopedpi_capture STATIC src/capture.c src/divert.c src/dns_fix.c src/flows.c
    src/replies.c src/owner.c src/records.c)
target_link_libraries(nopedpi_capture PUBLIC nopedpi_common WinDivert iphlpapi dnsapi)

# nopeDPI.exe is the notification-area program; nopeDPI-console.exe prints
# to a console instead.
add_executable(nopeDPI WIN32 src/tray.c src/tray_window.c src/tray_log.c src/autostart.c)
add_executable(nopeDPI-console src/main.c)
target_compile_definitions(nopeDPI PRIVATE UNICODE _UNICODE)
target_link_libraries(nopeDPI PRIVATE nopedpi_capture comctl32 uxtheme taskschd ole32 oleaut32
    secur32)
target_link_libraries(nopeDPI-console PRIVATE nopedpi_capture)
# WinDivert needs administrator rights, so the embedded manifests ask for them.
foreach(program IN ITEMS nopeDPI nopeDPI-console)
    target_link_options(${program} PRIVATE "LINKER:/MANIFESTUAC:level='requireAdministrator'")
endforeach()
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
