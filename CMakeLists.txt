cmake_minimum_required(VERSION 3.14)
project(ngpack VERSION 2.0.0 LANGUAGES C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(NGPACK_FETCH_ZLIB "Always download and build zlib instead of using a system copy" OFF)

# --- zlib ------------------------------------------------------------------
# Use a system zlib when one is found (Linux, vcpkg, -DZLIB_ROOT=...),
# otherwise fetch zlib 1.3.1 and link it statically.
if(NOT NGPACK_FETCH_ZLIB)
  find_package(ZLIB QUIET)
endif()

if(ZLIB_FOUND)
  message(STATUS "ngpack: using system zlib ${ZLIB_VERSION_STRING}")
  set(NGPACK_ZLIB ZLIB::ZLIB)
else()
  message(STATUS "ngpack: system zlib not found, fetching zlib 1.3.1")
  include(FetchContent)
  set(ZLIB_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
  set(SKIP_INSTALL_ALL ON CACHE BOOL "" FORCE)
  set(_ngpack_excl)
  if(CMAKE_VERSION VERSION_GREATER_EQUAL 3.28)
    set(_ngpack_excl EXCLUDE_FROM_ALL)
  endif()
  FetchContent_Declare(zlib
    URL      https://github.com/madler/zlib/releases/download/v1.3.1/zlib-1.3.1.tar.gz
    URL_HASH SHA256=9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23
    ${_ngpack_excl})
  FetchContent_MakeAvailable(zlib)
  set(NGPACK_ZLIB zlibstatic)
  set(NGPACK_ZLIB_INCLUDES ${zlib_SOURCE_DIR} ${zlib_BINARY_DIR})
endif()

# --- tool ------------------------------------------------------------------
add_executable(ngpack
  src/main.c
  src/container.c
  src/image.c
  src/util.c
  src/ngpack.h)
target_compile_definitions(ngpack PRIVATE NGPACK_VERSION="${PROJECT_VERSION}")
target_link_libraries(ngpack PRIVATE ${NGPACK_ZLIB})
if(NGPACK_ZLIB_INCLUDES)
  target_include_directories(ngpack PRIVATE ${NGPACK_ZLIB_INCLUDES})
endif()

if(MSVC)
  target_compile_options(ngpack PRIVATE /W4)
  target_compile_definitions(ngpack PRIVATE _CRT_SECURE_NO_WARNINGS)
else()
  target_compile_options(ngpack PRIVATE -Wall -Wextra -Wpedantic)
endif()

install(TARGETS ngpack RUNTIME DESTINATION bin)
