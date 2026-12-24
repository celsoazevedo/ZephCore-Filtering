# SPDX-License-Identifier: MIT
# Filter oracle: the reference repeater filter (jhuebert/MeshCore, commit in
# PIN) built unmodified for the host, behind the line protocol in PROTOCOL.md.
#
#   cmake -S . -B <build> -DFILTER_ORACLE_SRC=<reference checkout>
#
# build.py does the fetch, configure and build in one step.

cmake_minimum_required(VERSION 3.16)
project(filter_oracle CXX)

set(FILTER_ORACLE_SRC "" CACHE PATH "Checkout of the reference at the commit in PIN")
option(FILTER_ORACLE_SANITIZE "Build with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
set(FILTER_ORACLE_CAPACITY "" CACHE STRING
  "RULES,CHANNELS,BUCKET,PAIRS for the reference's PacketFilterConfig.h; empty for its defaults (32,32,512,128)")

if(NOT FILTER_ORACLE_SRC)
  message(FATAL_ERROR "set FILTER_ORACLE_SRC to the reference checkout (see fetch.py)")
endif()
get_filename_component(REF "${FILTER_ORACLE_SRC}" ABSOLUTE)

file(READ "${CMAKE_CURRENT_SOURCE_DIR}/PIN" ORACLE_PIN)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS PIN)
string(STRIP "${ORACLE_PIN}" ORACLE_PIN)
string(LENGTH "${ORACLE_PIN}" PIN_LEN)
if(NOT PIN_LEN EQUAL 40 OR NOT ORACLE_PIN MATCHES "^[0-9a-f]+$")
  message(FATAL_ERROR "PIN does not hold a 40-hex commit")
endif()

find_package(Git REQUIRED)
execute_process(COMMAND "${GIT_EXECUTABLE}" -C "${REF}" rev-parse HEAD
  OUTPUT_VARIABLE REF_HEAD OUTPUT_STRIP_TRAILING_WHITESPACE RESULT_VARIABLE REF_RC)
if(NOT REF_RC EQUAL 0 OR NOT REF_HEAD STREQUAL ORACLE_PIN)
  message(FATAL_ERROR "${REF} is at '${REF_HEAD}', PIN wants ${ORACLE_PIN}")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# The sources [env:native_packet_filter] in the reference's platformio.ini
# builds, plus the mesh core's receive path (Mesh.cpp, Dispatcher.cpp).
set(REF_SOURCES
  ${REF}/src/Utils.cpp
  ${REF}/src/Packet.cpp
  ${REF}/src/Mesh.cpp
  ${REF}/src/Dispatcher.cpp
  ${REF}/src/helpers/TxtDataHelpers.cpp
  ${REF}/examples/simple_repeater/PacketFilter.cpp
  ${REF}/examples/simple_repeater/PatternMatch.cpp
  ${REF}/examples/simple_repeater/TinyRegex.cpp
  ${REF}/examples/simple_repeater/AdvertRateLimiter.cpp
  ${REF}/examples/simple_repeater/CliUtil.cpp
  ${REF}/examples/simple_repeater/DeadPairFilter.cpp
  ${REF}/examples/simple_repeater/SpamScorer.cpp
  ${REF}/test/test_packet_filter/NativeTestStubs.cpp
)

add_executable(filter_oracle
  oracle_main.cpp
  shim/RegionMapShim.cpp
  shim/IdentityShim.cpp
  ${REF_SOURCES}
)

# The reference's directories are SYSTEM so its headers' warnings stay out
# of our output; that also puts our real crypto (shim/) ahead of the fake
# test/mocks/SHA256.h and AES.h. src/ precedes test/mocks as in platformio.ini.
target_include_directories(filter_oracle PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/shim)
target_include_directories(filter_oracle SYSTEM PRIVATE
  ${REF}/src
  ${REF}/test/mocks
  ${REF}/examples/simple_repeater
  ${REF}/test/test_packet_filter
)
target_compile_options(filter_oracle PRIVATE -include NativeShim.h)
target_compile_definitions(filter_oracle PRIVATE ORACLE_PIN="${ORACLE_PIN}")
# Plain char is unsigned on the reference's targets too; see ../CMakeLists.txt.
target_compile_options(filter_oracle PRIVATE -funsigned-char)

# Capacities as the reference's build flags set them (-DFILTER_MAX_RULES=... in platformio.ini).
if(FILTER_ORACLE_CAPACITY)
  string(REPLACE "," ";" caps "${FILTER_ORACLE_CAPACITY}")
  list(LENGTH caps ncaps)
  if(NOT ncaps EQUAL 4)
    message(FATAL_ERROR "FILTER_ORACLE_CAPACITY must be RULES,CHANNELS,BUCKET,PAIRS")
  endif()
  list(GET caps 0 cap_rules)
  list(GET caps 1 cap_chans)
  list(GET caps 2 cap_bucket)
  list(GET caps 3 cap_pairs)
  target_compile_definitions(filter_oracle PRIVATE FILTER_MAX_RULES=${cap_rules}
    FILTER_MAX_CHANNELS=${cap_chans} FILTER_ADVERT_BUCKET_BYTES=${cap_bucket} DEADPAIR_SLOTS=${cap_pairs})
endif()

# Reference code is compiled as it is; its warnings are not ours to fix.
set_source_files_properties(${REF_SOURCES} PROPERTIES COMPILE_OPTIONS "-w")
set_source_files_properties(oracle_main.cpp shim/RegionMapShim.cpp shim/IdentityShim.cpp
  PROPERTIES COMPILE_OPTIONS "-Wall;-Wextra")

if(FILTER_ORACLE_SANITIZE)
  target_compile_options(filter_oracle PRIVATE -g -O1 -fsanitize=address,undefined
    -fno-omit-frame-pointer)
  target_link_options(filter_oracle PRIVATE -fsanitize=address,undefined)
endif()
