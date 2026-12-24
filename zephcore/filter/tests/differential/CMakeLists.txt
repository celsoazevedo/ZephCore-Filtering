# SPDX-License-Identifier: MIT
# Native driver: ZephCore's packet filter on ZephCore's mesh core behind the oracle's line protocol
# (../oracle/PROTOCOL.md). build.py configures and builds it.
cmake_minimum_required(VERSION 3.20)
project(filter_native C CXX)

option(FILTER_NATIVE_SANITIZE "Build with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
set(FILTER_NATIVE_CAPACITY "" CACHE STRING
  "RULES,CHANNELS,BUCKET,PAIRS,SPAM as Kconfig sets them (CONFIG_ZEPHCORE_FILTER_*); empty for FilterConfig.h's defaults")

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# The filter tree is the one holding this directory; ZephCore comes from FILTER_NATIVE_REPO, so a copy of
# zephcore/filter elsewhere (a mutation test) builds against the real mesh core.
get_filename_component(FILTER "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)
get_filename_component(DEFAULT_REPO "${FILTER}/../.." ABSOLUTE)
set(FILTER_NATIVE_REPO "${DEFAULT_REPO}" CACHE PATH "ZephCore repository whose mesh core is linked")
set(REPO "${FILTER_NATIVE_REPO}")
set(HERE "${CMAKE_CURRENT_LIST_DIR}")
set(ZC "${REPO}/zephcore")
set(TESTS "${FILTER}/tests")
set(UPSTREAM_TESTS "${REPO}/tests")

# The reference commit this port claims parity with; reported by `version`.
file(READ "${TESTS}/oracle/PIN" NATIVE_PIN)
string(STRIP "${NATIVE_PIN}" NATIVE_PIN)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${TESTS}/oracle/PIN")

set(FILTER_SOURCES
  ${FILTER}/FilterPattern.cpp
  ${FILTER}/third_party/tinyregex/TinyRegex.cpp
  ${FILTER}/FilterCodec.cpp
  ${FILTER}/AdvertLimiter.cpp
  ${FILTER}/DeadPairs.cpp
  ${FILTER}/SpamScorer.cpp
  ${FILTER}/PacketFilter.cpp
  ${FILTER}/FilterCli.cpp)

# The mesh core's receive path, the real RegionMap, and the host crypto under Utils.cpp (as the test areas).
set(ZEPHCORE_SOURCES
  ${ZC}/src/Packet.cpp
  ${ZC}/src/Utils.cpp
  ${ZC}/src/Mesh.cpp
  ${ZC}/src/Dispatcher.cpp
  ${ZC}/src/ContentionTracker.cpp
  ${ZC}/helpers/compat/SHA256.cpp
  ${ZC}/helpers/RegionMap.cpp
  ${ZC}/helpers/TransportKeyStore.cpp
  ${ZC}/lib/monocypher/monocypher.c
  ${TESTS}/support/host_crypto.cpp
  ${TESTS}/support/host_psa.cpp)

add_executable(filter_native native_main.cpp host/host_fs.cpp ${FILTER_SOURCES} ${ZEPHCORE_SOURCES})

# support/ first (psa/crypto.h, zephyr/sys/printk.h, filter_mesh.h), then host/ (zephyr/fs/fs.h); ZephCore and
# upstream test directories are SYSTEM so their headers' warnings stay out of the output.
target_include_directories(filter_native PRIVATE ${TESTS}/support ${FILTER} ${HERE}/host)
target_include_directories(filter_native SYSTEM PRIVATE
  ${UPSTREAM_TESTS}/support
  ${ZC}
  ${ZC}/include
  ${ZC}/helpers
  ${ZC}/helpers/compat
  ${ZC}/lib/monocypher)
target_compile_definitions(filter_native PRIVATE NATIVE_DRIVER_PIN="${NATIVE_PIN}")
if(FILTER_NATIVE_CAPACITY)
  string(REPLACE "," ";" caps "${FILTER_NATIVE_CAPACITY}")
  list(LENGTH caps ncaps)
  if(NOT ncaps EQUAL 5)
    message(FATAL_ERROR "FILTER_NATIVE_CAPACITY must be RULES,CHANNELS,BUCKET,PAIRS,SPAM")
  endif()
  list(GET caps 0 cap_rules)
  list(GET caps 1 cap_chans)
  list(GET caps 2 cap_bucket)
  list(GET caps 3 cap_pairs)
  list(GET caps 4 cap_spam)
  target_compile_definitions(filter_native PRIVATE CONFIG_ZEPHCORE_PACKET_FILTER=1
    CONFIG_ZEPHCORE_FILTER_MAX_RULES=${cap_rules} CONFIG_ZEPHCORE_FILTER_MAX_CHANNELS=${cap_chans}
    CONFIG_ZEPHCORE_FILTER_ADVERT_BUCKET_BYTES=${cap_bucket} CONFIG_ZEPHCORE_FILTER_DEADPAIR_SLOTS=${cap_pairs})
  if(cap_spam)
    target_compile_definitions(filter_native PRIVATE CONFIG_ZEPHCORE_FILTER_SPAM=1)
  endif()
endif()
# Plain char is unsigned on every target; the oracle is built the same way.
target_compile_options(filter_native PRIVATE -funsigned-char -Wall -Wextra)
set_source_files_properties(${FILTER_SOURCES} PROPERTIES COMPILE_OPTIONS "-Wpedantic;-Werror")
set_source_files_properties(${ZEPHCORE_SOURCES} PROPERTIES COMPILE_OPTIONS "-w")

if(FILTER_NATIVE_SANITIZE)
  target_compile_options(filter_native PRIVATE -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer)
  target_link_options(filter_native PRIVATE -fsanitize=address,undefined)
else()
  target_compile_options(filter_native PRIVATE -O2)
endif()
