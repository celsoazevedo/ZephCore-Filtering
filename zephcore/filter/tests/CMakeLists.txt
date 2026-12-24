# SPDX-License-Identifier: MIT
# Packet filter host tests: one executable, filter_<area>, per test area.
# A test source unit/<area>_*.cpp belongs to <area>. Driven by run.py.
cmake_minimum_required(VERSION 3.20)
project(zephcore_filter_host_tests LANGUAGES C CXX)

option(FILTER_TEST_SANITIZERS "ASan + UBSan, aborting on the first diagnostic" OFF)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

get_filename_component(REPO "${CMAKE_CURRENT_LIST_DIR}/../../.." ABSOLUTE)
set(HERE "${CMAKE_CURRENT_LIST_DIR}")
set(ZC "${REPO}/zephcore")
set(FILTER "${ZC}/filter")
set(UPSTREAM_TESTS "${REPO}/tests")

# ---- Area table ---------------------------------------------------------------
# AREA_FILTER_<area>: production filter sources, relative to zephcore/filter/.
# An area is configured only if all of them exist and it has a test source.
#
# Firmware-only, never built here: FilterFile.cpp (Zephyr storage adapter) and
# RepeaterFilter.cpp (RepeaterMesh members). Do not add them to any area.
set(FILTER_AREAS support pattern deadpair core cli vectors mesh)
set(AREA_FILTER_support "")
set(AREA_FILTER_pattern FilterPattern.cpp third_party/tinyregex/TinyRegex.cpp)
set(AREA_FILTER_deadpair DeadPairs.cpp)
set(AREA_FILTER_core ${AREA_FILTER_pattern} FilterCodec.cpp AdvertLimiter.cpp DeadPairs.cpp SpamScorer.cpp
  PacketFilter.cpp)
set(AREA_FILTER_cli ${AREA_FILTER_core} FilterCli.cpp)
set(AREA_FILTER_vectors ${AREA_FILTER_cli})
set(AREA_FILTER_mesh ${AREA_FILTER_cli})
list(APPEND FILTER_AREAS spam)
set(AREA_FILTER_spam SpamScorer.cpp)

# AREA_ZEPHCORE_<area>: ZephCore sources beyond the common set, relative to zephcore/.
set(AREA_ZEPHCORE_mesh
  src/Mesh.cpp
  src/Dispatcher.cpp
  src/StaticPoolPacketManager.cpp
  src/Identity.cpp
  src/ContentionTracker.cpp
  lib/monocypher/monocypher.c
  lib/monocypher/monocypher-ed25519.c)
# ZephCore's own dead-pair filter, which DeadPairs is compared with. No firmware of ours links it.
set(AREA_ZEPHCORE_deadpair helpers/FwdFilter.cpp)
# Recorded sessions replay through the mesh core with differential/native_identity.h's Identity.
set(AREA_ZEPHCORE_vectors src/Mesh.cpp src/Dispatcher.cpp src/ContentionTracker.cpp lib/monocypher/monocypher.c)

# AREA_OPTIONAL_<area>: the area still builds while its filter sources are
# missing, with only the test files whose name matches this regex and
# FILTER_TEST_HAVE_FILTER=0. Its other test files are reported NOT-BUILT.
set(AREA_OPTIONAL_mesh "^mesh_smoke_")

# Linked into every area: upstream's test main, ZephCore's real Packet.cpp,
# Utils.cpp and SHA256.cpp over the host PSA layer (support/psa/crypto.h).
set(COMMON_SOURCES
  ${UPSTREAM_TESTS}/unit/main.cpp
  ${ZC}/src/Packet.cpp
  ${ZC}/src/Utils.cpp
  ${ZC}/helpers/compat/SHA256.cpp
  ${HERE}/support/host_crypto.cpp
  ${HERE}/support/host_psa.cpp)

# ---- Flags --------------------------------------------------------------------
if(WIN32 OR MSVC)
  message(FATAL_ERROR "Filter host tests run on Linux and macOS, with GCC or Clang")
endif()

add_compile_options(-Wall -Wextra -Wpedantic)
# Plain char is unsigned on every supported target (ARM, RISC-V, Xtensa). The
# vendored regex engine compares plain char, so the host must match the targets.
add_compile_options(-funsigned-char)

# Filter capacities, as Kconfig would set them (FilterConfig.h). Empty: the
# header's fallbacks, which are the firmware defaults (capacity.py).
set(FILTER_TEST_MAX_RULES "" CACHE STRING "CONFIG_ZEPHCORE_FILTER_MAX_RULES; empty for the default")
set(FILTER_TEST_MAX_CHANNELS "" CACHE STRING "CONFIG_ZEPHCORE_FILTER_MAX_CHANNELS; empty for the default")
set(FILTER_TEST_ADVERT_BUCKET_BYTES "" CACHE STRING "CONFIG_ZEPHCORE_FILTER_ADVERT_BUCKET_BYTES; empty for the default")
set(FILTER_TEST_DEADPAIR_SLOTS "" CACHE STRING "CONFIG_ZEPHCORE_FILTER_DEADPAIR_SLOTS; empty for the default")
set(FILTER_TEST_SPAM "" CACHE STRING "1 or 0, as CONFIG_ZEPHCORE_FILTER_SPAM=y or n; empty for the default")
set(FILTER_TEST_SMALL_CAPACITY "" CACHE STRING "The small preset of capacity.py, which run.py passes")
foreach(cap MAX_RULES MAX_CHANNELS ADVERT_BUCKET_BYTES DEADPAIR_SLOTS)
  if(NOT "${FILTER_TEST_${cap}}" STREQUAL "")
    add_compile_definitions(CONFIG_ZEPHCORE_FILTER_${cap}=${FILTER_TEST_${cap}})
  endif()
endforeach()
if("${FILTER_TEST_SPAM}" STREQUAL "0")
  # A Kconfig build whose CONFIG_ZEPHCORE_FILTER_SPAM is n leaves that symbol undefined.
  add_compile_definitions(CONFIG_ZEPHCORE_PACKET_FILTER=1)
endif()
if(NOT "${FILTER_TEST_SMALL_CAPACITY}" STREQUAL "")
  add_compile_definitions("FILTER_TEST_SMALL_CAPACITY=${FILTER_TEST_SMALL_CAPACITY}")
endif()

if(FILTER_TEST_SANITIZERS)
  add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=all
    -fno-omit-frame-pointer -O1 -g)
  add_link_options(-fsanitize=address,undefined)
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    # Non-PIE, as upstream's tests: avoids sanitizer address-space conflicts.
    add_compile_options(-fno-pie)
    add_link_options(-no-pie)
  endif()
endif()

# Our headers first: support/psa/crypto.h and support/zephyr/sys/{printk,reboot}.h
# have no production counterpart on the host. ZephCore and upstream test dirs are
# SYSTEM so warnings in upstream-ported headers do not trip -Werror below.
function(filter_test_includes target)
  target_include_directories(${target} PRIVATE
    ${HERE}/support
    ${FILTER})
  target_include_directories(${target} SYSTEM PRIVATE
    ${UPSTREAM_TESTS}/unit
    ${UPSTREAM_TESTS}/support
    ${ZC}
    ${ZC}/include
    ${ZC}/helpers
    ${ZC}/helpers/compat
    ${ZC}/lib/monocypher)
endfunction()

add_library(filter_host_common OBJECT ${COMMON_SOURCES})
filter_test_includes(filter_host_common)

# ---- Areas --------------------------------------------------------------------
file(GLOB TEST_SOURCES CONFIGURE_DEPENDS "${HERE}/unit/*.cpp")
# Re-run configure when a production source appears or disappears.
file(GLOB FILTER_TREE_SOURCES CONFIGURE_DEPENDS "${FILTER}/*.cpp" "${FILTER}/third_party/*/*.cpp")

function(json_array out)
  set(items "")
  foreach(item IN LISTS ARGN)
    list(APPEND items "\"${item}\"")
  endforeach()
  list(JOIN items ", " joined)
  set(${out} "[${joined}]" PARENT_SCOPE)
endfunction()

file(RELATIVE_PATH TESTS_REL "${REPO}" "${HERE}")
set(UNKNOWN_TESTS "")
foreach(area IN LISTS FILTER_AREAS)
  set(TESTS_${area} "")
endforeach()
foreach(src IN LISTS TEST_SOURCES)
  get_filename_component(name "${src}" NAME)
  set(area "")
  if(name MATCHES "^([a-z0-9]+)_")
    set(area "${CMAKE_MATCH_1}")
  endif()
  if(area AND area IN_LIST FILTER_AREAS)
    list(APPEND TESTS_${area} "${name}")
  else()
    message(WARNING "unit/${name}: no area '${area}' in the area table; not built")
    list(APPEND UNKNOWN_TESTS "${TESTS_REL}/unit/${name}")
  endif()
endforeach()

set(MANIFEST_AREAS "")
foreach(area IN LISTS FILTER_AREAS)
  set(missing "")
  foreach(src IN LISTS AREA_FILTER_${area})
    if(NOT EXISTS "${FILTER}/${src}")
      list(APPEND missing "zephcore/filter/${src}")
    endif()
  endforeach()

  set(tests ${TESTS_${area}})
  set(skipped "")
  set(with_filter 1)
  if(missing AND DEFINED AREA_OPTIONAL_${area})
    set(with_filter 0)
    set(kept "")
    foreach(name IN LISTS tests)
      if(name MATCHES "${AREA_OPTIONAL_${area}}")
        list(APPEND kept "${name}")
      else()
        list(APPEND skipped "${name}")
      endif()
    endforeach()
    set(tests ${kept})
  endif()

  if(missing AND with_filter)
    set(status "not-built")
    list(JOIN missing ", " missing_text)
    message(STATUS "Area ${area}: NOT BUILT, missing ${missing_text}")
  elseif(NOT tests)
    set(status "no-tests")
    message(STATUS "Area ${area}: no test sources, not built")
  else()
    set(status "built")
    set(target filter_${area})
    set(test_paths "")
    foreach(name IN LISTS tests)
      list(APPEND test_paths "${HERE}/unit/${name}")
    endforeach()
    set(prod "")
    if(with_filter)
      foreach(src IN LISTS AREA_FILTER_${area})
        list(APPEND prod "${FILTER}/${src}")
      endforeach()
    endif()
    set(zc "")
    foreach(src IN LISTS AREA_ZEPHCORE_${area})
      list(APPEND zc "${ZC}/${src}")
    endforeach()
    add_executable(${target} ${test_paths} ${prod} ${zc})
    target_link_libraries(${target} PRIVATE filter_host_common)
    filter_test_includes(${target})
    target_compile_definitions(${target} PRIVATE FILTER_TEST_HAVE_FILTER=${with_filter})
    # Production filter code must build warning-free.
    if(prod)
      set_source_files_properties(${prod} PROPERTIES COMPILE_OPTIONS -Werror)
    endif()
    if(with_filter)
      message(STATUS "Area ${area}: ${target}")
    else()
      message(STATUS "Area ${area}: ${target} without filter sources (${AREA_OPTIONAL_${area}} tests only)")
    endif()
  endif()

  set(test_rel "")
  foreach(name IN LISTS tests)
    list(APPEND test_rel "${TESTS_REL}/unit/${name}")
  endforeach()
  set(skipped_rel "")
  foreach(name IN LISTS skipped)
    list(APPEND skipped_rel "${TESTS_REL}/unit/${name}")
  endforeach()
  json_array(j_missing ${missing})
  json_array(j_tests ${test_rel})
  json_array(j_skipped ${skipped_rel})
  if(with_filter)
    set(j_with "true")
  else()
    set(j_with "false")
  endif()
  list(APPEND MANIFEST_AREAS
    "    \"${area}\": {\"status\": \"${status}\", \"executable\": \"${CMAKE_BINARY_DIR}/filter_${area}${CMAKE_EXECUTABLE_SUFFIX}\", \"with_filter\": ${j_with}, \"missing\": ${j_missing}, \"tests\": ${j_tests}, \"skipped_tests\": ${j_skipped}}")
endforeach()

# Read by run.py: which areas exist, which were configured, and why not.
list(JOIN MANIFEST_AREAS ",\n" manifest_body)
json_array(j_unknown ${UNKNOWN_TESTS})
if(FILTER_TEST_SANITIZERS)
  set(j_san "true")
else()
  set(j_san "false")
endif()
file(WRITE "${CMAKE_BINARY_DIR}/filter_areas.json"
  "{\n  \"schema_version\": 1,\n  \"sanitizers\": ${j_san},\n  \"unknown_tests\": ${j_unknown},\n  \"areas\": {\n${manifest_body}\n  }\n}\n")
