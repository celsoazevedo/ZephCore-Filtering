# SPDX-License-Identifier: MIT
# Packet filter fuzz targets: fuzz_<name> per harness. See README.md.
cmake_minimum_required(VERSION 3.20)
project(zephcore_filter_fuzz C CXX)

option(FUZZ_LIBFUZZER "Link libFuzzer (clang); otherwise replay_main.cpp, which runs the files given" ON)
option(FUZZ_SANITIZE "ASan + UBSan, aborting on the first diagnostic" ON)
option(FUZZ_COVERAGE "LLVM source-based coverage (clang)" OFF)
set(FUZZ_CAPACITY "" CACHE STRING "RULES,CHANNELS,BUCKET,PAIRS,SPAM as Kconfig sets them (../capacity.py); empty for the defaults")
set(FUZZ_REFERENCE_SRC "" CACHE PATH
  "Reference checkout at tests/oracle/PIN; adds the PatternMatch differential to fuzz_pattern")

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

get_filename_component(REPO "${CMAKE_CURRENT_LIST_DIR}/../../../.." ABSOLUTE)
set(HERE "${CMAKE_CURRENT_LIST_DIR}")
set(ZC "${REPO}/zephcore")
set(FILTER "${ZC}/filter")
set(TESTS "${FILTER}/tests")

add_compile_options(-funsigned-char -g)
if(FUZZ_CAPACITY)
  string(REPLACE "," ";" caps "${FUZZ_CAPACITY}")
  list(LENGTH caps ncaps)
  if(NOT ncaps EQUAL 5)
    message(FATAL_ERROR "FUZZ_CAPACITY must be RULES,CHANNELS,BUCKET,PAIRS,SPAM")
  endif()
  list(GET caps 0 cap_rules)
  list(GET caps 1 cap_chans)
  list(GET caps 2 cap_bucket)
  list(GET caps 3 cap_pairs)
  list(GET caps 4 cap_spam)
  add_compile_definitions(CONFIG_ZEPHCORE_PACKET_FILTER=1
    CONFIG_ZEPHCORE_FILTER_MAX_RULES=${cap_rules} CONFIG_ZEPHCORE_FILTER_MAX_CHANNELS=${cap_chans}
    CONFIG_ZEPHCORE_FILTER_ADVERT_BUCKET_BYTES=${cap_bucket} CONFIG_ZEPHCORE_FILTER_DEADPAIR_SLOTS=${cap_pairs})
  if(cap_spam)
    add_compile_definitions(CONFIG_ZEPHCORE_FILTER_SPAM=1)
  endif()
endif()

set(engine "")
if(FUZZ_LIBFUZZER)
  set(engine "fuzzer")
endif()
if(FUZZ_SANITIZE)
  list(APPEND engine address undefined)
  add_compile_options(-O1 -fno-omit-frame-pointer -fno-sanitize-recover=all)
endif()
if(engine)
  list(JOIN engine "," engine)
  add_compile_options(-fsanitize=${engine})
  add_link_options(-fsanitize=${engine})
endif()
if(FUZZ_COVERAGE)
  add_compile_options(-fprofile-instr-generate -fcoverage-mapping)
  add_link_options(-fprofile-instr-generate)
endif()

set(FILTER_SOURCES
  ${FILTER}/FilterPattern.cpp
  ${FILTER}/third_party/tinyregex/TinyRegex.cpp
  ${FILTER}/FilterCodec.cpp
  ${FILTER}/AdvertLimiter.cpp
  ${FILTER}/DeadPairs.cpp
  ${FILTER}/SpamScorer.cpp
  ${FILTER}/PacketFilter.cpp
  ${FILTER}/FilterCli.cpp)
set(COMMON_SOURCES
  ${ZC}/src/Packet.cpp
  ${ZC}/src/Utils.cpp
  ${ZC}/helpers/compat/SHA256.cpp
  ${TESTS}/support/host_crypto.cpp
  ${TESTS}/support/host_psa.cpp)
# The mesh core's receive path; native_identity.h stands in for Identity.cpp (every signature verifies).
set(MESH_SOURCES
  ${ZC}/src/Mesh.cpp
  ${ZC}/src/Dispatcher.cpp
  ${ZC}/src/ContentionTracker.cpp
  ${ZC}/lib/monocypher/monocypher.c)

set(main "")
if(NOT FUZZ_LIBFUZZER)
  set(main ${HERE}/replay_main.cpp)
endif()

add_library(fuzz_base OBJECT ${FILTER_SOURCES} ${COMMON_SOURCES})
function(fuzz_includes target)
  target_include_directories(${target} PRIVATE ${TESTS}/support ${FILTER} ${HERE})
  target_include_directories(${target} SYSTEM PRIVATE
    ${REPO}/tests/support ${ZC} ${ZC}/include ${ZC}/helpers ${ZC}/helpers/compat ${ZC}/lib/monocypher)
endfunction()
fuzz_includes(fuzz_base)

foreach(name cli load packet pattern mesh)
  set(extra "")
  if(name STREQUAL "mesh")
    set(extra ${MESH_SOURCES})
  endif()
  add_executable(fuzz_${name} ${HERE}/fuzz_${name}.cpp ${main} ${extra})
  target_link_libraries(fuzz_${name} PRIVATE fuzz_base)
  fuzz_includes(fuzz_${name})
  set_source_files_properties(${HERE}/fuzz_${name}.cpp PROPERTIES COMPILE_OPTIONS "-Wall;-Wextra")
endforeach()

if(FUZZ_REFERENCE_SRC)
  set(ref "${FUZZ_REFERENCE_SRC}/examples/simple_repeater")
  if(NOT EXISTS "${ref}/PatternMatch.cpp")
    message(FATAL_ERROR "FUZZ_REFERENCE_SRC: no examples/simple_repeater/PatternMatch.cpp")
  endif()
  # The reference's pattern layer under other names, over the vendored TinyRegex (identical to its copy).
  add_library(fuzz_ref_pattern OBJECT ${ref}/PatternMatch.cpp)
  target_include_directories(fuzz_ref_pattern PRIVATE ${ref})
  target_compile_definitions(fuzz_ref_pattern PRIVATE patternValid=ref_patternValid
    patternMatches=ref_patternMatches)
  target_sources(fuzz_pattern PRIVATE $<TARGET_OBJECTS:fuzz_ref_pattern>)
  target_compile_definitions(fuzz_pattern PRIVATE FUZZ_HAVE_REFERENCE=1)
endif()
