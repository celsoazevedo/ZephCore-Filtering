# SPDX-License-Identifier: MIT
# Repeater packet filter, added from zephcore/CMakeLists.txt. Nothing under tests/ is firmware.

if(CONFIG_ZEPHCORE_PACKET_FILTER)
  target_sources(app PRIVATE
    AdvertLimiter.cpp
    DeadPairs.cpp
    FilterCli.cpp
    FilterCodec.cpp
    FilterFile.cpp
    FilterPattern.cpp
    PacketFilter.cpp
    RepeaterFilter.cpp
    third_party/tinyregex/TinyRegex.cpp
  )
  target_sources_ifdef(CONFIG_ZEPHCORE_FILTER_SPAM app PRIVATE SpamScorer.cpp)
endif()
