# SPDX-License-Identifier: MIT
if(CONFIG_LORA_INJECT)
  zephyr_library()
  zephyr_library_sources(lora_inject.c)
endif()
