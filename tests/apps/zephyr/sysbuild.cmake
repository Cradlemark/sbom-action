# SPDX-License-Identifier: Apache-2.0
# A second image, like a network-core or bootloader image in a real product.
ExternalZephyrProject_Add(
  APPLICATION netcore
  SOURCE_DIR ${ZEPHYR_BASE}/samples/hello_world
)
