#!/usr/bin/env python3
"""Tests for release_downloads.py. Run: python3 zephcore/filter/tools/test_release_downloads.py"""
import contextlib
import importlib.util
import io
import os
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
if importlib.util.find_spec("yaml") is None:
    sys.modules["yaml"] = types.ModuleType("yaml")  # board_manifest imports it; no manifest is read here
import release_downloads as rd  # noqa: E402
from board_manifest import Board  # noqa: E402

REPEATER = {"roles": ["companion", "repeater"]}


def board(name, platform, target, release=REPEATER, catalog=None):
    data = {"target": target, "release": release}
    if catalog:
        data["catalog"] = catalog
    return Board(name, platform, f"{name}.yml", data)


BOARDS = [
    board("heltec_t114", "nrf52", "heltec_t114",
          {"roles": ["repeater"], "variants": [{"id": "noscreen", "conf": "x.conf", "subtitle": "No screen"}]},
          {"device": "Heltec T114"}),
    board("nameless_board", "nrf52", "nameless_board"),
    board("heltec_wifi_lora32_v4", "esp32", "heltec_wifi_lora32_v4/esp32s3/procpu",
          catalog={"device": "Heltec v4"}),
    board("heltec_wifi_lora32_v4_r8", "esp32", "heltec_wifi_lora32_v4_r8/esp32s3/procpu",
          catalog={"device": "Heltec v4", "subtitle": "R8"}),
    board("ttgo_tbeam", "esp32", "ttgo_tbeam/esp32/procpu", catalog={"device": "LilyGo T-Beam"}),
    board("xiao_nrf54l15", "nrf54l", "xiao_nrf54l15/nrf54l15/cpuapp", catalog={"device": "Xiao nRF54L15"}),
    board("lora_e5_mini", "stm32wl", "lora_e5_mini", catalog={"device": "LoRa-E5 mini"}),
    board("femtofox", "linux", "native_sim", catalog={"device": "Femtofox"}),
    board("companion_only", "nrf52", "companion_only", {"roles": ["companion"]}, {"device": "Other"}),
    board("unpublished", "nrf52", "unpublished", None),
]

ASSETS = [
    "heltec_t114-repeater-ca5b4de.uf2", "heltec_t114-repeater-ca5b4de.zip",
    "heltec_t114-repeater-noscreen-ca5b4de.uf2", "heltec_t114-repeater-noscreen-ca5b4de.zip",
    "nameless_board-repeater-ca5b4de.uf2", "nameless_board-repeater-ca5b4de.zip",
    "heltec_wifi_lora32_v4-esp32s3-procpu-repeater-ca5b4de-merged.bin",
    "heltec_wifi_lora32_v4-esp32s3-procpu-repeater-ca5b4de-update.bin",
    "heltec_wifi_lora32_v4_r8-esp32s3-procpu-repeater-ca5b4de-merged.bin",
    "heltec_wifi_lora32_v4_r8-esp32s3-procpu-repeater-ca5b4de-update.bin",
    "ttgo_tbeam-esp32-procpu-repeater-ca5b4de-merged.bin", "ttgo_tbeam-esp32-procpu-repeater-ca5b4de.bin",
    "xiao_nrf54l15-nrf54l15-cpuapp-repeater-ca5b4de.hex",
    "lora_e5_mini-repeater-ca5b4de.hex",
    "zephcore_linux_femtofox-repeater-ca5b4de",
    "companion_only-companion-ca5b4de.uf2", "SoftDevice_v7_formatter.zip", "meshtracker_x1.jpg",
]

ROWS = [
    ("Femtofox", "zephcore_linux_femtofox-repeater-ca5b4de", None),
    ("Heltec T114", "heltec_t114-repeater-ca5b4de.uf2", "heltec_t114-repeater-ca5b4de.zip"),
    ("Heltec T114 (No screen)", "heltec_t114-repeater-noscreen-ca5b4de.uf2",
     "heltec_t114-repeater-noscreen-ca5b4de.zip"),
    ("Heltec v4", "heltec_wifi_lora32_v4-esp32s3-procpu-repeater-ca5b4de-merged.bin",
     "heltec_wifi_lora32_v4-esp32s3-procpu-repeater-ca5b4de-update.bin"),
    ("Heltec v4 (R8)", "heltec_wifi_lora32_v4_r8-esp32s3-procpu-repeater-ca5b4de-merged.bin",
     "heltec_wifi_lora32_v4_r8-esp32s3-procpu-repeater-ca5b4de-update.bin"),
    ("LilyGo T-Beam", "ttgo_tbeam-esp32-procpu-repeater-ca5b4de-merged.bin", None),
    ("LoRa-E5 mini", "lora_e5_mini-repeater-ca5b4de.hex", None),
    ("nameless board", "nameless_board-repeater-ca5b4de.uf2", "nameless_board-repeater-ca5b4de.zip"),
    ("Xiao nRF54L15", "xiao_nrf54l15-nrf54l15-cpuapp-repeater-ca5b4de.hex", None),
]


def rows(boards, assets):
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        return rd.rows(boards, assets), err.getvalue()


class ReleaseDownloadsTest(unittest.TestCase):
    def test_rows(self):
        got, err = rows(BOARDS, ASSETS)
        self.assertEqual(got, ROWS)
        self.assertIn("nameless_board has no catalog.device", err)

    def test_missing_install_file(self):
        assets = [a for a in ASSETS if a != "lora_e5_mini-repeater-ca5b4de.hex"]
        with self.assertRaisesRegex(SystemExit, r"lora_e5_mini: no file to install"):
            rows(BOARDS, assets)

    def test_file_without_build(self):
        with self.assertRaisesRegex(SystemExit, r"rak4631-repeater-ca5b4de\.uf2: belongs to no repeater build"):
            rows(BOARDS, ASSETS + ["rak4631-repeater-ca5b4de.uf2"])

    def test_same_name_twice(self):
        twin = board("heltec_wifi_lora32_v4_r8", "esp32", "heltec_wifi_lora32_v4_r8/esp32s3/procpu",
                     catalog={"device": "Heltec v4"})
        boards = [twin if b.name == twin.name else b for b in BOARDS]
        with self.assertRaisesRegex(SystemExit, r"Heltec v4: more than one row has this name"):
            rows(boards, ASSETS)

    def test_body(self):
        table = rd.table([ROWS[0], ROWS[1]], "1.0-f1", "owner/repo")
        url = "https://github.com/owner/repo/releases/download/1.0-f1/"
        self.assertEqual(table.splitlines(), [
            "| Device | Install | Update |",
            "|---|---|---|",
            f"| Femtofox | [{ROWS[0][1]}]({url}{ROWS[0][1]}) |  |",
            f"| Heltec T114 | [{ROWS[1][1]}]({url}{ROWS[1][1]}) | [{ROWS[1][2]}]({url}{ROWS[1][2]}) |",
        ])
        self.assertEqual(rd.body("a\n<!-- downloads -->\nb\n", "T"), "a\nT\nb\n")
        with self.assertRaisesRegex(SystemExit, "found 0"):
            rd.body("no marker\n", "T")


if __name__ == "__main__":
    unittest.main()
