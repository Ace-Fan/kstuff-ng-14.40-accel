#!/usr/bin/env python3
"""Unit tests for scripts/analyze_kstuff_log.py."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import analyze_kstuff_log  # noqa: E402


class LogDiagnosticsTests(unittest.TestCase):
    def test_splits_multi_boot_sessions_and_detects_preworker_stall(self) -> None:
        sample = [
            "100.000 kstuff-ng: args ok rwpair=3/4 kpipe=ffff1111",
            "100.100 kstuff-ng: DIAG fwver=0x1442; entering CFI/int3-hook setup",
            "105.000 kstuff-ng: DIAG P3 relay start (deny=0 noxo=1 writer=0 klog=0)",
            "105.010 kstuff-ng: fpkg: alias-1423 race writable test L2[0x1C8] -> 0x78000751",
            "115.010 kstuff-ng: fpkg: alias-1423 writable alias verified, race R-X L2[0x1C9]",
            "120.000 kstuff-ng: fpkg: alias-1423 invoke worker via 79200c00/28",
            "121.000 kstuff-ng: fpkg: alias-1423 worker nonce=abcd marker=0xc0de0001 status=0 index=74 verified=74 publications=4",
            "121.001 kstuff-ng: fpkg: FPKG patch installed successfully.",
            "121.002 kstuff-ng: DIAG INSTALL result=0 total_ms=20500",
            "10.000 kstuff-ng: args ok rwpair=3/4 kpipe=ffff2222",
            "10.100 kstuff-ng: DIAG fwver=0x1442; entering CFI/int3-hook setup",
            "11.000 kstuff-ng: fpkg-resume: manager: validation begin",
            "19.000 kstuff-ng: fpkg: alias-1423 race writable test L2[0x1C8] -> 0x78000751",
            "29.500 kstuff-ng: fpkg: alias-1423 writable alias verified, race R-X L2[0x1C9]",
            "45.000 kstuff-ng: DIAG P3 writer hb stage=p2 for_ms=34000 iter=2 klog_busy_ms=0",
        ]
        sessions = analyze_kstuff_log.split_sessions(sample)
        self.assertEqual(len(sessions), 2)

        s1 = analyze_kstuff_log.analyze_session(1, sessions[0])
        self.assertEqual(s1.firmware, "1442")
        self.assertTrue(s1.install_succeeded)
        self.assertEqual(s1.install_total_ms, 20500)
        self.assertEqual(s1.findings, [])

        s2 = analyze_kstuff_log.analyze_session(2, sessions[1])
        self.assertFalse(s2.install_succeeded)
        codes = {f["code"] for f in s2.findings}
        self.assertIn("install_stalled_before_worker", codes)

    def test_detects_resumed_install_stall_and_watchdog_underflow(self) -> None:
        sample = [
            "10.0 kstuff-ng: args ok rwpair=3/4 kpipe=ffff4444",
            "10.1 kstuff-ng: DIAG fwver=0x1442; entering CFI/int3-hook setup",
            "11.0 kstuff-ng: fpkg-resume: manager: validation begin",
            "20.0 kstuff-ng: fpkg: FPKG patch installed successfully.",
            "30.0 kstuff-ng: DIAG P3 watch stuck=2 td=0x1 site=3 age_ms=11555112942951 strands=0",
            "40.0 kstuff-ng: fpkg-resume: manager: validation begin",
            "48.0 kstuff-ng: fpkg: alias-1423 race writable test L2[0x1C8] -> 0x78000751",
        ]
        report = analyze_kstuff_log.analyze_session(1, sample)
        codes = {f["code"] for f in report.findings}
        self.assertIn("resume_install_stalled_before_worker", codes)
        self.assertIn("p3_watchdog_tsc_underflow", codes)

    def test_detects_known_issue_signatures(self) -> None:
        sample = [
            "1.0 kstuff-ng: args ok rwpair=3/4 kpipe=ffff3333",
            "1.1 kstuff-ng: DIAG fwver=0x1423; entering CFI/int3-hook setup",
            "2.0 kstuff-k: #10 P3 verify xo id=2 n=65535 v=0x101",
            "3.0 sceRifManagerStoreRif() ret = 80870003",
            "4.0 sceRifManagerEntitlementStat() ret = 80e90004",
            "5.0 [0]verify_ppr_sblock_100() line=1154 verify error=0x800f0a02->EICV!",
            "5.1 _pfsMountData(407) ***ERR*** nmount() failed. /mnt/sandbox/pfsmnt/PPSA01547-app0-nest 0x80020060 error_code=0x00000060",
            "6.0 ERROR: pltAuthSmVeriR1C2GenR2(360) retVal -35",
            "7.0 ERROR: sceSblPfsClearKey(531) ret -2",
            "8.0 # fault address: 0000000000000070",
            "8.1 # rip offset: eboot+0x2127156 (lbf +0x21270d6, lbt +0x212712c)",
        ]
        report = analyze_kstuff_log.analyze_session(1, sample)
        codes = {f["code"] for f in report.findings}
        self.assertEqual(
            codes,
            {
                "p3_xo_unlisted",
                "rif_store_failed",
                "entitlement_stat_failed",
                "pfs_verify_eicv",
                "pfs_nmount_failed",
                "pltauth_resume_error",
                "clear_key_failed",
                "user_sigsegv",
            },
        )

    def test_cli_json_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "sample.log"
            log_path.write_text(
                "1.0 kstuff-ng: args ok rwpair=3/4 kpipe=ffff1111\n"
                "1.1 kstuff-ng: DIAG fwver=0x1420; entering CFI/int3-hook setup\n"
                "2.0 kstuff-ng: fpkg: FPKG patch installed successfully.\n",
                encoding="utf-8",
            )
            proc = subprocess.run(
                [sys.executable, str(REPO_ROOT / "scripts/analyze_kstuff_log.py"), "--json", str(log_path)],
                capture_output=True,
                text=True,
                check=True,
            )
            parsed = json.loads(proc.stdout)
            self.assertEqual(len(parsed), 1)
            self.assertEqual(parsed[0]["sessions"][0]["firmware"], "1420")
            self.assertTrue(parsed[0]["sessions"][0]["install_succeeded"])


if __name__ == "__main__":
    unittest.main()
