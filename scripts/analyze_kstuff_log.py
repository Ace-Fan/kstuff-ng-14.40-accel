#!/usr/bin/env python3
"""Summarize and triage klog / kstuff_p3.log captures for kstuff-ng 14.xx.

Splits multi-boot appended logs into sessions, extracts firmware/build
metadata, tracks the alias-L2 FPKG install and rest-mode timelines, and flags
known issue signatures to speed up triage for maintainers and testers.

Usage:
    analyze_kstuff_log.py [--json] LOG_FILE [LOG_FILE...]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

_RE_LEADING_TS = re.compile(r"^\s*(\d+(?:\.\d+)?)\s+")
_RE_FWVER = re.compile(r"DIAG fwver=0x([0-9a-fA-F]+)")
_RE_RESIDENT_PROBE = re.compile(
    r"fpkg-resume:\s+resident probe enter fw=([0-9a-fA-F]+).*?resident probe return=0x([0-9a-fA-F]+)"
)
_RE_PROBE_FW = re.compile(r"fpkg-resume:\s+resident probe enter fw=([0-9a-fA-F]+)")
_RE_PROBE_RET = re.compile(r"fpkg-resume:\s+resident probe return=0x([0-9a-fA-F]+)")
_RE_P3_START = re.compile(
    r"DIAG P3 relay start \(deny=(\d+)\s+noxo=(\d+)(?:\s+file=(\d+))?\s+writer=(-?\d+)\s+klog=(-?\d+)\)"
)
_RE_P3_ALIVE = re.compile(
    r"DIAG P3 alive .*?klog_drop=(\d+)\s+file_out=(\d+)\s+file_drop=(\d+)"
)
_RE_P3_FSYNC_SLOW = re.compile(r"DIAG P3 fsync slow ms=(\d+)\s+bytes=(\d+)")
_RE_P3_LOCK = re.compile(r"DIAG P3 lock .*?heals=(\d+)\s+rearms=(\d+)")
_RE_P3_FSELF = re.compile(
    r"DIAG P3 fself hdr=(\d+)\s+auth=(\d+)\s+seg=(\d+)\s+blk=(\d+)\s+mblk=(\d+)\s+"
    r"tries=(\d+)\s+deny=(\d+)\s+native=(\d+)\s+alias=(\d+)\s+fin=(\d+)\s+live=(\d+)\s+"
    r"last_fail=0x([0-9a-fA-F]+)"
)
_RE_P3_XO_SUMMARY = re.compile(
    r"DIAG P3 xo eligible=(\d+)\s+listed=(\d+)\s+present=(\d+)"
)
_RE_P3_WATCH = re.compile(
    r"DIAG P3 watch stuck=(\d+).*?strands=(\d+)"
)
_RE_WORKER_RESULT = re.compile(
    r"worker nonce=([0-9a-fA-F]+)\s+marker=0x([0-9a-fA-F]+)\s+status=(\d+)\s+index=(\d+)"
)
_RE_GATE_RETRY = re.compile(r"gate race retry (\d+) readback:\s*(.+)$")
_RE_GATE_MISMATCH = re.compile(r"gate readback mismatch:\s*(.+)$")
_RE_INSTALL_MS = re.compile(r"DIAG INSTALL result=(-?\d+)\s+total_ms=(\d+)")
_RE_VERIFY_XO = re.compile(r"P3 verify xo id=(\d+)\s+n=(\d+)\s+v=0x([0-9a-fA-F]+)")
_RE_STORERIF_ERR = re.compile(r"sceRifManagerStoreRif\(\)\s+ret\s*=\s*(?:0x)?([0-9a-fA-F]+)")
_RE_ENTITLEMENT_ERR = re.compile(r"sceRifManagerEntitlementStat\(\)\s+ret\s*=\s*(?:0x)?([0-9a-fA-F]+)")
_RE_VERIFY_IMAGE_ERR = re.compile(r"verify_ppr_sblock_100\(\).*verify error=0x([0-9a-fA-F]+)")
_RE_NMOUNT_ERR = re.compile(r"nmount\(\) failed\.\s*(\S+)\s+0x([0-9a-fA-F]+)")
_RE_PLTAUTH_ERR = re.compile(r"pltAuthSmVeriR1C2GenR2\(\d+\)\s+retVal\s+(-?\d+)")
_RE_REGISTER_KEY_ERR = re.compile(r"registerMountKey\(\d+\)\s+ret\s+(-?\d+)")
_RE_CLEAR_KEY_ERR = re.compile(r"sceSblPfsClearKey\(\d+\)\s+ret\s+(-?\d+)")
_RE_SIGSEGV_FAULT = re.compile(r"#\s*fault address:\s*([0-9a-fA-F]+)")
_RE_SIGSEGV_RIP_OFF = re.compile(r"#\s*rip offset:\s*(.+)$")
_RE_R0GDB_SETUP_FAIL = re.compile(
    r"r0gdb_setup:\s+(bind_to_some_cpu failed|find_current_tss_cpu failed|gadget_stack alloc failed|duplicate gadget_stack)\s*(.*)$"
)
_RE_R0GDB_RESTORE_AFFINITY_FAIL = re.compile(
    r"r0gdb_restore_affinity failed\s*(.*)$"
)
_RE_CRYPTO_URGENT_FAIL = re.compile(
    r"kstuff-k:.*?crypto\s+((?:unreadable message=|rejected fake handle|fpu enter failed|xts failed|hmac failed|mixed fake and native|resume push failed).*)$"
)
_RE_CRYPTO_REJECTED_HANDLE = re.compile(r"rejected fake handle\b.*?\bhandle=([0-9a-fA-F]+)")
_RE_P3_BLOCK_REFUSED = re.compile(r"kstuff-k:.*?(P3 block refused\s+.*)$")
_RE_P3_CTX_ALIAS = re.compile(r"kstuff-k:.*?(P3 loadable ctx alias\s+.*)$")
_RE_UNHANDLED_KGP = re.compile(r"kstuff-k:.*?(unhandled kernel #GP\s+.*)$")
_RE_PPFSCLEANUP_WMESG = re.compile(r"wmesg=ppfscleanup")
_RE_CLEANUP_ERR40 = re.compile(r"cleanup_a53io_pkg_keys\(\).*error=-40")
_RE_CLEANUP_EMULATED = re.compile(
    r"(?:DIAG P2 cleanup .*?emulated=([1-9]\d*)|P2 cleanup emulated|umount finished 0\b)"
)
_RE_ASLR_SUMMARY = re.compile(
    r"DIAG ASLR armed=(\d+)\s+pending=(\d+)\s+arm=(\d+)\s+disarm=(\d+)\s+"
    r"gp=(\d+)\s+hijacks=(\d+)\s+applied=(\d+)"
)
_RE_POST_WAKE_EIO = re.compile(
    r"(\[IOD\].*?ec:\s*0x2c|a53error=0x5|ppfs_wait_a53io_result\(\).*?error=5|\[PlayGoCore\]\[ReportCorruptPackageError\])"
)
_RE_P2_CFG = re.compile(r"DIAG P2 cfg mount_arm=(\d+)")
_RE_P2_CLEANUP_EXT = re.compile(
    r"DIAG P2 cleanup planted=(\d+)\s+emulated=(\d+)\s+last_fail=(0x[0-9a-fA-F]+)\s+"
    r"armed=(\d+)\s+contested=(\d+)\s+foreign=(\d+)\s+rearm_race=(\d+)\s+arm_err=(\d+)"
)
_RE_P2_IDX_REATTACH = re.compile(r"DIAG P2 idx .*?parked_reattach=(\d+)")
_RE_P2_LIFE_TEMP = re.compile(r"DIAG P2 life .*?temp_arms=(\d+)")
_RE_P2_CLEANUP_CONTESTED = re.compile(r"P2 cleanup contested\s+(word=0x[0-9a-fA-F]+.*)")
_RE_P2_CLEANUP_FOREIGN = re.compile(r"P2 cleanup foreign\s+(td=[0-9a-fA-F]+.*)")
_RE_P2_KMS_REATTACH_LINE = re.compile(r"P2 idx parked-reattach\s+(waiters=0x[0-9a-fA-F]+)")
_RE_S3_PATCH_ORIG = re.compile(r"DIAG S3 patch \d+ off=0x[0-9a-fA-F]+ sz=\d+ orig=([0-9a-fA-F]{2,})(?:\s|$)")
_RE_RIF_IOCTL_SKIPPED = re.compile(r"DIAG RIF ioctl result bypass skipped:\s*(.+)$")
_RE_DLC_DIAG_INSTALLED = re.compile(
    r"dlc diag hooks installed\s+(?:fw=0x([0-9a-fA-F]+)\s+)?(?:active=(\d+)/(\d+)\s+)?"
    r"disp=\+0x([0-9a-fA-F]+)\s+mount=\+0x([0-9a-fA-F]+)\s+"
    r"pkg=\+0x([0-9a-fA-F]+)\s+npent=\+0x([0-9a-fA-F]+)"
)
_RE_DLC_DIAG_SKIP_HOOK = re.compile(r"dlc diag skip\s+(\w+)\s+(.+)$")
_RE_DLC_DIAG_SKIPPED_ALL = re.compile(r"dlc diag hooks skipped:\s*(.+)$")
_RE_DLC_TRACE = re.compile(r"fpkg trace stage=(\d+)\s+value=0x([0-9a-fA-F]+)")

_DLC_STAGE_MAP: dict[int, tuple[str, str]] = {
    20: ("AppContent", "in"),
    21: ("AppContent", "out"),
    22: ("MountAddcont", "in"),
    23: ("MountAddcont", "out"),
    24: ("AddcontMountPkg", "in"),
    25: ("AddcontMountPkg", "out"),
    30: ("NpEntitlementAccess", "in"),
    31: ("NpEntitlementAccess", "out"),
}


@dataclass
class SessionReport:
    """Structured diagnostic summary for a single boot/payload session."""

    index: int
    line_count: int
    firmware: str | None = None
    resident_probe_return: str | None = None
    p3_config: dict[str, int] | None = None
    has_fastrace_diag: bool = False
    install_stages: list[str] = field(default_factory=list)
    install_succeeded: bool = False
    install_failed: bool = False
    install_total_ms: int | None = None
    gate_retries: int = 0
    gate_mismatch: str | None = None
    resume_events: list[str] = field(default_factory=list)
    p3_fself_last: dict[str, str | int] | None = None
    p3_xo_summary: dict[str, int] | None = None
    p3_verify_xo_unlisted: int = 0
    p3_verify_xo_values: list[str] = field(default_factory=list)
    p3_watch_stuck: int = 0
    p3_watch_strands: int = 0
    p3_klog_drop_max: int = 0
    p3_file_drop_max: int = 0
    p3_fsync_slow_max_ms: int = 0
    p3_lock_heals: int = 0
    p3_lock_rearms: int = 0
    aslr_notf_last: dict[str, int] | None = None
    p2_mount_arm: int | None = None
    p2_cleanup_last: dict[str, str | int] | None = None
    p2_kms_parked_reattach: int = 0
    p2_temp_unmount_arms: int = 0
    s3_orig_captured: int = 0
    dlc_diag_hooks: dict[str, str | int] | None = None
    dlc_diag_skipped_hooks: list[str] = field(default_factory=list)
    dlc_diag_stats: dict[str, dict[str, object]] = field(default_factory=dict)
    dlc_diag_timeline: list[str] = field(default_factory=list)
    findings: list[dict[str, str]] = field(default_factory=list)
    last_lines: list[str] = field(default_factory=list)


def _native_sbl_collision_handle(detail: str) -> str | None:
    """Return formatted handle if a rejected-fake-handle line is a random native SBL 0x13 collision."""
    m = _RE_CRYPTO_REJECTED_HANDLE.search(detail)
    if not m:
        return None
    h = int(m.group(1), 16)
    if ((h >> 24) & 0xFF) != 0x13:
        return None
    gen = (h >> 8) & 0xFFFF
    slot = h & 0xFF
    if slot > 63 or gen >= 0x1000:
        return f"0x{h:08x}"
    return None


def _add_finding(
    session: SessionReport, code: str, issue_hint: str, detail: str
) -> None:
    """Append a unique finding by code + detail to avoid log-spam duplicates."""
    for existing in session.findings:
        if existing["code"] == code and existing["detail"] == detail:
            return
    session.findings.append(
        {"code": code, "issue_hint": issue_hint, "detail": detail}
    )


def split_sessions(lines: list[str]) -> list[list[str]]:
    """Split an appended log into sessions on kstuff startup banners."""
    sessions: list[list[str]] = []
    current: list[str] = []
    for line in lines:
        if "args ok rwpair=" in line and current:
            sessions.append(current)
            current = [line]
        else:
            current.append(line)
    if current:
        sessions.append(current)
    return sessions


def _record_stage(stages: list[str], name: str) -> None:
    if not stages or stages[-1] != name:
        stages.append(name)


def _check_install_stall(
    session: SessionReport, last_stage: str | None, *, is_resume: bool
) -> None:
    if last_stage in ("race_writable", "race_rx", "gate_race_retry"):
        code = "resume_install_stalled_before_worker" if is_resume else "install_stalled_before_worker"
        hint = "Issues #1 / #32 (rest-mode resume)" if is_resume else "Issues #1 / #32"
        _add_finding(
            session,
            code,
            hint,
            f"Log ended during alias-L2 install at stage '{last_stage}' before invoke_worker",
        )
    elif last_stage == "invoke_worker":
        _add_finding(
            session,
            "install_stalled_in_worker",
            "Issue #6 (case A)",
            "Log ended after invoke_worker without worker status line",
        )


def analyze_session(index: int, lines: list[str]) -> SessionReport:
    """Extract milestones, counters, and issue signatures from one session."""
    report = SessionReport(index=index, line_count=len(lines))
    last_stage_before_end: str | None = None
    in_install_cycle = False
    cycle_is_resume = False
    saw_eicv = False
    saw_watchdog_underflow = False
    saw_shutdown_ongoing = False
    saw_wake_security_restore = False
    saw_post_wake_eio: str | None = None
    saw_cleanup_err40 = False
    saw_cleanup_emulated_after_err40 = False
    native_sbl_collisions = 0
    native_sbl_collision_handles: list[str] = []
    saw_wmesg_ppfscleanup = False
    segv_fault: str | None = None
    segv_rip: str | None = None
    dlc_pending: dict[str, list[str]] = {}

    for raw in lines:
        line = raw.strip()
        if not line:
            continue

        if m := _RE_FWVER.search(line):
            report.firmware = m.group(1).lower()
        elif m := _RE_PROBE_FW.search(line):
            if not report.firmware:
                report.firmware = m.group(1).lower()

        if m := _RE_PROBE_RET.search(line):
            report.resident_probe_return = f"0x{m.group(1).lower()}"

        if m := _RE_P3_START.search(line):
            cfg = {
                "deny": int(m.group(1)),
                "noxo": int(m.group(2)),
                "writer": int(m.group(4)),
                "klog": int(m.group(5)),
            }
            if m.group(3) is not None:
                cfg["file"] = int(m.group(3))
            report.p3_config = cfg

        if m := _RE_P3_ALIVE.search(line):
            report.p3_klog_drop_max = max(report.p3_klog_drop_max, int(m.group(1)))
            report.p3_file_drop_max = max(report.p3_file_drop_max, int(m.group(3)))
        if m := _RE_P3_FSYNC_SLOW.search(line):
            report.p3_fsync_slow_max_ms = max(report.p3_fsync_slow_max_ms, int(m.group(1)))
        if m := _RE_P3_LOCK.search(line):
            report.p3_lock_heals = max(report.p3_lock_heals, int(m.group(1)))
            report.p3_lock_rearms = max(report.p3_lock_rearms, int(m.group(2)))

        if "DIAG RACE " in line or "DIAG ALIASREAD " in line:
            report.has_fastrace_diag = True

        # Alias-L2 install timeline (can run at boot and again on resume)
        if "validation begin" in line:
            in_install_cycle = True
            cycle_is_resume = report.install_succeeded
            _record_stage(report.install_stages, "validation_begin")
            last_stage_before_end = "validation_begin"
        if "race writable test" in line:
            in_install_cycle = True
            _record_stage(report.install_stages, "race_writable")
            last_stage_before_end = "race_writable"
        if "writable alias verified" in line or "race R-X L2[0x1C9]" in line:
            in_install_cycle = True
            _record_stage(report.install_stages, "race_rx")
            last_stage_before_end = "race_rx"
        if m := _RE_GATE_RETRY.search(line):
            report.gate_retries = max(report.gate_retries, int(m.group(1)))
            _record_stage(report.install_stages, "gate_race_retry")
            last_stage_before_end = "gate_race_retry"
        if m := _RE_GATE_MISMATCH.search(line):
            report.gate_mismatch = m.group(1)
            report.install_failed = True
            in_install_cycle = False
            _record_stage(report.install_stages, "gate_mismatch")
        if "invoke worker" in line:
            _record_stage(report.install_stages, "invoke_worker")
            last_stage_before_end = "invoke_worker"
        if m := _RE_WORKER_RESULT.search(line):
            _record_stage(report.install_stages, f"worker_status_{m.group(3)}")
            if m.group(3) != "0":
                report.install_failed = True
                in_install_cycle = False
        if "FPKG patch installed successfully" in line:
            report.install_succeeded = True
            in_install_cycle = False
            _record_stage(report.install_stages, "installed")
        if "FPKG patch installation failed" in line:
            report.install_failed = True
            in_install_cycle = False
            _record_stage(report.install_stages, "failed")
        if m := _RE_INSTALL_MS.search(line):
            report.install_total_ms = int(m.group(2))
            if int(m.group(1)) == 0:
                report.install_succeeded = True
                in_install_cycle = False

        # Rest-mode & lifecycle transitions
        if "lifecycle: SHUTDOWN_ON_GOING" in line:
            saw_shutdown_ongoing = True
            saw_wake_security_restore = False
        elif "lifecycle: left SHUTDOWN_ON_GOING; monitor resumed" in line:
            if saw_shutdown_ongoing:
                _add_finding(
                    report,
                    "false_shutdown_on_rest_mode",
                    "Issues #43 / #56 / fixed in PR #61",
                    "SHUTDOWN_ON_GOING triggered and then cleared on resume (PR #54 0x200000 false positive)",
                )
            saw_shutdown_ongoing = False
        if "fpkg-resume: security_flags bit 0x04 cleared for suspend" in line:
            saw_wake_security_restore = False
        elif "fpkg-resume: security_flags bit 0x04 restored" in line:
            saw_wake_security_restore = True
        if saw_wake_security_restore and "fpkg-resume: reusing resident FPKG patch" in line:
            _add_finding(
                report,
                "s3_reused_resident_patch",
                "Issues #43 / #56 / fixed in PR #61",
                "fpkg_manager_resume() logged 'reusing resident FPKG patch' after S3 wake, skipping A53 FPKG reinstall",
            )
        if saw_wake_security_restore and saw_post_wake_eio is None:
            if m := _RE_POST_WAKE_EIO.search(line):
                saw_post_wake_eio = m.group(1).strip()

        if "fpkg-resume:" in line and not _RE_PROBE_FW.search(line) and "resident probe return=" not in line and "gate prepared;" not in line:
            if any(
                tok in line
                for tok in (
                    "security_flags",
                    "retained FPKG mounts",
                    "no retained FPKG mounts",
                    "request=0x",
                    "validation",
                    "app swap",
                    "reusing resident FPKG patch",
                )
            ):
                if len(report.resume_events) < 25:
                    report.resume_events.append(line)

        if m := _RE_ASLR_SUMMARY.search(line):
            report.aslr_notf_last = {
                "armed": int(m.group(1)),
                "pending": int(m.group(2)),
                "arm": int(m.group(3)),
                "disarm": int(m.group(4)),
                "gp": int(m.group(5)),
                "hijacks": int(m.group(6)),
                "applied": int(m.group(7)),
            }

        # P3 FSELF / XO stats
        if m := _RE_P3_FSELF.search(line):
            report.p3_fself_last = {
                "hdr": int(m.group(1)),
                "auth": int(m.group(2)),
                "seg": int(m.group(3)),
                "blk": int(m.group(4)),
                "mblk": int(m.group(5)),
                "tries": int(m.group(6)),
                "deny": int(m.group(7)),
                "native": int(m.group(8)),
                "alias": int(m.group(9)),
                "fin": int(m.group(10)),
                "live": int(m.group(11)),
                "last_fail": f"0x{m.group(12).lower()}",
            }
        if m := _RE_P3_XO_SUMMARY.search(line):
            report.p3_xo_summary = {
                "eligible": int(m.group(1)),
                "listed": int(m.group(2)),
                "present": int(m.group(3)),
            }
        if m := _RE_VERIFY_XO.search(line):
            n_val = int(m.group(2))
            v_int = int(m.group(3), 16)
            v_hex = f"0x{m.group(3).lower()}"
            # Only flag n=65535 when word8 is actually PS5 XO-eligible
            # (matching fself_p3_deny_xo: ((w>>8)&0xf)+((w>>20)&0xf00) in {0x101, 0x102}).
            xo_kind = ((v_int >> 8) & 0xF) + ((v_int >> 20) & 0xF00)
            if n_val == 65535 and xo_kind in (0x101, 0x102):
                report.p3_verify_xo_unlisted += 1
                if v_hex not in report.p3_verify_xo_values:
                    report.p3_verify_xo_values.append(v_hex)
        if m := _RE_RIF_IOCTL_SKIPPED.search(line):
            _add_finding(
                report,
                "rif_ioctl_bypass_skipped",
                "ShellCore RIF ioctl scan",
                f"DIAG RIF ioctl result bypass skipped: {m.group(1).strip()}",
            )
        if m := _RE_P3_WATCH.search(line):
            report.p3_watch_stuck = max(report.p3_watch_stuck, int(m.group(1)))
            report.p3_watch_strands = max(report.p3_watch_strands, int(m.group(2)))
            age_m = re.search(r"age_ms=(\d+)", line)
            if age_m and int(age_m.group(1)) >= 1_000_000_000:
                saw_watchdog_underflow = True

        # Known error signatures
        if m := _RE_STORERIF_ERR.search(line):
            _add_finding(
                report,
                "rif_store_failed",
                "Issues #16 / #19",
                f"sceRifManagerStoreRif() ret = 0x{m.group(1).lower()}",
            )
        if m := _RE_ENTITLEMENT_ERR.search(line):
            _add_finding(
                report,
                "entitlement_stat_failed",
                "Issues #16 / #19",
                f"sceRifManagerEntitlementStat() ret = 0x{m.group(1).lower()}",
            )
        if m := _RE_VERIFY_IMAGE_ERR.search(line):
            saw_eicv = True
            _add_finding(
                report,
                "pfs_verify_eicv",
                "Issue #5",
                f"verify_ppr_sblock_100 verify error=0x{m.group(1).lower()}",
            )
        if m := _RE_NMOUNT_ERR.search(line):
            if saw_eicv:
                _add_finding(
                    report,
                    "pfs_nmount_failed",
                    "Issue #5",
                    f"nmount failed on {m.group(1)} with 0x{m.group(2).lower()}",
                )
        if m := _RE_PLTAUTH_ERR.search(line):
            _add_finding(
                report,
                "pltauth_resume_error",
                "Issue #6",
                f"pltAuthSmVeriR1C2GenR2 retVal {m.group(1)}",
            )
        if m := _RE_REGISTER_KEY_ERR.search(line):
            _add_finding(
                report,
                "register_mount_key_failed",
                "Issue #11",
                f"registerMountKey ret {m.group(1)}",
            )
        if m := _RE_CLEAR_KEY_ERR.search(line):
            _add_finding(
                report,
                "clear_key_failed",
                "Issues #26 / #27 / upstream #105",
                f"sceSblPfsClearKey ret {m.group(1)}",
            )
        if m := _RE_SIGSEGV_FAULT.search(line):
            segv_fault = f"0x{m.group(1).lower()}"
        if m := _RE_SIGSEGV_RIP_OFF.search(line):
            segv_rip = m.group(1).strip()
        if m := _RE_R0GDB_SETUP_FAIL.search(line):
            detail = f"{m.group(1)} {m.group(2)}".strip()
            _add_finding(
                report,
                "r0gdb_setup_failed",
                "EchoStretch#100 / #141",
                detail,
            )
        if m := _RE_R0GDB_RESTORE_AFFINITY_FAIL.search(line):
            _add_finding(
                report,
                "r0gdb_restore_affinity_failed",
                "EchoStretch#151 / PR #62",
                f"r0gdb_restore_affinity failed {m.group(1)}".strip(),
            )
        if m := _RE_CRYPTO_URGENT_FAIL.search(line):
            detail = m.group(1).strip()
            collided = _native_sbl_collision_handle(detail)
            if collided is not None:
                native_sbl_collisions += 1
                if collided not in native_sbl_collision_handles:
                    native_sbl_collision_handles.append(collided)
            else:
                _add_finding(
                    report,
                    "crypto_urgent_failure",
                    "PR #40 diagnostics",
                    detail,
                )
        if m := _RE_P3_BLOCK_REFUSED.search(line):
            _add_finding(
                report,
                "p3_block_refused",
                "PR #40 diagnostics",
                m.group(1).strip(),
            )
        if m := _RE_P3_CTX_ALIAS.search(line):
            _add_finding(
                report,
                "p3_loadable_ctx_alias",
                "PR #59 / EchoStretch#147",
                m.group(1).strip(),
            )
        if m := _RE_UNHANDLED_KGP.search(line):
            _add_finding(
                report,
                "unhandled_kernel_gp",
                "Issue #60",
                m.group(1).strip(),
            )
        if _RE_PPFSCLEANUP_WMESG.search(line):
            saw_wmesg_ppfscleanup = True
        if _RE_CLEANUP_ERR40.search(line):
            saw_cleanup_err40 = True
            saw_cleanup_emulated_after_err40 = False
        elif saw_cleanup_err40 and _RE_CLEANUP_EMULATED.search(line):
            saw_cleanup_emulated_after_err40 = True
        if m := _RE_P2_CFG.search(line):
            report.p2_mount_arm = int(m.group(1))
        if m := _RE_P2_CLEANUP_EXT.search(line):
            report.p2_cleanup_last = {
                "planted": int(m.group(1)),
                "emulated": int(m.group(2)),
                "last_fail": m.group(3),
                "armed": int(m.group(4)),
                "contested": int(m.group(5)),
                "foreign": int(m.group(6)),
                "rearm_race": int(m.group(7)),
                "arm_err": int(m.group(8)),
            }
        if m := _RE_P2_IDX_REATTACH.search(line):
            report.p2_kms_parked_reattach = max(report.p2_kms_parked_reattach, int(m.group(1)))
        if m := _RE_P2_LIFE_TEMP.search(line):
            report.p2_temp_unmount_arms = max(report.p2_temp_unmount_arms, int(m.group(1)))
        if m := _RE_P2_CLEANUP_CONTESTED.search(line):
            _add_finding(
                report,
                "p2_cleanup_contested",
                "PR #72 / 14.42 ppfs triage",
                f"Contested/flagged cleanup ctx->mtx restore ({m.group(1).strip()})",
            )
        if m := _RE_P2_CLEANUP_FOREIGN.search(line):
            _add_finding(
                report,
                "p2_cleanup_foreign",
                "PR #72 / 14.42 ppfs triage",
                f"Foreign/non-cleanup hit on ctx->mtx poison ({m.group(1).strip()})",
            )
        if m := _RE_P2_KMS_REATTACH_LINE.search(line):
            _add_finding(
                report,
                "p2_kms_parked_reattach",
                "PR #72 / kms waiter tracking",
                f"Reattached stripped kms waiter bits ({m.group(1).strip()})",
            )
        if _RE_S3_PATCH_ORIG.search(line):
            report.s3_orig_captured += 1

        if m := _RE_DLC_DIAG_INSTALLED.search(line):
            disp_off = f"0x{int(m.group(4), 16):x}"
            mount_off = f"0x{int(m.group(5), 16):x}"
            pkg_off = f"0x{int(m.group(6), 16):x}"
            npent_off = f"0x{int(m.group(7), 16):x}"
            active = (
                int(m.group(2))
                if m.group(2) is not None
                else sum(
                    1
                    for off in (disp_off, mount_off, pkg_off, npent_off)
                    if off != "0x0"
                )
            )
            total = int(m.group(3)) if m.group(3) is not None else 4
            report.dlc_diag_hooks = {
                "fw": f"0x{m.group(1).lower()}" if m.group(1) else (report.firmware or "unknown"),
                "active": active,
                "total": total,
                "disp": disp_off,
                "mount": mount_off,
                "pkg": pkg_off,
                "npent": npent_off,
            }
        if m := _RE_DLC_DIAG_SKIP_HOOK.search(line):
            skip_entry = f"{m.group(1)} ({m.group(2).strip()})"
            if skip_entry not in report.dlc_diag_skipped_hooks:
                report.dlc_diag_skipped_hooks.append(skip_entry)
        if m := _RE_DLC_DIAG_SKIPPED_ALL.search(line):
            _add_finding(
                report,
                "dlc_diag_hooks_skipped",
                "ShellCore DLC diagnostic layout",
                f"dlc diag hooks skipped: {m.group(1).strip()}",
            )
        if m := _RE_DLC_TRACE.search(line):
            stage = int(m.group(1))
            if stage in _DLC_STAGE_MAP:
                hook_name, direction = _DLC_STAGE_MAP[stage]
                val_u32 = int(m.group(2), 16) & 0xFFFFFFFF
                val_hex = f"0x{val_u32:x}"
                entry = report.dlc_diag_stats.setdefault(
                    hook_name,
                    {
                        "calls": 0,
                        "returns": 0,
                        "unique_args": [],
                        "nonzero_returns": 0,
                        "error_codes": [],
                    },
                )
                if direction == "in":
                    entry["calls"] = int(entry["calls"]) + 1
                    uniq_args = entry["unique_args"]
                    assert isinstance(uniq_args, list)
                    if val_hex not in uniq_args and len(uniq_args) < 32:
                        uniq_args.append(val_hex)
                    dlc_pending.setdefault(hook_name, []).append(val_hex)
                else:
                    entry["returns"] = int(entry["returns"]) + 1
                    if val_u32 != 0:
                        entry["nonzero_returns"] = int(entry["nonzero_returns"]) + 1
                        err_codes = entry["error_codes"]
                        assert isinstance(err_codes, list)
                        if val_hex not in err_codes and len(err_codes) < 32:
                            err_codes.append(val_hex)
                    stack = dlc_pending.get(hook_name)
                    arg_hex = stack.pop() if stack else "?"
                    if len(report.dlc_diag_timeline) < 64:
                        report.dlc_diag_timeline.append(
                            f"{hook_name}({arg_hex}) -> {val_hex}"
                        )

    # Post-scan structural findings
    if saw_post_wake_eio is not None:
        _add_finding(
            report,
            "post_wake_a53_eio_storm",
            "Issues #43 / #56 / PR #61",
            f"Post-wake A53/PFS storage error after S3 resume ({saw_post_wake_eio})",
        )
    if saw_wmesg_ppfscleanup:
        _add_finding(
            report,
            "ppfscleanup_deadlock",
            "EchoStretch#110",
            "Failed mountppfs cleanup wedge (wmesg=ppfscleanup)",
        )
    elif saw_cleanup_err40 and not saw_cleanup_emulated_after_err40:
        _add_finding(
            report,
            "ppfscleanup_deadlock",
            "EchoStretch#110",
            "cleanup_a53io_pkg_keys() error=-40 without subsequent P2 cleanup emulation / umount completion",
        )
    if segv_fault is not None:
        detail = f"SIGSEGV fault={segv_fault}" + (f" ({segv_rip})" if segv_rip else "")
        _add_finding(report, "user_sigsegv", "Issue #22 / crash triage", detail)

    if in_install_cycle:
        _check_install_stall(report, last_stage_before_end, is_resume=cycle_is_resume)

    if report.gate_mismatch:
        _add_finding(
            report,
            "gate_readback_mismatch",
            "Issue #1",
            f"GET_MMU gate readback mismatch: {report.gate_mismatch}",
        )

    if report.p3_verify_xo_unlisted > 0:
        _add_finding(
            report,
            "p3_xo_unlisted",
            "Issue #20",
            f"P3 verify xo logged n=65535 {report.p3_verify_xo_unlisted}x (word8 values: {', '.join(report.p3_verify_xo_values)})",
        )

    if saw_watchdog_underflow:
        _add_finding(
            report,
            "p3_watchdog_tsc_underflow",
            "Fixed in v0.1.5 / PR #21",
            f"age_ms >= 1e9 underflow detected (stuck={report.p3_watch_stuck}); build predates PR #21",
        )
    elif report.p3_watch_stuck > 0 or report.p3_watch_strands > 0:
        _add_finding(
            report,
            "p3_watchdog_triggered",
            "P3 lock contention / hang",
            f"stuck={report.p3_watch_stuck}, strands={report.p3_watch_strands}",
        )

    if report.p3_fself_last and report.p3_fself_last["last_fail"] != "0x0":
        _add_finding(
            report,
            "p3_nonzero_last_fail",
            "P3 FSELF failure",
            f"DIAG P3 fself last_fail={report.p3_fself_last['last_fail']}",
        )

    if native_sbl_collisions > 0:
        _add_finding(
            report,
            "crypto_native_handle_collision",
            "Native SBL 0x13 prefix collision (harmless)",
            f"rejected fake handle matched random native SBL handle(s) {', '.join(native_sbl_collision_handles)} "
            f"({native_sbl_collisions}x); build predates is_issued_fake_handle()",
        )

    if report.p3_file_drop_max > 0:
        _add_finding(
            report,
            "p3_file_log_drop",
            "Issue #43 / PR #44 (KSTUFF_P3_FILE_LOG=1 minimal or 0 off)",
            f"/data/kstuff_p3.log queue dropped up to {report.p3_file_drop_max} line(s)",
        )
    if report.p3_klog_drop_max > 0:
        _add_finding(
            report,
            "p3_klog_drop",
            "P3 klog queue pressure",
            f"P3 klog queue dropped up to {report.p3_klog_drop_max} line(s)",
        )
    if report.p3_fsync_slow_max_ms >= 1000:
        _add_finding(
            report,
            "p3_fsync_slow",
            "EchoStretch#118 / PR #44 (minimal file log / throttled fsync)",
            f"/data/kstuff_p3.log fsync blocked up to {report.p3_fsync_slow_max_ms} ms",
        )
    if report.p3_lock_heals > 0:
        _add_finding(
            report,
            "p3_lock_healed",
            "P3 lock recovery",
            f"heals={report.p3_lock_heals}, rearms={report.p3_lock_rearms}",
        )
    if report.p2_cleanup_last:
        c = report.p2_cleanup_last
        if int(c["contested"]) > 0:
            _add_finding(
                report,
                "p2_cleanup_contested",
                "PR #72 / 14.42 ppfs triage",
                f"contested={c['contested']} (last_fail={c['last_fail']})",
            )
        if int(c["rearm_race"]) > 0:
            _add_finding(
                report,
                "p2_cleanup_rearm_race",
                "PR #72 drain guard",
                f"Drained {c['rearm_race']} in-flight rearm/foreign race(s) before disarm",
            )
        if int(c["arm_err"]) > 0:
            _add_finding(
                report,
                "p2_cleanup_arm_error",
                "PR #72 / EchoStretch#110",
                f"arm_err={c['arm_err']} (last_fail={c['last_fail']})",
            )
    if report.p2_kms_parked_reattach > 0:
        _add_finding(
            report,
            "p2_kms_parked_reattach",
            "PR #72 / kms waiter tracking",
            f"parked_reattach={report.p2_kms_parked_reattach}",
        )
    if report.dlc_diag_hooks and report.dlc_diag_skipped_hooks:
        _add_finding(
            report,
            "dlc_diag_partial_hooks",
            "ShellCore DLC diagnostic layout",
            f"Installed {report.dlc_diag_hooks['active']}/{report.dlc_diag_hooks['total']}; "
            f"skipped: {', '.join(report.dlc_diag_skipped_hooks)}",
        )

    non_empty = [ln.strip() for ln in lines if ln.strip()]
    report.last_lines = non_empty[-3:]
    return report


def analyze_file(path: Path) -> list[SessionReport]:
    """Read a log file and return session reports."""
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    sessions = split_sessions(lines)
    return [analyze_session(i + 1, sess) for i, sess in enumerate(sessions)]


def format_text(path: Path, sessions: list[SessionReport]) -> str:
    """Format session reports as human-readable text."""
    out: list[str] = [f"=== {path} ({len(sessions)} session(s)) ==="]
    for s in sessions:
        fw = s.firmware or "unknown"
        if s.p3_config:
            p3 = f"deny={s.p3_config['deny']} noxo={s.p3_config['noxo']}"
            if "file" in s.p3_config:
                p3 += f" file={s.p3_config['file']}"
        else:
            p3 = "none"
        install_state = (
            "ok"
            if s.install_succeeded
            else ("failed" if s.install_failed else "incomplete/none")
        )
        if s.install_total_ms is not None:
            install_state += f" ({s.install_total_ms} ms)"
        out.append(
            f"Session {s.index}: lines={s.line_count} fw={fw} p3=({p3}) "
            f"fastrace={s.has_fastrace_diag} install={install_state}"
        )
        if s.install_stages:
            out.append(f"  install stages: {' -> '.join(s.install_stages)}")
        if s.p3_fself_last:
            f = s.p3_fself_last
            out.append(
                f"  fself: hdr={f['hdr']} auth={f['auth']} seg={f['seg']} "
                f"blk={f['blk']} mblk={f['mblk']} deny={f['deny']} "
                f"fin={f['fin']} live={f['live']} last_fail={f['last_fail']}"
            )
        if s.p3_xo_summary:
            x = s.p3_xo_summary
            out.append(
                f"  xo summary: eligible={x['eligible']} listed={x['listed']} present={x['present']}"
            )
        if s.aslr_notf_last:
            a = s.aslr_notf_last
            out.append(
                f"  aslr_notf: arm={a['arm']} disarm={a['disarm']} gp={a['gp']} "
                f"hijacks={a['hijacks']} applied={a['applied']}"
            )
        if s.p2_mount_arm is not None or s.p2_cleanup_last or s.s3_orig_captured:
            parts: list[str] = []
            if s.p2_mount_arm is not None:
                parts.append(f"mount_arm={s.p2_mount_arm}")
            if s.p2_cleanup_last:
                c = s.p2_cleanup_last
                parts.append(
                    f"cleanup(p={c['planted']},e={c['emulated']},arm={c['armed']},"
                    f"ct={c['contested']},fg={c['foreign']},rr={c['rearm_race']},"
                    f"err={c['arm_err']},fail={c['last_fail']})"
                )
            if s.p2_temp_unmount_arms:
                parts.append(f"temp_arms={s.p2_temp_unmount_arms}")
            if s.p2_kms_parked_reattach:
                parts.append(f"kms_reattach={s.p2_kms_parked_reattach}")
            if s.s3_orig_captured:
                parts.append(f"s3_orig={s.s3_orig_captured}")
            out.append(f"  p2: {' '.join(parts)}")
        if s.dlc_diag_hooks or s.dlc_diag_stats:
            dlc_parts: list[str] = []
            if s.dlc_diag_hooks:
                h = s.dlc_diag_hooks
                dlc_parts.append(
                    f"hooks={h['active']}/{h['total']}"
                    f"(disp=+{h['disp']},mount=+{h['mount']},pkg=+{h['pkg']},npent=+{h['npent']})"
                )
            for name in ("AppContent", "NpEntitlementAccess", "MountAddcont", "AddcontMountPkg"):
                st = s.dlc_diag_stats.get(name)
                if not st:
                    continue
                summary = f"{name}(in={st['calls']},out={st['returns']}"
                if int(st["nonzero_returns"]) > 0:
                    summary += f",nz={st['nonzero_returns']}"
                summary += ")"
                dlc_parts.append(summary)
            out.append(f"  dlc_diag: {' '.join(dlc_parts)}")
            if s.dlc_diag_timeline:
                preview = "; ".join(s.dlc_diag_timeline[:8])
                if len(s.dlc_diag_timeline) > 8:
                    preview += f"; ... (+{len(s.dlc_diag_timeline) - 8} more)"
                out.append(f"  dlc_trace: {preview}")
        for finding in s.findings:
            out.append(
                f"  [!] {finding['code']} ({finding['issue_hint']}): {finding['detail']}"
            )
    return "\n".join(out)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Summarize and triage klog / kstuff_p3.log captures."
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    parser.add_argument("files", nargs="+", help="Log file(s) to inspect.")
    args = parser.parse_args(argv[1:])

    all_results: list[dict[str, object]] = []
    for file_arg in args.files:
        path = Path(file_arg)
        if not path.is_file():
            print(f"[-] File not found: {path}", file=sys.stderr)
            return 1
        sessions = analyze_file(path)
        if args.json:
            all_results.append(
                {"file": str(path), "sessions": [asdict(s) for s in sessions]}
            )
        else:
            print(format_text(path, sessions))
    if args.json:
        print(json.dumps(all_results, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
