import csv
from datetime import datetime
from pathlib import Path
from typing import List, Optional, Tuple

from scanner.analytics import (
    apply_result_filters,
    detect_stage_flags,
    is_upload_check_stage,
    output_sort_key,
)
from scanner.config import make_vless_link
from scanner.constants import APP_CHANNEL, APP_VERSION, format_cf_colo
from scanner.geoip import format_ip_location
from scanner.logger import get_logger
from scanner.models import AppSettings, ScanResult, SmartRecommendation, VlessConfig

logger = get_logger("storage")


def _fmt_longevity_status(r: ScanResult) -> str:
    """Safely format Anti-Drop status without crashing if longevity_loss is None."""
    if r.sustained is True:
        return "SUSTAINED"
    if r.sustained is False:
        return f"DROPPED({r.longevity_loss:.0f}%)" if r.longevity_loss is not None else "DROPPED"
    return "-"


def _fmt_summary_ad(r: ScanResult) -> str:
    """Short Anti-Drop badge for summary table."""
    if r.sustained is True:
        return "HELD"
    if r.sustained is False:
        return f"DROP({r.longevity_loss:.0f}%)" if r.longevity_loss is not None else "DROP"
    return "-"


def _clean_error_message(err: str) -> str:
    """Simplify raw exception reprs into human-readable error descriptions."""
    cleaned = (err or "").strip()
    if not cleaned:
        return ""

    # Unpack tuple reprs: ("msg", code) or ('msg', RemoteDisconnected(...))
    if cleaned.startswith("(") and cleaned.endswith(")"):
        try:
            import ast

            parsed = ast.literal_eval(cleaned)
            if isinstance(parsed, tuple) and parsed:
                cleaned = str(parsed[0])
        except Exception:
            inner = cleaned[1:-1].strip()
            if inner.startswith(("'", '"')):
                quote_char = inner[0]
                end_idx = inner.find(quote_char, 1)
                if end_idx != -1:
                    cleaned = inner[1:end_idx]

    for prefix in ("HTTPSConnectionPool(host=", "HTTPConnectionPool(host="):
        if prefix in cleaned:
            if "): " in cleaned:
                cleaned = cleaned.split("): ", 1)[-1]
            else:
                cleaned = cleaned.replace(prefix, "").rstrip(")")

    return cleaned[:100].strip()


def _fmt_strict_upload_status(r: ScanResult) -> str:
    if r.strict_upload_ok is True:
        return "PASS"
    if r.strict_upload_ok is False:
        return "FAIL"
    if r.strict_upload_error and "429" in r.strict_upload_error:
        return "RATE_LIMIT"
    return "-"


def _format_txt_line(
    r: ScanResult,
    *,
    is_full: bool,
    is_speed: bool,
    is_longevity: bool,
    is_recheck: bool,
    is_upload_check: bool = False,
    include_port_in_addr: bool,
    include_loc: bool,
    include_speed_errors: bool,
) -> str:
    """Format a single ScanResult TXT output line (shared between main TXT and by_port TXT)."""
    addr = r.endpoint if include_port_in_addr else r.ip
    latency = f"{r.latency_ms:.1f} ms" if r.latency_ms is not None else "-"
    down = f"{r.speed_mbps:.2f} Mbps" if r.speed_mbps is not None else "-"
    up = f"{r.upload_mbps:.2f} Mbps" if r.upload_mbps is not None else "-"
    jitter = f"{r.jitter_ms:.1f} ms" if r.jitter_ms is not None else "-"
    loss = f"{r.packet_loss:.0f}%" if r.packet_loss is not None else "-"
    http_str = str(r.status_code) if r.status_code is not None else "-"
    anti_drop = f" | anti_drop: {_fmt_longevity_status(r)}" if r.sustained is not None else ""
    loc_str = f" | loc: {format_ip_location(r.ip_country, r.ip_city)}" if (include_loc and r.ip_country) else ""
    colo_str = f" | colo: {format_cf_colo(r.colo)}" if r.colo else ""

    extra_errs = []
    if include_speed_errors and r.speed_error:
        extra_errs.append(f"down_err: {_clean_error_message(r.speed_error)}")
    if include_speed_errors and r.upload_error:
        extra_errs.append(f"up_err: {_clean_error_message(r.upload_error)}")
    extra = (" | " + ", ".join(extra_errs)) if extra_errs else ""

    if is_upload_check:
        up_s = f"{r.strict_upload_mbps:.2f} Mbps" if r.strict_upload_mbps is not None else "-"
        sent_mb = f"{r.strict_upload_bytes / 1_000_000:.2f} MB"
        ratio_s = f" | baseline: {r.strict_upload_ratio * 100:.0f}%" if r.strict_upload_ratio is not None else ""
        err_s = f" | note: {_clean_error_message(r.strict_upload_error)}" if r.strict_upload_error else ""
        return (
            f"{addr} | upload_check: {_fmt_strict_upload_status(r)} | up: {up_s} | "
            f"sent: {sent_mb}{ratio_s} | latency: {latency}{loc_str}{colo_str}{err_s}"
        )
    if is_full:
        strict_str = ""
        if r.strict_upload_ok is not None or r.strict_upload_error:
            ratio_s = f"({r.strict_upload_ratio * 100:.0f}%)" if r.strict_upload_ratio is not None else ""
            strict_str = f" | strict_up: {_fmt_strict_upload_status(r)}{ratio_s}"
        return (
            f"{addr} | down: {down} | up: {up} | latency: {latency} | jitter: {jitter} | "
            f"loss: {loss} | pass: {r.recheck_passed}/{r.recheck_total}{anti_drop}{strict_str}{loc_str}{colo_str} | HTTP {http_str}{extra}"
        )
    if is_speed:
        recheck_str = f" | latency: {latency} | jitter: {jitter} | loss: {loss}" if r.jitter_ms is not None else ""
        return (
            f"{addr} | down: {down} | up: {up}{recheck_str} | downloaded: {r.download_bytes} bytes | "
            f"uploaded: {r.upload_bytes} bytes{loc_str}{colo_str}{extra}"
        )
    if is_longevity:
        recheck_str = f" | jitter: {jitter} | loss: {loss}" if r.jitter_ms is not None else ""
        return (
            f"{addr} | anti_drop: {_fmt_longevity_status(r)} | latency: {latency}{recheck_str}{loc_str}{colo_str} | HTTP {http_str}"
        )
    if is_recheck:
        return (
            f"{addr} | latency: {latency} | jitter: {jitter} | loss: {loss} | "
            f"pass: {r.recheck_passed}/{r.recheck_total}{anti_drop}{loc_str}{colo_str} | HTTP {http_str}"
        )
    return f"{addr} | latency: {latency}{loc_str}{colo_str} | HTTP {http_str}"


def _format_vless_metric(r: ScanResult, *, is_speed: bool, is_full: bool, is_longevity: bool) -> str:
    """Build remark tag metrics for exported VLESS links."""
    anti_tag = "_AntiDrop" if r.sustained is True else ""
    up_ok_tag = "_UploadOK" if r.strict_upload_ok is True else ""
    colo_tag = f"{r.colo}_" if r.colo else ""
    if (is_speed or is_full) and r.speed_mbps is not None:
        if r.upload_mbps is not None:
            return f"{colo_tag}{r.speed_mbps:.1f}D_{r.upload_mbps:.1f}U{anti_tag}{up_ok_tag}"
        return f"{colo_tag}{r.speed_mbps:.2f}Mbps{anti_tag}{up_ok_tag}"
    if r.strict_upload_ok is True and r.strict_upload_mbps is not None:
        return f"{colo_tag}UP{r.strict_upload_mbps:.2f}M_OK"
    if r.strict_upload_ok is False:
        return f"{colo_tag}UP_FAIL"
    if is_longevity and r.sustained is not None:
        if r.sustained:
            return f"{colo_tag}AntiDrop"
        loss_s = f"{r.longevity_loss:.0f}pct" if r.longevity_loss is not None else ""
        return f"{colo_tag}Drop{loss_s}"
    if r.latency_ms is not None:
        return f"{colo_tag}{r.latency_ms:.0f}ms{anti_tag}{up_ok_tag}"
    return colo_tag.rstrip("_")


def save_results(
    results: List[ScanResult],
    output_dir: Path,
    filename_prefix: str = "clean_ips",
    max_latency_ms: float = 0,
    min_speed_mbps: float = 0,
    include_speed_errors: bool = False,
    vless_config: Optional[VlessConfig] = None,
) -> Tuple[Path, Path]:
    """Save results with independent ordering per stage and support per-port separation."""
    output_dir.mkdir(parents=True, exist_ok=True)
    ok = apply_result_filters(results, max_latency_ms=max_latency_ms, min_speed_mbps=min_speed_mbps)
    is_upload_check = is_upload_check_stage(filename_prefix, ok)
    is_full, is_speed, is_recheck, is_longevity = detect_stage_flags(filename_prefix, ok)

    sort_fn = output_sort_key(filename_prefix, ok)
    ok = sorted(ok, key=sort_fn)
    txt_path = output_dir / f"{filename_prefix}.txt"
    csv_path = output_dir / f"{filename_prefix}.csv"
    now = datetime.now().isoformat(timespec="seconds")

    lines: List[str] = []
    if not ok:
        has_filters = max_latency_ms > 0 or min_speed_mbps > 0
        has_any_ok = any(r.ok for r in results)
        if has_filters and has_any_ok:
            lines.append("No results matched the selected filters.")
        else:
            lines.append("No working endpoints were found.")
        if max_latency_ms > 0:
            lines.append(f"Max latency filter: {max_latency_ms} ms")
        if min_speed_mbps > 0:
            lines.append(f"Min speed filter: {min_speed_mbps} Mbps")
    else:
        if is_upload_check:
            lines.append(f"# Cloud Scanner {APP_VERSION} - Strict Heavy Upload Gate ({len(ok)} items) | {now}")
            lines.append("# Sequential exact-size upload verification against upload/packet-count throttling")
        elif is_full:
            lines.append(f"# Cloud Scanner {APP_VERSION} - Fully Tested Endpoints ({len(ok)} items) | {now}")
            lines.append("# Evaluated: Stability (Loss/Jitter) + Anti-Drop (DPI endurance) + Download & Upload speed")
        elif is_speed:
            lines.append(f"# Cloud Scanner {APP_VERSION} - Bandwidth Benchmarked Endpoints ({len(ok)} items) | {now}")
        elif is_longevity:
            lines.append(f"# Cloud Scanner {APP_VERSION} - Anti-Drop (DPI Endurance) Endpoints ({len(ok)} items) | {now}")
        elif is_recheck:
            lines.append(f"# Cloud Scanner {APP_VERSION} - Stability & Jitter Rechecked Endpoints ({len(ok)} items) | {now}")
        else:
            lines.append(f"# Cloud Scanner {APP_VERSION} - Initial Latency Scan Clean Endpoints ({len(ok)} items) | {now}")
        for r in ok:
            lines.append(
                _format_txt_line(
                    r,
                    is_full=is_full,
                    is_speed=is_speed,
                    is_longevity=is_longevity,
                    is_recheck=is_recheck,
                    is_upload_check=is_upload_check,
                    include_port_in_addr=True,
                    include_loc=True,
                    include_speed_errors=include_speed_errors,
                )
            )
    txt_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    with csv_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        if is_upload_check:
            w.writerow([
                "ip",
                "port",
                "ip_country",
                "ip_city",
                "ip_org",
                "ip_location",
                "upload_check_status",
                "strict_upload_mbps",
                "strict_upload_bytes",
                "strict_upload_duration_s",
                "baseline_ratio_pct",
                "latency_ms",
                "colo_code",
                "colo_location",
                "strict_upload_error",
                "tested_at",
            ])
            for r in ok:
                w.writerow([
                    r.ip,
                    r.port,
                    r.ip_country or "",
                    r.ip_city or "",
                    r.ip_org or "",
                    format_ip_location(r.ip_country, r.ip_city) if r.ip_country else "",
                    _fmt_strict_upload_status(r),
                    f"{r.strict_upload_mbps:.2f}" if r.strict_upload_mbps is not None else "",
                    r.strict_upload_bytes or "",
                    f"{r.strict_upload_duration:.3f}" if r.strict_upload_duration is not None else "",
                    f"{r.strict_upload_ratio * 100:.0f}" if r.strict_upload_ratio is not None else "",
                    f"{r.latency_ms:.1f}" if r.latency_ms is not None else "",
                    r.colo or "",
                    format_cf_colo(r.colo) if r.colo else "",
                    _clean_error_message(r.strict_upload_error),
                    now,
                ])
        elif is_full:
            w.writerow([
                "ip",
                "port",
                "ip_country",
                "ip_city",
                "ip_org",
                "ip_location",
                "download_mbps",
                "upload_mbps",
                "ttfb_ms",
                "latency_ms",
                "jitter_ms",
                "packet_loss_pct",
                "anti_drop_sustained",
                "anti_drop_loss_pct",
                "colo_code",
                "colo_location",
                "speed_bytes",
                "upload_bytes",
                "recheck_passed",
                "recheck_total",
                "status_code",
                "tested_at",
            ])
            for r in ok:
                w.writerow([
                    r.ip,
                    r.port,
                    r.ip_country or "",
                    r.ip_city or "",
                    r.ip_org or "",
                    format_ip_location(r.ip_country, r.ip_city) if r.ip_country else "",
                    f"{r.speed_mbps:.2f}" if r.speed_mbps is not None else "",
                    f"{r.upload_mbps:.2f}" if r.upload_mbps is not None else "",
                    f"{r.ttfb_ms:.1f}" if r.ttfb_ms is not None else "",
                    f"{r.latency_ms:.1f}" if r.latency_ms is not None else "",
                    f"{r.jitter_ms:.1f}" if r.jitter_ms is not None else "",
                    f"{r.packet_loss:.0f}" if r.packet_loss is not None else "",
                    str(r.sustained) if r.sustained is not None else "",
                    f"{r.longevity_loss:.0f}" if r.longevity_loss is not None else "",
                    r.colo or "",
                    format_cf_colo(r.colo) if r.colo else "",
                    r.download_bytes if r.speed_mbps is not None else "",
                    r.upload_bytes if r.upload_mbps is not None else "",
                    r.recheck_passed if r.recheck_total > 0 else "",
                    r.recheck_total if r.recheck_total > 0 else "",
                    r.status_code or "",
                    now,
                ])
        elif is_longevity:
            has_recheck_data = any(r.jitter_ms is not None for r in ok)
            if has_recheck_data:
                w.writerow([
                    "ip",
                    "port",
                    "ip_country",
                    "ip_city",
                    "ip_org",
                    "ip_location",
                    "anti_drop_sustained",
                    "anti_drop_loss_pct",
                    "latency_ms",
                    "jitter_ms",
                    "packet_loss_pct",
                    "colo_code",
                    "colo_location",
                    "status_code",
                    "tested_at",
                ])
                for r in ok:
                    w.writerow([
                        r.ip,
                        r.port,
                        r.ip_country or "",
                        r.ip_city or "",
                        r.ip_org or "",
                        format_ip_location(r.ip_country, r.ip_city) if r.ip_country else "",
                        str(r.sustained) if r.sustained is not None else "",
                        f"{r.longevity_loss:.0f}" if r.longevity_loss is not None else "",
                        f"{r.latency_ms:.1f}" if r.latency_ms is not None else "",
                        f"{r.jitter_ms:.1f}" if r.jitter_ms is not None else "",
                        f"{r.packet_loss:.0f}" if r.packet_loss is not None else "",
                        r.colo or "",
                        format_cf_colo(r.colo) if r.colo else "",
                        r.status_code or "",
                        now,
                    ])
            else:
                w.writerow([
                    "ip",
                    "port",
                    "ip_country",
                    "ip_city",
                    "ip_org",
                    "ip_location",
                    "anti_drop_sustained",
                    "anti_drop_loss_pct",
                    "latency_ms",
                    "colo_code",
                    "colo_location",
                    "status_code",
                    "tested_at",
                ])
                for r in ok:
                    w.writerow([
                        r.ip,
                        r.port,
                        r.ip_country or "",
                        r.ip_city or "",
                        r.ip_org or "",
                        format_ip_location(r.ip_country, r.ip_city) if r.ip_country else "",
                        str(r.sustained) if r.sustained is not None else "",
                        f"{r.longevity_loss:.0f}" if r.longevity_loss is not None else "",
                        f"{r.latency_ms:.1f}" if r.latency_ms is not None else "",
                        r.colo or "",
                        format_cf_colo(r.colo) if r.colo else "",
                        r.status_code or "",
                        now,
                    ])
        elif is_speed:
            has_recheck_data = any(r.jitter_ms is not None for r in ok)
            if has_recheck_data:
                w.writerow([
                    "ip",
                    "port",
                    "ip_country",
                    "ip_city",
                    "ip_org",
                    "ip_location",
                    "download_mbps",
                    "upload_mbps",
                    "ttfb_ms",
                    "latency_ms",
                    "jitter_ms",
                    "packet_loss_pct",
                    "colo_code",
                    "colo_location",
                    "speed_bytes",
                    "upload_bytes",
                    "speed_error",
                    "upload_error",
                    "tested_at",
                ])
                for r in ok:
                    w.writerow([
                        r.ip,
                        r.port,
                        r.ip_country or "",
                        r.ip_city or "",
                        r.ip_org or "",
                        format_ip_location(r.ip_country, r.ip_city) if r.ip_country else "",
                        f"{r.speed_mbps:.2f}" if r.speed_mbps is not None else "",
                        f"{r.upload_mbps:.2f}" if r.upload_mbps is not None else "",
                        f"{r.ttfb_ms:.1f}" if r.ttfb_ms is not None else "",
                        f"{r.latency_ms:.1f}" if r.latency_ms is not None else "",
                        f"{r.jitter_ms:.1f}" if r.jitter_ms is not None else "",
                        f"{r.packet_loss:.0f}" if r.packet_loss is not None else "",
                        r.colo or "",
                        format_cf_colo(r.colo) if r.colo else "",
                        r.download_bytes or "",
                        r.upload_bytes or "",
                        _clean_error_message(r.speed_error),
                        _clean_error_message(r.upload_error),
                        now,
                    ])
            else:
                w.writerow([
                    "ip",
                    "port",
                    "ip_country",
                    "ip_city",
                    "ip_org",
                    "ip_location",
                    "download_mbps",
                    "upload_mbps",
                    "ttfb_ms",
                    "colo_code",
                    "colo_location",
                    "speed_bytes",
                    "upload_bytes",
                    "speed_error",
                    "upload_error",
                    "tested_at",
                ])
                for r in ok:
                    w.writerow([
                        r.ip,
                        r.port,
                        r.ip_country or "",
                        r.ip_city or "",
                        r.ip_org or "",
                        format_ip_location(r.ip_country, r.ip_city) if r.ip_country else "",
                        f"{r.speed_mbps:.2f}" if r.speed_mbps is not None else "",
                        f"{r.upload_mbps:.2f}" if r.upload_mbps is not None else "",
                        f"{r.ttfb_ms:.1f}" if r.ttfb_ms is not None else "",
                        r.colo or "",
                        format_cf_colo(r.colo) if r.colo else "",
                        r.download_bytes or "",
                        r.upload_bytes or "",
                        _clean_error_message(r.speed_error),
                        _clean_error_message(r.upload_error),
                        now,
                    ])
        elif is_recheck:
            w.writerow([
                "ip",
                "port",
                "ip_country",
                "ip_city",
                "ip_org",
                "ip_location",
                "latency_ms",
                "jitter_ms",
                "packet_loss_pct",
                "anti_drop_sustained",
                "anti_drop_loss_pct",
                "colo_code",
                "colo_location",
                "recheck_passed",
                "recheck_total",
                "status_code",
                "tested_at",
            ])
            for r in ok:
                w.writerow([
                    r.ip,
                    r.port,
                    r.ip_country or "",
                    r.ip_city or "",
                    r.ip_org or "",
                    format_ip_location(r.ip_country, r.ip_city) if r.ip_country else "",
                    f"{r.latency_ms:.1f}" if r.latency_ms is not None else "",
                    f"{r.jitter_ms:.1f}" if r.jitter_ms is not None else "",
                    f"{r.packet_loss:.0f}" if r.packet_loss is not None else "",
                    str(r.sustained) if r.sustained is not None else "",
                    f"{r.longevity_loss:.0f}" if r.longevity_loss is not None else "",
                    r.colo or "",
                    format_cf_colo(r.colo) if r.colo else "",
                    r.recheck_passed if r.recheck_total > 0 else "",
                    r.recheck_total if r.recheck_total > 0 else "",
                    r.status_code or "",
                    now,
                ])
        else:
            w.writerow([
                "ip",
                "port",
                "ip_country",
                "ip_city",
                "ip_org",
                "ip_location",
                "latency_ms",
                "colo_code",
                "colo_location",
                "status_code",
                "tested_at",
            ])
            for r in ok:
                w.writerow([
                    r.ip,
                    r.port,
                    r.ip_country or "",
                    r.ip_city or "",
                    r.ip_org or "",
                    format_ip_location(r.ip_country, r.ip_city) if r.ip_country else "",
                    f"{r.latency_ms:.1f}" if r.latency_ms is not None else "",
                    r.colo or "",
                    format_cf_colo(r.colo) if r.colo else "",
                    r.status_code or "",
                    now,
                ])

    # Save ready-to-import VLESS links
    vless_path = output_dir / f"{filename_prefix}_vless.txt"
    if vless_config and ok:
        vless_lines = [
            make_vless_link(
                vless_config,
                r.ip,
                r.port,
                _format_vless_metric(r, is_speed=is_speed, is_full=is_full, is_longevity=is_longevity),
            )
            for r in ok
        ]
        vless_path.write_text("\n".join(vless_lines) + "\n", encoding="utf-8")
    elif not ok and vless_path.exists():
        vless_path.write_text("# No working endpoints found for this scan\n", encoding="utf-8")

    # Save per-port separated output files
    ports_found = sorted(set(r.port for r in ok))
    by_port_dir = output_dir / "by_port"
    if len(ports_found) > 1:
        by_port_dir.mkdir(parents=True, exist_ok=True)
        # Clean only this prefix's per-port files, not other stage prefixes (e.g. clean_ips vs clean_ips_full_tested)
        for stale in list(by_port_dir.glob(f"{filename_prefix}_port_*.txt")) + list(
            by_port_dir.glob(f"{filename_prefix}_vless_port_*.txt")
        ):
            try:
                stale.unlink()
            except OSError as exc:
                logger.debug("Failed unlinking stale by_port file %s: %s", stale, exc)
        for p in ports_found:
            port_results = [r for r in ok if r.port == p]
            port_txt = by_port_dir / f"{filename_prefix}_port_{p}.txt"
            port_lines = [
                _format_txt_line(
                    r,
                    is_full=is_full,
                    is_speed=is_speed,
                    is_longevity=is_longevity,
                    is_recheck=is_recheck,
                    is_upload_check=is_upload_check,
                    include_port_in_addr=False,
                    include_loc=False,
                    include_speed_errors=False,
                )
                for r in port_results
            ]
            port_txt.write_text("\n".join(port_lines) + "\n", encoding="utf-8")

            if vless_config:
                port_vless = by_port_dir / f"{filename_prefix}_vless_port_{p}.txt"
                port_vless_lines = [
                    make_vless_link(
                        vless_config,
                        r.ip,
                        r.port,
                        _format_vless_metric(r, is_speed=is_speed, is_full=is_full, is_longevity=is_longevity),
                    )
                    for r in port_results
                ]
                port_vless.write_text("\n".join(port_vless_lines) + "\n", encoding="utf-8")
    elif by_port_dir.exists():
        # Single-port or 0 working endpoints: clean stale per-port files for this specific prefix
        for stale in list(by_port_dir.glob(f"{filename_prefix}_port_*.txt")) + list(
            by_port_dir.glob(f"{filename_prefix}_vless_port_*.txt")
        ):
            try:
                stale.unlink()
            except OSError as exc:
                logger.debug("Failed unlinking stale by_port file %s: %s", stale, exc)

    return txt_path, csv_path


def save_recommended_configs(
    recs: List[SmartRecommendation],
    output_dir: Path,
) -> Optional[Path]:
    """Save smart recommendations to recommended_configs.txt."""
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        rec_path = output_dir / "recommended_configs.txt"
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        if not recs:
            rec_path.write_text(
                f"=== Cloudflare Clean-IP Smart Recommendations - {now_str} ===\n"
                "No recommended endpoints available for this scan run.\n",
                encoding="utf-8",
            )
            return rec_path
        lines = [
            f"=== Cloudflare Clean-IP Smart Recommendations - {now_str} ===",
            "Recommended endpoints ranked by stability, jitter, and download speed:\n",
        ]
        for rec in recs:
            lines.append(f"{rec.icon} {rec.category}")
            lines.append(f"   Endpoint: {rec.result.endpoint}")
            if rec.result.colo:
                lines.append(f"   Edge PoP: {format_cf_colo(rec.result.colo)}")
            lines.append(f"   Metrics:  {rec.reason}")
            if rec.vless_link:
                lines.append(f"   VLESS Link:\n   {rec.vless_link}\n")
            else:
                lines.append("")
        rec_path.write_text("\n".join(lines), encoding="utf-8")
        return rec_path
    except Exception as exc:
        logger.error(
            "Failed to save recommendations to %s: %s",
            rec_path if "rec_path" in locals() else output_dir,
            exc,
            exc_info=True,
        )
        return None


def save_scan_summary_report(
    results: List[ScanResult],
    output_dir: Path,
    vless_config: Optional[VlessConfig] = None,
    settings: Optional[AppSettings] = None,
    total_targets_count: int = 0,
    tcp_alive_count: int = 0,
    recommendations: Optional[List[SmartRecommendation]] = None,
    initial_ok_count: Optional[int] = None,
) -> Path:
    """Generate and persist a single, comprehensive scan summary report of all testing stages."""
    output_dir.mkdir(parents=True, exist_ok=True)
    report_file = output_dir / "scan_summary_report.txt"

    ok = [r for r in results if r.ok]
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    sep = "=" * 80
    sub_sep = "-" * 80

    lines = [
        sep,
        f"  CLOUD SCANNER {APP_VERSION} - COMPREHENSIVE SCAN SUMMARY REPORT",
        f"  Generated at: {now_str}  |  Telegram: {APP_CHANNEL}",
        sep,
        "",
        "1. CONFIGURATION & RUN METRICS",
        sub_sep,
    ]

    if vless_config:
        lines.append(f"  VLESS Remark : {vless_config.remark or '(None)'}")
        lines.append(f"  Target Server: {vless_config.host}:{vless_config.port}")
        masked_uuid = (vless_config.uuid[:8] + "...") if len(vless_config.uuid) > 8 else "***"
        lines.append(f"  UUID / User  : {masked_uuid}")
        proto = vless_config.query.get("type") or vless_config.query.get("network") or "tcp"
        sec = vless_config.query.get("security") or "tls"
        sni = vless_config.query.get("sni") or vless_config.host
        lines.append(f"  Transport    : {proto} over {sec} (SNI: {sni})")

    if settings:
        ports_str = ", ".join(str(p) for p in (settings.ports or [vless_config.port if vless_config else 443]))
        lines.append(f"  Ports Scanned: {ports_str}")
        lines.append(f"  Workers      : {settings.workers} scan / {settings.speed_workers} benchmark")
        lines.append(f"  Timeout      : {settings.timeout}s")
        lines.append(f"  Post-Scan    : {settings.post_scan_mode.upper()}")

    stage2_line = (
        f"  * Stage 2: Initial Xray scan working : {initial_ok_count} endpoints (filtered to {len(ok)})"
        if initial_ok_count is not None and initial_ok_count != len(ok)
        else f"  * Stage 2: Initial Xray scan working : {len(ok)} endpoints (saved to clean_ips.txt)"
    )
    lines.extend([
        "",
        "2. STAGE-BY-STAGE FUNNEL STATISTICS",
        sub_sep,
        f"  * Total candidate targets expanded   : {total_targets_count}",
        f"  * Stage 1: Fast TCP Pre-filter alive : {tcp_alive_count} (saved to tcp_alive_with_port.txt)",
        stage2_line,
    ])

    has_recheck = any(r.jitter_ms is not None for r in ok)
    has_longevity = any(r.sustained is not None for r in ok)
    has_speed = any(r.speed_mbps is not None for r in ok)
    has_strict_up = any(
        r.strict_upload_ok is not None or r.strict_upload_mbps is not None or bool(r.strict_upload_error)
        for r in ok
    )

    if has_recheck:
        recheck_pass = sum(1 for r in ok if r.recheck_passed and r.recheck_passed > 0)
        lines.append(f"  * Stage 3: Stability & Jitter recheck: {recheck_pass} endpoints passed")
    if has_longevity:
        sustain_count = sum(1 for r in ok if r.sustained is True)
        lines.append(f"  * Stage 4: Anti-Drop (DPI Endurance) : {sustain_count}/{len(ok)} sustained steady flow")
    if has_speed:
        speed_tested = [r for r in ok if r.speed_mbps is not None]
        top_dl = max((r.speed_mbps for r in speed_tested if r.speed_mbps is not None), default=0.0)
        has_any_ul = any(r.upload_mbps is not None for r in speed_tested)
        ul_str = f" | Top UL: {max((r.upload_mbps for r in speed_tested if r.upload_mbps is not None), default=0.0):.2f} Mbps" if has_any_ul else ""
        lines.append(f"  * Stage 5: Speed Benchmarks          : {len(speed_tested)} tested (Top DL: {top_dl:.2f} Mbps{ul_str})")
    if has_strict_up:
        up_tested = [
            r for r in ok
            if r.strict_upload_ok is not None or r.strict_upload_mbps is not None or bool(r.strict_upload_error)
        ]
        up_pass = sum(1 for r in up_tested if r.strict_upload_ok is True)
        up_429 = sum(1 for r in up_tested if r.strict_upload_ok is None and "429" in (r.strict_upload_error or ""))
        top_up = max((r.strict_upload_mbps for r in up_tested if r.strict_upload_mbps is not None), default=0.0)
        rl_str = f" | Rate-limited: {up_429}" if up_429 else ""
        lines.append(f"  * Stage 6: Strict Heavy Upload Gate  : {up_pass}/{len(up_tested)} passed (Top UL: {top_up:.2f} Mbps{rl_str})")

    lines.extend([
        "",
        "3. SMART RECOMMENDATIONS",
        sub_sep,
    ])
    if recommendations:
        for rec in recommendations:
            colo_str = f" ({format_cf_colo(rec.result.colo)})" if rec.result.colo else ""
            lines.append(f"  [{rec.category.upper()}] - {rec.icon}")
            lines.append(f"    Endpoint : {rec.result.endpoint}{colo_str}")
            lines.append(f"    Metrics  : {rec.reason}")
            if rec.vless_link:
                lines.append(f"    Link     : {rec.vless_link}")
            lines.append("")
    else:
        lines.append("  (No smart recommendations available for this scan run)")
        lines.append("")

    ep_w = max(26, max((len(r.endpoint) for r in ok), default=0) + 2)
    up_gate_col = f" {'UpGate':<11}" if has_strict_up else ""
    header_line = (
        f"  {'#':<4} {'Endpoint':<{ep_w}} {'Latency':<10} {'Jitter':<9} {'Loss%':<7} "
        f"{'Anti-Drop':<11} {'Download':<12} {'Upload':<11}{up_gate_col} PoP (Colo)"
    )
    lines.extend([
        "4. DETAILED ENDPOINT BENCHMARK TABLE",
        sub_sep,
        header_line,
        sub_sep,
    ])

    for i, r in enumerate(ok, 1):
        lat = f"{r.latency_ms:.1f}ms" if r.latency_ms is not None else "-"
        jit = f"{r.jitter_ms:.1f}ms" if r.jitter_ms is not None else "-"
        loss = f"{r.packet_loss:.0f}%" if r.packet_loss is not None else "-"
        ad = _fmt_summary_ad(r)
        dl = f"{r.speed_mbps:.2f}M" if r.speed_mbps is not None else "-"
        ul = f"{r.upload_mbps:.2f}M" if r.upload_mbps is not None else "-"
        up_gate = f" {_fmt_strict_upload_status(r):<11}" if has_strict_up else ""
        colo = format_cf_colo(r.colo) if r.colo else "-"
        lines.append(f"  {i:<4} {r.endpoint:<{ep_w}} {lat:<10} {jit:<9} {loss:<7} {ad:<11} {dl:<12} {ul:<11}{up_gate} {colo}")

    lines.extend([
        sub_sep,
        "",
        "5. OUTPUT FILES GUIDE",
        sub_sep,
        "  - scan_summary_report.txt        : Complete human-readable summary of all stages and statistics.",
        "  - tcp_alive_with_port.txt        : Endpoints (IP:Port) responsive to initial TCP connection.",
        "  - tcp_alive_ips.txt              : Unique IP addresses responsive to initial TCP connection.",
        "  - clean_ips.txt / .csv           : All responsive endpoints from initial latency scan.",
        "  - clean_ips_vless.txt            : VLESS links from initial latency scan.",
        "  - clean_ips_full_tested.txt      : Top endpoints with full stability, anti-drop, and speed benchmarks.",
        "  - clean_ips_full_tested_vless.txt: Configs customized with real speed and Anti-Drop metrics in remarks.",
        "  - recommended_configs.txt        : Curated configurations categorized for Gaming, Streaming, etc.",
        "  - by_port/                       : Results organized by individual port (when scanning multiple ports).",
        sep,
    ])

    report_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return report_file


class ResultExporter:
    """Class responsible for formatting and persisting scan results to disk."""

    def __init__(self, output_dir: Path):
        self.output_dir = output_dir

    def export(
        self,
        results: List[ScanResult],
        prefix: str = "clean_ips",
        max_latency_ms: float = 0,
        min_speed_mbps: float = 0,
        include_speed_errors: bool = False,
        vless_config: Optional[VlessConfig] = None,
    ) -> Tuple[Path, Path]:
        return save_results(
            results,
            self.output_dir,
            filename_prefix=prefix,
            max_latency_ms=max_latency_ms,
            min_speed_mbps=min_speed_mbps,
            include_speed_errors=include_speed_errors,
            vless_config=vless_config,
        )

    def export_recommendations(self, recs: List[SmartRecommendation]) -> Optional[Path]:
        return save_recommended_configs(recs, self.output_dir)

    def export_summary_report(
        self,
        results: List[ScanResult],
        vless_config: Optional[VlessConfig] = None,
        settings: Optional[AppSettings] = None,
        total_targets_count: int = 0,
        tcp_alive_count: int = 0,
        recommendations: Optional[List[SmartRecommendation]] = None,
        initial_ok_count: Optional[int] = None,
    ) -> Path:
        return save_scan_summary_report(
            results,
            self.output_dir,
            vless_config=vless_config,
            settings=settings,
            total_targets_count=total_targets_count,
            tcp_alive_count=tcp_alive_count,
            recommendations=recommendations,
            initial_ok_count=initial_ok_count,
        )

