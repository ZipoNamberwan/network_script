import argparse
import datetime as dt
import math
import os
import re
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

import paramiko

PING_TARGETS: Dict[str, str] = {
    "tiket": "tiket.com",
    "mikrotik": "10.35.0.1",
    "sd wan": "10.35.254.253",
}
DEFAULT_PING_DURATION_SECONDS = 600
DEFAULT_PING_INTERVAL_SECONDS = 1
DEFAULT_SSH_TIMEOUT_SECONDS = 8
DEFAULT_PROGRESS_INTERVAL_SECONDS = 15

AP_LIST = {
    "AP 1.1 Lobby NUP 5": "10.35.0.202",
    "AP 1.4 PST NUP 7": "10.35.3.6",
    "AP 2.4 Keuangan NUP 49": "10.35.3.24",
    "AP 2.1 Ruang Kepala NUP 3": "10.35.0.254",
    "AP 2.3 Kepegawaian NUP 12": "10.35.0.234",
    "AP 2.2 Bigram NUP 6": "10.35.0.157",
    "AP 2.6 Vicon Dalam NUP 4": "10.35.2.212",
    "AP 2.5 Vicon Luar": "10.35.3.34",
    "AP 2.7 UMUM": "10.35.0.107",
    "AP 3.1 Aula Dalam Sisi Utara NUP 45": "10.35.1.2",
    "AP 3.1A Aula Dalam Sisi Selatan NUP 18": "10.35.2.55",
    "AP 3.1B Ruang Garda NUP 10": "10.35.1.255",
    "AP 3.2 Lantai 3 Selatan NUP 46": "10.35.0.169",
    "AP 3.3 Lantai 3 Utara NUP 47": "10.35.0.110",
    "AP 3.4 Lantai 3 Tengah NUP 48": "10.35.2.155",
    "AP 3.5 Kabag Umum NUP 11": "10.35.0.159",
    "AP 4.2 Lantai 4 Luar NUP 9": "10.35.0.204",
}


def _load_dotenv(path: str = ".env") -> None:
    """Load KEY=VALUE pairs from a .env file into os.environ.

    - Does not override existing environment variables.
    - Supports simple quoted values.
    """
    if not os.path.exists(path):
        return

    try:
        with open(path, "r", encoding="utf-8") as f:
            for raw_line in f:
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                if "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key = key.strip()
                value = value.strip()
                if not key:
                    continue
                if (value.startswith('"') and value.endswith('"')) or (value.startswith("'") and value.endswith("'")):
                    value = value[1:-1]
                os.environ.setdefault(key, value)
    except Exception:
        # Don't fail just because .env couldn't be read.
        return


# Load credentials early so argparse defaults can pick them up.
_load_dotenv()


DEFAULT_SSH_USER = os.environ.get("SSH_USER", "")
DEFAULT_SSH_PASSWORD = os.environ.get("SSH_PASSWORD", "")

lock = threading.Lock()


def _parse_ping_output(output: str) -> Tuple[Optional[int], Optional[int], Optional[float], Optional[float]]:
    """Parse common ping summary output.

    Returns: (sent, recv, loss_percent, avg_ms)
    """
    sent: Optional[int] = None
    recv: Optional[int] = None
    loss: Optional[float] = None
    avg: Optional[float] = None

    m = re.search(
        r"(?P<sent>\d+)\s+packets\s+transmitted,\s+(?P<recv>\d+)\s+(?:packets\s+)?received.*?(?P<loss>\d+(?:\.\d+)?)%\s+packet\s+loss",
        output,
        flags=re.IGNORECASE | re.DOTALL,
    )
    if m:
        sent = int(m.group("sent"))
        recv = int(m.group("recv"))
        loss = float(m.group("loss"))

    rtt = re.search(
        r"(?:rtt|round-trip).*?=\s*[\d\.]+/(?P<avg>[\d\.]+)/[\d\.]+",
        output,
        flags=re.IGNORECASE | re.DOTALL,
    )
    if rtt:
        avg = float(rtt.group("avg"))

    # MikroTik RouterOS style summary, e.g.
    # sent=10 received=10 packet-loss=0% min-rtt=1ms avg-rtt=2ms max-rtt=3ms
    if sent is None or recv is None or loss is None:
        mt = re.search(
            r"sent=(?P<sent>\d+)\s+received=(?P<recv>\d+)\s+packet-loss=(?P<loss>\d+(?:\.\d+)?)%",
            output,
            flags=re.IGNORECASE,
        )
        if mt:
            sent = int(mt.group("sent"))
            recv = int(mt.group("recv"))
            loss = float(mt.group("loss"))

    if avg is None:
        mt_avg = re.search(r"avg-rtt=(?P<avg>\d+(?:\.\d+)?)ms", output, flags=re.IGNORECASE)
        if mt_avg:
            avg = float(mt_avg.group("avg"))

    return sent, recv, loss, avg


def _exec_remote_ping(
    ssh: paramiko.SSHClient,
    target_ip: str,
    *,
    interval_seconds: float,
    duration_seconds: Optional[float],
    count: Optional[int],
    ap_name: str,
    debug: bool,
    progress_interval_seconds: float,
) -> Tuple[str, str, int]:
    """Run ping on the remote host, trying a few common flag combinations."""

    max_capture_chars = 50_000

    def append_limited(existing: str, chunk: str) -> str:
        if not chunk:
            return existing
        combined = existing + chunk
        if len(combined) > max_capture_chars:
            combined = combined[-max_capture_chars:]
        return combined

    def run_once(cmd: str) -> Tuple[str, str, int]:
        _, stdout, stderr = ssh.exec_command(cmd)
        chan = stdout.channel

        start = time.monotonic()
        last_report = start

        out_text = ""
        err_text = ""

        if debug:
            with lock:
                print(f"{ap_name:35} DEBUG trying: {cmd}")

        while not chan.exit_status_ready():
            if chan.recv_ready():
                out_text = append_limited(out_text, chan.recv(4096).decode(errors="replace"))
            if chan.recv_stderr_ready():
                err_text = append_limited(err_text, chan.recv_stderr(4096).decode(errors="replace"))

            now = time.monotonic()
            if debug and progress_interval_seconds > 0 and (now - last_report) >= progress_interval_seconds:
                with lock:
                    elapsed = int(now - start)
                    print(f"{ap_name:35} ... running ({elapsed}s) cmd: {cmd}")
                last_report = now

            time.sleep(0.2)

        # Drain any remaining output
        while chan.recv_ready():
            out_text = append_limited(out_text, chan.recv(4096).decode(errors="replace"))
        while chan.recv_stderr_ready():
            err_text = append_limited(err_text, chan.recv_stderr(4096).decode(errors="replace"))

        exit_status = chan.recv_exit_status()

        combined = out_text
        if err_text:
            combined = (combined + "\n" if combined else "") + err_text
        return combined, cmd, exit_status

    candidates: List[str] = []

    interval_seconds = float(interval_seconds)
    interval_int = max(1, int(math.ceil(interval_seconds)))
    interval_ms = max(10, int(round(interval_seconds * 1000)))
    interval_mt = f"{interval_ms}ms"

    if duration_seconds is not None:
        dur_int = max(1, int(math.ceil(float(duration_seconds))))
        approx_count_float = max(1, int(math.ceil(float(duration_seconds) / max(interval_seconds, 0.001))))
        approx_count_int = max(1, int(math.ceil(float(duration_seconds) / max(float(interval_int), 1.0))))
        # Prefer sub-second interval attempts first (some devices clamp/deny fractional -i).
        candidates.extend(
            [
                # Linux/iputils (deadline)
                f"ping -q -i {interval_seconds} -w {dur_int} {target_ip}",
                f"ping -i {interval_seconds} -w {dur_int} {target_ip}",
                # Count-based variants can be more consistent across implementations
                f"ping -q -i {interval_seconds} -c {approx_count_float} {target_ip}",
                f"ping -i {interval_seconds} -c {approx_count_float} {target_ip}",
                # MikroTik RouterOS style (count-based, supports ms intervals)
                f"/ping address={target_ip} count={approx_count_float} interval={interval_mt}",
                f"/ping {target_ip} count={approx_count_float} interval={interval_mt}",
                f"ping address={target_ip} count={approx_count_float} interval={interval_mt}",
                f"ping {target_ip} count={approx_count_float} interval={interval_mt}",
                # Integer interval fallbacks
                f"ping -q -i {interval_int} -w {dur_int} {target_ip}",
                f"ping -i {interval_int} -w {dur_int} {target_ip}",
                f"ping -q -i {interval_int} -c {approx_count_int} {target_ip}",
                f"ping -i {interval_int} -c {approx_count_int} {target_ip}",
                # Last resort: no interval specified (often defaults to 1s)
                f"ping -q -w {dur_int} {target_ip}",
                f"ping -w {dur_int} {target_ip}",
                f"ping -q -c {approx_count_int} {target_ip}",
                f"ping -c {approx_count_int} {target_ip}",
            ]
        )
    else:
        if count is None:
            raise ValueError("Either duration_seconds or count must be provided")
        candidates.extend(
            [
                f"/ping address={target_ip} count={count} interval={interval_mt}",
                f"/ping {target_ip} count={count} interval={interval_mt}",
                f"ping address={target_ip} count={count} interval={interval_mt}",
                f"ping {target_ip} count={count} interval={interval_mt}",
                f"ping -q -i {interval_seconds} -c {count} {target_ip}",
                f"ping -i {interval_seconds} -c {count} {target_ip}",
                f"ping -q -i {interval_int} -c {count} {target_ip}",
                f"ping -i {interval_int} -c {count} {target_ip}",
                f"ping -q -c {count} {target_ip}",
                f"ping -c {count} {target_ip}",
            ]
        )

    if debug:
        with lock:
            print(
                f"{ap_name:35} DEBUG interval_seconds={interval_seconds} interval_int={interval_int} "
                f"interval_mt={interval_mt} duration_seconds={duration_seconds} count={count}"
            )
            print(f"{ap_name:35} DEBUG candidate_commands={len(candidates)}")

    last_output = ""
    last_cmd = ""
    last_status = 1
    for cmd in candidates:
        output, used_cmd, status = run_once(cmd)
        last_output, last_cmd, last_status = output, used_cmd, status

        sent, recv, loss, avg = _parse_ping_output(output)

        if debug and (sent is None and recv is None and loss is None and avg is None):
            first_line = ""
            stripped = output.strip()
            if stripped:
                first_line = stripped.splitlines()[0][:200]
            with lock:
                print(f"{ap_name:35} DEBUG rejected (exit={status}) {cmd} :: {first_line}")

        # Prefer outputs we can parse.
        if sent is not None or recv is not None or loss is not None or avg is not None:
            return output, used_cmd, status

        # Some ping variants return non-zero even with packet loss; still accept if it looks like a summary.
        if re.search(r"packets\s+transmitted", output, flags=re.IGNORECASE):
            return output, used_cmd, status
        if re.search(r"sent=\d+\s+received=\d+\s+packet-loss=", output, flags=re.IGNORECASE):
            return output, used_cmd, status

        if status == 0:
            return output, used_cmd, status

    return last_output, last_cmd, last_status


def _write_results_excel(results: List[Dict[str, Any]], output_path: str) -> None:
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Font
    except Exception as e:
        raise RuntimeError(
            "Missing dependency for Excel export. Install with: pip install openpyxl"
        ) from e

    wb = Workbook()
    ws = wb.active
    ws.title = "results"

    headers = [
        "ap_name",
        "ap_ip",
        "target_kind",
        "destination_address",
        "sent",
        "loss_percent",
        "received",
        "avg_rtt_ms",
        "used_command",
        "timestamp",
        "elapsed_seconds",
        "effective_interval_seconds",
        "note",
        "interval_seconds",
        "duration_seconds",
        "exit_status",
        "error",
        "output_snippet",
    ]
    ws.append(headers)
    for cell in ws[1]:
        cell.font = Font(bold=True)

    for row in results:
        ws.append([row.get(h) for h in headers])

    # Basic column sizing
    for col in range(1, len(headers) + 1):
        ws.column_dimensions[ws.cell(row=1, column=col).column_letter].width = 18

    width_overrides = {
        "ap_name": 36,
        "destination_address": 22,
        "used_command": 50,
        "error": 50,
        "output_snippet": 70,
    }
    for header, width in width_overrides.items():
        if header in headers:
            idx = headers.index(header) + 1
            ws.column_dimensions[ws.cell(row=1, column=idx).column_letter].width = width

    # Summary sheet
    ws2 = wb.create_sheet("summary")
    ws2["A1"] = "total_aps"
    ws2["B1"] = len({(r.get("ap_name"), r.get("ap_ip")) for r in results})
    ws2["A2"] = "total_checks"
    ws2["B2"] = len(results)
    ok = [r for r in results if not r.get("error")]
    ws2["A3"] = "successful"
    ws2["B3"] = len(ok)
    ws2["A4"] = "failed"
    ws2["B4"] = len(results) - len(ok)

    wb.save(output_path)


def _build_ping_targets(args: argparse.Namespace) -> List[Tuple[str, str]]:
    # Optional override to ping a single destination.
    if getattr(args, "ping_destination_address", None):
        return [("custom", args.ping_destination_address)]

    # Default: ping all targets in PING_TARGETS (in insertion order).
    if not PING_TARGETS:
        raise ValueError("PING_TARGETS is empty; add at least one target")

    targets: List[Tuple[str, str]] = []
    for key, value in PING_TARGETS.items():
        if not value or not str(value).strip():
            raise ValueError(f"PING_TARGETS[{key!r}] is empty")
        targets.append((str(key), str(value).strip()))

    return targets


def ping_target(
    ap_name: str,
    ap_ip: str,
    args: argparse.Namespace,
    target_kind: str,
    destination: str,
    scheduled_start_monotonic: Optional[float],
    results: List[Dict[str, Any]],
) -> None:
    ssh: Optional[paramiko.SSHClient] = None
    try:
        ssh = paramiko.SSHClient()
        ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        if args.debug:
            with lock:
                print(f"{ap_name:35} DEBUG connecting to {ap_ip} (timeout={args.ssh_timeout_seconds}s)")
        ssh.connect(
            ap_ip,
            username=args.ssh_user,
            password=args.ssh_pass,
            timeout=args.ssh_timeout_seconds,
        )
        if args.debug:
            with lock:
                print(f"{ap_name:35} DEBUG connected ({target_kind} -> {destination})")

        if scheduled_start_monotonic is not None:
            delay = scheduled_start_monotonic - time.monotonic()
            if delay > 0:
                time.sleep(delay)

        started_at = dt.datetime.now(dt.timezone.utc).astimezone()
        row: Dict[str, Any] = {
            "timestamp": started_at.strftime("%Y-%m-%d %H:%M:%S%z"),
            "elapsed_seconds": None,
            "effective_interval_seconds": None,
            "note": None,
            "ap_name": ap_name,
            "ap_ip": ap_ip,
            "target_kind": target_kind,
            "destination_address": destination,
            "interval_seconds": args.interval_seconds,
            "duration_seconds": args.duration_seconds,
            "sent": None,
            "received": None,
            "loss_percent": None,
            "avg_rtt_ms": None,
            "used_command": None,
            "exit_status": None,
            "error": None,
            "output_snippet": None,
        }

        output, used_cmd, exit_status = _exec_remote_ping(
            ssh,
            destination,
            interval_seconds=args.interval_seconds,
            duration_seconds=args.duration_seconds,
            count=args.count,
            ap_name=ap_name,
            debug=args.debug,
            progress_interval_seconds=args.progress_interval_seconds,
        )

        ended_at = dt.datetime.now(dt.timezone.utc).astimezone()
        row["elapsed_seconds"] = round((ended_at - started_at).total_seconds(), 3)

        sent, recv, loss, avg = _parse_ping_output(output)
        output_snippet = output.strip().replace("\r\n", "\n")
        if len(output_snippet) > 1500:
            output_snippet = output_snippet[:1500] + "..."

        ping_error: Optional[str] = None
        if sent is None and recv is None and loss is None and avg is None:
            ping_error = f"Ping output not recognized (exit_status={exit_status})"

        note: Optional[str] = None
        if sent is not None and row.get("elapsed_seconds") and sent > 0:
            eff = float(row["elapsed_seconds"]) / float(sent)
            row["effective_interval_seconds"] = round(eff, 6)

            if args.duration_seconds is not None and args.interval_seconds is not None:
                requested = float(args.interval_seconds)
                if requested < 1.0 and eff > (requested * 1.5):
                    note = (
                        f"Remote ping did not honor requested interval={requested}s; "
                        f"effective≈{round(eff, 3)}s. Device may not support fractional -i "
                        f"or requires privileges; try RouterOS /ping or use --interval-seconds 1."
                    )

        row.update(
            {
                "sent": sent,
                "received": recv,
                "loss_percent": loss,
                "avg_rtt_ms": avg,
                "used_command": used_cmd,
                "exit_status": exit_status,
                "error": ping_error,
                "note": note,
                "output_snippet": output_snippet,
            }
        )

        with lock:
            prefix = f"{ap_name:35} {target_kind:10} {destination:15}"
            if ping_error:
                print(f"{prefix} FAIL ({ping_error})")
            else:
                print(
                    f"{prefix} sent={sent if sent is not None else 'N/A'} "
                    f"recv={recv if recv is not None else 'N/A'} "
                    f"loss={loss if loss is not None else 'N/A'}% "
                    f"avg={avg if avg is not None else 'N/A'}ms"
                )
                if args.debug and note:
                    print(f"{prefix} NOTE {note}")

        with lock:
            results.append(row)

    except Exception as e:
        started_at = dt.datetime.now(dt.timezone.utc).astimezone()
        row: Dict[str, Any] = {
            "timestamp": started_at.strftime("%Y-%m-%d %H:%M:%S%z"),
            "elapsed_seconds": 0.0,
            "effective_interval_seconds": None,
            "note": None,
            "ap_name": ap_name,
            "ap_ip": ap_ip,
            "target_kind": target_kind,
            "destination_address": destination,
            "interval_seconds": args.interval_seconds,
            "duration_seconds": args.duration_seconds,
            "sent": None,
            "received": None,
            "loss_percent": None,
            "avg_rtt_ms": None,
            "used_command": None,
            "exit_status": None,
            "error": str(e),
            "output_snippet": None,
        }
        with lock:
            results.append(row)
            print(f"{ap_name:35} {target_kind:10} {destination:15} ERROR {e}")
    finally:
        try:
            if ssh is not None:
                ssh.close()
        except Exception:
            pass


def _build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Ping Mikrotik from multiple APs via SSH and export results.")
    p.add_argument(
        "--destination",
        "--ping-destination-address",
        dest="ping_destination_address",
        default=None,
        help="Optional: ping only a single destination from each AP (otherwise pings both internet + MikroTik).",
    )
    p.add_argument("--duration-seconds", type=float, default=DEFAULT_PING_DURATION_SECONDS)
    p.add_argument("--interval-seconds", type=float, default=DEFAULT_PING_INTERVAL_SECONDS)
    p.add_argument("--count", type=int, default=None, help="Optional: use packet count instead of duration")
    p.add_argument("--debug", action="store_true", help="Print debug/progress logs")
    p.add_argument(
        "--progress-interval-seconds",
        type=float,
        default=DEFAULT_PROGRESS_INTERVAL_SECONDS,
        help="How often to print 'still running' logs when --debug is enabled",
    )
    p.add_argument("--ssh-user", default=DEFAULT_SSH_USER)
    p.add_argument("--ssh-pass", default=DEFAULT_SSH_PASSWORD)
    p.add_argument("--ssh-timeout-seconds", type=float, default=DEFAULT_SSH_TIMEOUT_SECONDS)
    p.add_argument(
        "--output",
        default=None,
        help="Excel output path (.xlsx). Default: result/ping_results_YYYYmmdd_HHMMSS.xlsx",
    )
    return p


def main() -> int:
    args = _build_arg_parser().parse_args()

    if not args.ssh_user or not args.ssh_pass:
        print("Missing SSH credentials.")
        print("Set them in .env or environment variables:")
        print("  SSH_USER=...")
        print("  SSH_PASSWORD=...")
        print("Or pass via CLI: --ssh-user ... --ssh-pass ...")
        return 2

    # If user explicitly provides --count, ignore duration.
    if args.count is not None:
        args.duration_seconds = None

    try:
        ping_targets = _build_ping_targets(args)
    except Exception as e:
        print(f"Invalid target configuration: {e}")
        print("Examples:")
        print("  Edit PING_TARGETS at top of file")
        print("  Or set .env: MIKROTIK_IP=10.35.0.1 (used by PING_TARGETS['mikrotik'])")
        print("  Or run single target: python ping_ap_parallel.py --destination 8.8.8.8")
        return 2

    with lock:
        print("Targets:")
        for k, v in ping_targets:
            print(f"  - {k}: {v}")

    results: List[Dict[str, Any]] = []

    # Start all target pings at (roughly) the same time window.
    scheduled_start = time.monotonic() + 1.0

    threads = []
    for ap_name, ap_ip in AP_LIST.items():
        for target_kind, destination in ping_targets:
            t = threading.Thread(
                target=ping_target,
                args=(ap_name, ap_ip, args, target_kind, destination, scheduled_start, results),
                daemon=True,
            )
            t.start()
            threads.append(t)

    for t in threads:
        t.join()

    timestamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    script_dir = os.path.dirname(os.path.abspath(__file__))
    result_dir = os.path.join(script_dir, "result")
    os.makedirs(result_dir, exist_ok=True)
    default_output_path = os.path.join(result_dir, f"ping_results_{timestamp}.xlsx")
    output_path = args.output or default_output_path

    try:
        _write_results_excel(results, output_path)
        print(f"\n✅ All AP tests completed. Excel saved to: {output_path}")
    except Exception as e:
        print(f"\n✅ All AP tests completed. (Excel export failed: {e})")
        print("Install dependency with: pip install openpyxl")
        return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
