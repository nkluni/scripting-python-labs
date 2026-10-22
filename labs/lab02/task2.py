from __future__ import annotations

import argparse
import csv
import json
import logging
import re
import socket
import sys
import time
from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path

logger = logging.getLogger("lab02.scanner")

DEFAULT_TIMEOUT_SEC = 2.0

IPV4_PATTERN = re.compile(
    r"(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)"
)
IPV4_LIKE_PATTERN = re.compile(r"[\d.]+")
DOMAIN_PATTERN = re.compile(
    r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}"
)

COMMON_SERVICES = {
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "HTTP-Alt",
}


class Status(str, Enum):
    ONLINE = "ONLINE"
    OFFLINE = "OFFLINE"
    INVALID = "INVALID"


@dataclass
class ScanResult:
    host: str
    port: int | str
    service: str
    status: Status
    response_time_ms: float | None
    notes: str

    @property
    def response_text(self) -> str:
        if self.response_time_ms is not None:
            return f"{self.response_time_ms:.1f} ms"
        return "TIMEOUT" if "timed out" in self.notes else "-"


def is_valid_host(host: object) -> bool:
    if not isinstance(host, str):
        return False
    if IPV4_LIKE_PATTERN.fullmatch(host):
        return IPV4_PATTERN.fullmatch(host) is not None
    return host == "localhost" or DOMAIN_PATTERN.fullmatch(host) is not None


def is_valid_port(port: object) -> bool:
    return isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535


def service_name(port: object) -> str:
    if not is_valid_port(port):
        return "-"
    return COMMON_SERVICES.get(port) or _lookup_service(port)


def _lookup_service(port: int) -> str:
    try:
        return socket.getservbyport(port).upper()
    except OSError:
        return "unknown"


def load_targets(path: Path) -> list:
    if not path.is_file():
        raise FileNotFoundError(f"Файл не знайдено: {path}")
    suffix = path.suffix.lower()
    try:
        if suffix == ".json":
            with path.open(encoding="utf-8") as fh:
                data = json.load(fh)
        elif suffix == ".csv":
            with path.open(encoding="utf-8", newline="") as fh:
                data = list(csv.DictReader(fh))
        else:
            raise ValueError(
                f"Непідтримуваний формат файлу: {suffix or '(без розширення)'}"
            )
    except json.JSONDecodeError as exc:
        raise ValueError(f"Некоректний JSON у {path}: {exc}") from exc
    if not isinstance(data, list):
        raise TypeError("Очікується список цілей (масив об'єктів host/port)")
    return data


def _normalize_port(value: object) -> object:
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return value


def check_port(
    host: str, port: int, timeout: float
) -> tuple[Status, float | None, str]:
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            elapsed_ms = (time.perf_counter() - start) * 1000
        return Status.ONLINE, elapsed_ms, "OK"
    except TimeoutError:
        return Status.OFFLINE, None, "Connection timed out"
    except ConnectionRefusedError:
        return Status.OFFLINE, None, "Connection refused"
    except socket.gaierror:
        return Status.OFFLINE, None, "Name resolution failed"
    except OSError as exc:
        return Status.OFFLINE, None, f"Network error: {exc.strerror or exc}"


def scan_target(raw: object, timeout: float) -> ScanResult:
    if not isinstance(raw, dict) or "host" not in raw or "port" not in raw:
        return ScanResult(
            str(raw), "-", "-", Status.INVALID, None, "Entry needs host and port"
        )

    host = raw["host"]
    port = _normalize_port(raw["port"])
    errors = []
    if not is_valid_host(host):
        errors.append("Invalid host")
    if not is_valid_port(port):
        errors.append("Invalid port (1-65535)")
    if errors:
        return ScanResult(
            str(host), port, service_name(port), Status.INVALID, None, "; ".join(errors)
        )

    status, elapsed, notes = check_port(host, port, timeout)
    return ScanResult(host, port, service_name(port), status, elapsed, notes)


def log_result(result: ScanResult) -> None:
    target = f"{result.host}:{result.port}"
    if result.status is Status.ONLINE:
        logger.info("%s is ONLINE (%s)", target, result.response_text)
    elif result.status is Status.OFFLINE:
        logger.warning("%s is OFFLINE: %s", target, result.notes)
    else:
        logger.warning("%s skipped: %s", target, result.notes)


def print_table(results: list[ScanResult]) -> None:
    header = f"{'Target Host':<26}{'Port':<7}{'Service':<12}{'Status':<9}{'Response Time':<15}Notes"
    print(header)
    print("-" * 90)
    for r in results:
        print(
            f"{r.host:<26}{r.port!s:<7}{r.service:<12}{r.status.value:<9}"
            f"{r.response_text:<15}{r.notes}"
        )


def print_statistics(results: list[ScanResult]) -> None:
    total = len(results)

    def line(label: str, count: int) -> str:
        pct = count / total * 100 if total else 0.0
        return f"{label:<14}: {count} ({pct:.1f}%)"

    print("\n=== Scan Statistics ===")
    print(f"{'Total Scanned':<14}: {total}")
    for status in (Status.ONLINE, Status.OFFLINE, Status.INVALID):
        count = sum(1 for r in results if r.status is status)
        print(line(status.value.capitalize(), count))


def write_csv(results: list[ScanResult], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fields = ["host", "port", "service", "status", "response_time_ms", "notes"]
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        for r in results:
            row = asdict(r)
            row["status"] = r.status.value
            row["response_time_ms"] = (
                "" if r.response_time_ms is None else f"{r.response_time_ms:.1f}"
            )
            writer.writerow(row)


def positive_float(value: str) -> float:
    try:
        number = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"{value!r} не є числом") from exc
    if number <= 0:
        raise argparse.ArgumentTypeError("значення має бути додатним")
    return number


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--targets", type=Path, required=True, help="JSON/CSV зі списком host/port"
    )
    parser.add_argument(
        "--timeout",
        type=positive_float,
        default=DEFAULT_TIMEOUT_SEC,
        help=f"таймаут з'єднання в секундах (типово {DEFAULT_TIMEOUT_SEC})",
    )
    parser.add_argument("--out-csv", type=Path, help="файл для CSV-звіту")
    parser.add_argument("--verbose", action="store_true", help="докладний лог (DEBUG)")


def run(args: argparse.Namespace) -> int:
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="[%(levelname)s] %(message)s",
        stream=sys.stdout,
        force=True,
    )
    logger.info(
        "Starting service availability scan from target list %s...", args.targets
    )
    try:
        targets = load_targets(args.targets)
    except (OSError, ValueError, TypeError) as exc:
        logger.error("%s", exc)
        return 2

    results = []
    for raw in targets:
        logger.debug("Checking %r", raw)
        result = scan_target(raw, args.timeout)
        log_result(result)
        results.append(result)

    print()
    print_table(results)
    print_statistics(results)

    if args.out_csv is not None:
        try:
            write_csv(results, args.out_csv)
        except OSError as exc:
            logger.error("Не вдалося записати %s: %s", args.out_csv, exc)
            return 2
        logger.info("Detailed scan report saved to %s", args.out_csv)
    return 0
