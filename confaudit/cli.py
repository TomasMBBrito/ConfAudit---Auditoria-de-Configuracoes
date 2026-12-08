"""CLI: python -m confaudit scan FICHEIRO [--service sshd|nginx] [--format text|json]"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import engine, report
from .parsers import nginx, sshd


def detect_service(path: Path) -> str:
    text = path.read_text(encoding="utf-8", errors="ignore")
    if "nginx" in path.name.lower() or "server {" in text or "http {" in text:
        return "nginx"
    return "sshd"


def scan(path: Path, service: str | None = None):
    service = service or detect_service(path)
    contexts = sshd.parse(path) if service == "sshd" else nginx.parse(path)
    return engine.evaluate(contexts)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="confaudit", description="Auditor estático de OpenSSH e Nginx")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="auditar um ficheiro de configuração")
    s.add_argument("file", type=Path)
    s.add_argument("--service", choices=["sshd", "nginx"])
    s.add_argument("--format", choices=["text", "json"], default="text")
    args = p.parse_args(argv)

    findings = scan(args.file, args.service)
    out = report.to_json if args.format == "json" else report.to_text
    print(out(findings, str(args.file)))
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
