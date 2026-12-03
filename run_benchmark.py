#!/usr/bin/env python3
"""Measure local Kubernetes manifest scans and package the resulting evidence."""
import argparse
import csv
import hashlib
import json
import os
import platform
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import time
from datetime import datetime, timezone

BASE = Path(__file__).resolve().parent
VARIANTS = ("vulnerable", "hardened")
TOOLS = ("checkov", "kubescape")


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def run(command, env, timeout):
    start = time.perf_counter()
    try:
        result = subprocess.run(command, env=env, capture_output=True, timeout=timeout)
        elapsed = time.perf_counter() - start
        return result.returncode, result.stdout, result.stderr, elapsed
    except subprocess.TimeoutExpired as error:
        return 124, error.stdout or b"", (error.stderr or b"") + b"\nTimeout\n", time.perf_counter() - start


def validate_report(tool, report):
    if tool == "kubescape":
        return isinstance(report, dict) and bool(report.get("results"))
    scans = report if isinstance(report, list) else [report]
    return any(
        isinstance(scan, dict)
        and scan.get("check_type") == "kubernetes"
        and isinstance(scan.get("results"), dict)
        and any(scan["results"].get(key) for key in ("passed_checks", "failed_checks", "skipped_checks"))
        and not scan["results"].get("parsing_errors")
        and not scan.get("summary", {}).get("parsing_errors")
        for scan in scans
    )


def environment_details():
    info = {"os": platform.platform(), "architecture": platform.machine(),
            "python": platform.python_version(), "logical_cpu_count": os.cpu_count()}
    for file, label, key in (("/proc/cpuinfo", "model name", "cpu_model"),
                             ("/proc/meminfo", "MemTotal", "visible_memory")):
        path = Path(file)
        if path.is_file():
            match = re.search(rf"^{label}\s*:\s*(.+)$", path.read_text(), re.MULTILINE)
            if match:
                info[key] = match[1]
    return info


def manifest_hashes():
    return {
        str(path.relative_to(BASE)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted((BASE / "benchmark").rglob("*")) if path.is_file()
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--runs", type=int, default=10)
    parser.add_argument("--smoke", action="store_true", help="Run one preliminary scan per tool and dataset.")
    parser.add_argument("--artifacts", type=Path, default=BASE / "policies")
    parser.add_argument("--timeout", type=int, default=180)
    args = parser.parse_args()
    if args.runs < 2 or args.timeout < 1:
        parser.error("--runs must be at least 2 and --timeout must be positive.")

    executables = {tool: shutil.which(tool) for tool in TOOLS}
    missing = [tool for tool, executable in executables.items() if not executable]
    if missing:
        parser.error("Install the missing tools: " + ", ".join(missing))
    artifacts = args.artifacts.resolve()
    if not artifacts.is_dir() or not any(path.is_file() for path in artifacts.rglob("*")):
        parser.error("Download local Kubescape policies first: kubescape download artifacts --output ./policies")

    env = os.environ.copy()
    for key in ("BC_API_KEY", "PRISMA_API_URL", "CKV_CONFIG_FILE"):
        env.pop(key, None)
    env["PYTHONIOENCODING"] = "utf-8"
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    name = ("on-kontrol-" if args.smoke else "bim525-sonuclar-") + timestamp
    output = BASE / "olcumler" / name
    output.mkdir(parents=True)
    versions = {}
    for tool, option in (("checkov", "--version"), ("kubescape", "version")):
        code, stdout, stderr, _ = run([executables[tool], option], env, args.timeout)
        if code != 0:
            raise SystemExit(f"{tool} version check failed: {stderr.decode(errors='replace')}")
        versions[tool] = (stdout + stderr).decode(errors="replace").strip()

    commands = {
        ("checkov", variant): [
            executables["checkov"], "--directory", str(BASE / "benchmark" / variant),
            "--framework", "kubernetes", "--skip-download", "--skip-results-upload",
            "--output", "json", "--soft-fail",
        ] for variant in VARIANTS
    }
    commands.update({
        ("kubescape", variant): [
            executables["kubescape"], "scan", str(BASE / "benchmark" / variant),
            "--use-artifacts-from", str(artifacts), "--keep-local",
            "--format", "json", "--format-version", "v2", "--verbose",
        ] for variant in VARIANTS
    })
    shutil.copyfile(BASE / "benchmark" / "ground_truth.csv", output / "ground_truth.csv")
    write_json(output / "environment.json", {
        "timestamp_utc": timestamp, "machine": environment_details(), "versions": versions,
        "runs_per_combination": 0 if args.smoke else args.runs,
        "warmups_per_combination": 1,
        "commands": {"/".join(key): value for key, value in commands.items()},
        "inputs_sha256": manifest_hashes(),
        "kubescape_artifacts_sha256": {
            str(path.relative_to(artifacts)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted(artifacts.rglob("*")) if path.is_file()
        },
    })
    fields = ("variant", "tool", "repetition", "elapsed_seconds", "exit_code", "valid_json_report", "report_file")
    groups = {key: [] for key in commands}
    with (output / "timings.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for repetition in range(1 if args.smoke else args.runs + 1):
            variants = VARIANTS if repetition % 2 == 0 else VARIANTS[::-1]
            for index, variant in enumerate(variants):
                tools = TOOLS if (repetition + index) % 2 == 0 else TOOLS[::-1]
                for tool in tools:
                    label = f"{tool}_{variant}_{repetition:02}"
                    report_path = output / f"{label}.json"
                    command = commands[(tool, variant)] + (
                        ["--output", str(report_path)] if tool == "kubescape" else []
                    )
                    code, stdout, stderr, elapsed = run(command, env, args.timeout)
                    (output / f"{label}.stderr.txt").write_bytes(stderr)
                    if tool == "checkov":
                        report_path.write_bytes(stdout)
                    else:
                        (output / f"{label}.stdout.txt").write_bytes(stdout)
                    try:
                        valid = validate_report(tool, json.loads(report_path.read_bytes()))
                    except (OSError, ValueError):
                        valid = False
                    accepted = valid and (code == 0 or (tool == "kubescape" and code == 1))
                    writer.writerow(dict(zip(fields, (variant, tool, repetition, f"{elapsed:.6f}",
                                                      code, valid, report_path.name))))
                    stream.flush()
                    print(f"{tool} {variant} {repetition:02}: {elapsed:.3f} s (exit={code}, report={valid})", flush=True)
                    if not accepted:
                        raise SystemExit(f"Tarama doğrulanamadı. Terminal çıktısını veya {output / (label + '.stderr.txt')} dosyasını gönder.")
                    if repetition:
                        groups[(tool, variant)].append(elapsed)

    if args.smoke:
        print("Ön kontrol tamamlandı. Asıl ölçüm: python3 run_benchmark.py --runs 10")
        return
    summary = []
    for (tool, variant), values in groups.items():
        q1, _, q3 = statistics.quantiles(values, n=4, method="inclusive")
        summary.append({"tool": tool, "variant": variant, "n": len(values),
                        "median_seconds": statistics.median(values), "q1_seconds": q1,
                        "q3_seconds": q3, "iqr_seconds": q3 - q1,
                        "minimum_seconds": min(values), "maximum_seconds": max(values)})
    write_json(output / "timing_summary.json", summary)
    archive = shutil.make_archive(str(BASE / name), "zip", root_dir=output)
    print(f"Tamamlandı. Yüklenecek dosya: {archive}")
    

if __name__ == "__main__":
    main()
