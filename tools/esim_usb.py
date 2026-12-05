#!/usr/bin/env python3
"""Provision and inspect eSIM profiles on the SMS Forwarder Board over USB serial."""

import argparse
import contextlib
import json
import os
import select
import sys
import termios
import time
import tty


@contextlib.contextmanager
def serial_port(path):
    fd = os.open(path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    saved = termios.tcgetattr(fd)
    try:
        tty.setraw(fd)
        options = termios.tcgetattr(fd)
        options[4] = options[5] = termios.B115200
        termios.tcsetattr(fd, termios.TCSANOW, options)
        termios.tcflush(fd, termios.TCIFLUSH)
        yield fd
    finally:
        termios.tcsetattr(fd, termios.TCSANOW, saved)
        os.close(fd)


def send_command(fd, command, marker, timeout=20, verbose=False):
    outgoing = memoryview((command + "\n").encode("utf-8"))
    deadline = time.monotonic() + timeout
    while outgoing:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([], [fd], [], remaining)[1]:
            raise TimeoutError("USB 串口写入超时")
        outgoing = outgoing[os.write(fd, outgoing):]

    marker_bytes = marker.encode("ascii")
    buffer = bytearray()
    while time.monotonic() < deadline:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
            break
        buffer.extend(os.read(fd, 4096))
        while b"\n" in buffer:
            line, _, buffer = buffer.partition(b"\n")
            _, found, payload = line.partition(marker_bytes)
            if found:
                return json.loads(payload.decode("utf-8", errors="replace"))
            if verbose:
                text = line.decode("utf-8", errors="replace").strip()
                if text:
                    print(f"[ESP32] {text}", flush=True)
        if len(buffer) > 32 * 1024:
            buffer.clear()
    raise TimeoutError(f"等待设备返回 {marker} 超时")


def do_probe(fd, verbose=False):
    status = send_command(fd, "FACTORY STATUS", "@@FACTORY:", timeout=10, verbose=verbose)
    probe = send_command(fd, "FACTORY ESIM", "@@ESIM_PROBE:", timeout=30, verbose=verbose)
    print(json.dumps({"status": status, "esimProbe": probe}, ensure_ascii=False, indent=2))
    return 0 if probe.get("eidReadable") else 1


def do_profiles(fd, verbose=False):
    data = send_command(fd, "FACTORY ESIM PROFILES", "@@ESIM_PROFILES:", timeout=30, verbose=verbose)
    print(json.dumps(data, ensure_ascii=False, indent=2))
    return 0 if data.get("ok") else 1


def do_delete(fd, target, verbose=False):
    res = None
    for _ in range(15):
        res = send_command(fd, f"FACTORY ESIM DELETE {target.strip()}", "@@ESIM_DELETE:", timeout=30, verbose=verbose)
        if res.get("ok"):
            break
        msg = res.get("message", "")
        if "其他任务" in msg or "模组忙" in msg:
            time.sleep(1.0)
            continue
        break
    print(json.dumps(res or {"ok": False, "message": "无响应"}, ensure_ascii=False, indent=2))
    return 0 if res and res.get("ok") else 1


def do_download(fd, activation, confirmation="", timeout=180, verbose=False):
    cmd = f"FACTORY ESIM DOWNLOAD {activation.strip()}"
    if confirmation:
        cmd += f" {confirmation.strip()}"
    start = None
    for attempt in range(15):
        start = send_command(fd, cmd, "@@ESIM_DL:", timeout=15, verbose=verbose)
        if start.get("ok"):
            break
        msg = start.get("message", "")
        if "其他任务" in msg or "模组忙" in msg:
            time.sleep(1.0)
            continue
        break
    if not start or not start.get("ok"):
        print(f"启动失败: {start.get('message', start) if start else '无响应'}", file=sys.stderr)
        return start or {"ok": False, "installed": False, "message": "无响应"}
    last_msg = start.get("message", "")
    print(f"  [start] {last_msg}", flush=True)

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        time.sleep(1.5)
        try:
            st = send_command(fd, "FACTORY ESIM STATUS", "@@ESIM_DL:", timeout=10, verbose=verbose)
        except TimeoutError:
            continue
        msg = st.get("message", "")
        phase = st.get("phase", "")
        if msg != last_msg:
            print(f"  [{phase}] {msg}", flush=True)
            last_msg = msg
        if not st.get("active") and st.get("done"):
            return st
    raise TimeoutError("eSIM 写入超时")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", default="/dev/ttyACM0")
    parser.add_argument("-v", "--verbose", action="store_true")
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("probe", help="检测模组与 eUICC 状态")
    sub.add_parser("profiles", help="读取 eUICC 中已安装的 Profile 列表")
    rm = sub.add_parser("delete", help="删除指定的 eSIM Profile（支持 AID 或 ICCID；当前启用中的 Profile 会先停用再删除）")
    rm.add_argument("target", help="Profile ID（32 位 AID）或 ICCID")
    rm.add_argument("-y", "--yes", action="store_true", help="跳过交互确认直接删除")
    sub.add_parser("modem-reset", help="硬重启蜂窝模组")
    sub.add_parser("data-check", help="执行安全模式蜂窝数据联网检测（不操作 CGACT）")
    dl = sub.add_parser("download", help="写入单个 eSIM 激活码或 Apple eSIM 链接")
    dl.add_argument("activation", help="LPA:1$... 或 https://esimsetup.apple.com/...")
    dl.add_argument("--confirm", default="", help="运营商确认码（可选）")
    dl.add_argument("--timeout", type=int, default=180)
    batch = sub.add_parser("batch", help="批量尝试写入多个 eSIM 链接")
    batch.add_argument("links", nargs="+", help="一个或多个链接，或 @文件路径")
    batch.add_argument("--stop-on-success", action="store_true", help="成功写入一个后即停止")
    batch.add_argument("--timeout", type=int, default=180)

    args = parser.parse_args()
    try:
        with serial_port(args.port) as fd:
            if args.action == "probe":
                return do_probe(fd, args.verbose)
            if args.action == "profiles":
                return do_profiles(fd, args.verbose)
            if args.action == "delete":
                if not args.yes:
                    if not sys.stdin.isatty():
                        print("错误: 非交互模式下删除 eSIM Profile 请传入 --yes 确认", file=sys.stderr)
                        return 1
                    answer = input(f"确认永久删除 eSIM Profile ({args.target})？此操作不可恢复，输入 yes 继续: ").strip()
                    if answer.lower() != "yes":
                        print("已取消删除")
                        return 1
                return do_delete(fd, args.target, args.verbose)
            if args.action == "modem-reset":
                res = send_command(fd, "FACTORY MODEM RESET", "@@MODEM_RESET:", timeout=35, verbose=args.verbose)
                print(json.dumps(res, ensure_ascii=False, indent=2))
                return 0 if res.get("ok") else 1
            if args.action == "data-check":
                res = None
                for _ in range(15):
                    res = send_command(fd, "FACTORY DATA CHECK", "@@DATA_CHECK:", timeout=35, verbose=args.verbose)
                    if res.get("ok"):
                        break
                    msg = res.get("message", "")
                    if "其他" in msg or "模组忙" in msg:
                        time.sleep(1.0)
                        continue
                    break
                print(json.dumps(res, ensure_ascii=False, indent=2))
                return 0 if res and res.get("ok") else 1
            if args.action == "download":
                res = do_download(fd, args.activation, args.confirm, args.timeout, args.verbose)
                print(json.dumps(res, ensure_ascii=False, indent=2))
                return 0 if res.get("installed") else 1
            if args.action == "batch":
                urls = []
                for item in args.links:
                    if item.startswith("@"):
                        with open(item[1:], "r", encoding="utf-8") as fh:
                            urls.extend(line.strip() for line in fh if line.strip() and not line.strip().startswith("#"))
                    else:
                        urls.append(item.strip())
                results = []
                for idx, url in enumerate(urls, 1):
                    print(f"\n[{idx}/{len(urls)}] {url}", flush=True)
                    res = do_download(fd, url, timeout=args.timeout, verbose=args.verbose)
                    results.append({"url": url, "installed": bool(res.get("installed")), "message": res.get("message", "")})
                    if res.get("installed") and args.stop_on_success:
                        break
                print("\n=== SUMMARY ===")
                print(json.dumps(results, ensure_ascii=False, indent=2))
                return 0 if any(r["installed"] for r in results) else 1
    except (OSError, RuntimeError, TimeoutError, ValueError) as exc:
        print(f"错误: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
