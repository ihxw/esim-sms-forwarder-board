#!/usr/bin/env python3
"""Configure the SMS Forwarder Board's Wi-Fi over USB on Linux."""

import argparse
import contextlib
import getpass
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


def request(fd, command, timeout=12):
    outgoing = memoryview(("FACTORY WIFI " + command + "\n").encode("ascii"))
    deadline = time.monotonic() + timeout
    while outgoing:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([], [fd], [], remaining)[1]:
            raise TimeoutError("USB 串口写入超时")
        outgoing = outgoing[os.write(fd, outgoing):]

    buffer = bytearray()
    while time.monotonic() < deadline:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
            break
        buffer.extend(os.read(fd, 4096))
        while b"\n" in buffer:
            line, _, buffer = buffer.partition(b"\n")
            _, marker, payload = line.partition(b"@@WIFI:")
            if marker:
                result = json.loads(payload)
                if not result.get("ok"):
                    raise RuntimeError(result.get("message", "设备未接受请求"))
                return result
        if len(buffer) > 16 * 1024:
            buffer.clear()
    raise TimeoutError("设备没有返回 USB 配网响应")


def print_status(status):
    if status["connected"]:
        print(f"设备已连接 Wi-Fi，管理地址 http://{status['ip']}")
    else:
        print("设备未连上 Wi-Fi")
    if status["ap"]:
        print(f"配网热点已启用，地址 http://{status['apIp']}，已连接客户端 {status['apClients']}")


def scan(fd):
    result = request(fd, "SCAN")
    deadline = time.monotonic() + 25
    while result["state"] == "scanning" and time.monotonic() < deadline:
        time.sleep(0.8)
        result = request(fd, "SCAN STATUS")
    if result["state"] != "complete":
        raise RuntimeError("设备未完成 Wi-Fi 扫描")
    networks = sorted(result["networks"], key=lambda item: item["rssi"], reverse=True)
    if not networks:
        print("设备没有扫描到可显示的 Wi-Fi 网络")
    for network in networks:
        print(f"{network['ssid']}  信道 {network['channel']}  {network['rssi']} dBm")


def connect(fd, operation):
    if not sys.stdin.isatty():
        raise RuntimeError("请在本机交互式终端运行 connect")
    ssid = input("2.4 GHz Wi-Fi 名称：").encode("utf-8")
    password = getpass.getpass("Wi-Fi 密码（开放网络直接回车）：").encode("utf-8")
    if not 1 <= len(ssid) <= 32 or len(password) > 64 or b"\0" in ssid + password:
        raise ValueError("Wi-Fi 名称或密码长度无效")

    request(fd, f"{operation} {ssid.hex()} {password.hex() or '-'}")
    print("设备正在测试连接，测试成功后将保存并切换网络。", flush=True)
    deadline = time.monotonic() + 55
    status = {}
    while time.monotonic() < deadline:
        status = request(fd, "STATUS")
        if status["job"]["done"]:
            if operation != "CONNECT" and status["job"].get("trace"):
                print("连接诊断", json.dumps(status["job"]["trace"], ensure_ascii=False))
                operation = "CONNECT"
            if not status["job"]["saved"]:
                raise RuntimeError(status["job"]["message"])
            if status["connected"]:
                print_status(status)
                return
        time.sleep(1)
    if status.get("job", {}).get("saved"):
        raise TimeoutError("配置已经保存，设备仍未取得当前 IP，请稍后运行 status")
    raise TimeoutError("设备未返回配网结果，请稍后运行 status")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("status", "scan", "connect"))
    parser.add_argument("--port", default="/dev/ttyACM0")
    diagnostics = parser.add_mutually_exclusive_group()
    diagnostics.add_argument("--trace", action="store_true", help="记录指定接入点的管理帧计数")
    diagnostics.add_argument("--legacy", action="store_true", help="使用 802.11b/g 并记录管理帧计数")
    args = parser.parse_args()
    if args.action != "connect" and (args.trace or args.legacy):
        parser.error("诊断选项仅适用于 connect")
    try:
        with serial_port(args.port) as fd:
            status = request(fd, "STATUS")
            if args.action == "status":
                print_status(status)
            elif args.action == "scan":
                scan(fd)
            else:
                operation = "LEGACY" if args.legacy else ("TRACE" if args.trace else "CONNECT")
                connect(fd, operation)
    except (OSError, RuntimeError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
