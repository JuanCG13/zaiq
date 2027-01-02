#!/usr/bin/env python3
"""Minimal loopback-to-docker0 TCP relay for Harbor Docker containers -> host Strata proxy.

Strata Blue-Green proxy binds strictly to 127.0.0.1:8004 on the host. Standard Docker
bridge containers cannot reach host loopback directly, so this relay binds ONLY to a
loopback or local Docker bridge IPv4 (never 0.0.0.0, ::, ::ffff:0.0.0.0, LAN, or multicast)
and forwards TCP bytes strictly to a host loopback target while preserving end-to-end
HTTP Bearer authentication enforced by Strata.
"""

from __future__ import annotations

import argparse
import asyncio
import errno
import ipaddress
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys

_RE_IPV4 = re.compile(r"\binet\s+(\d+\.\d+\.\d+\.\d+)/\d+")
_DOCKER_BRIDGE_NET = ipaddress.ip_network("172.16.0.0/12")


def detect_docker_bridge_ipv4(interface: str = "docker0") -> str:
    """Return the host IPv4 address of the local Docker bridge interface."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", interface):
        raise ValueError(f"invalid interface name: {interface!r}")
    proc = subprocess.run(
        ["ip", "-4", "-o", "addr", "show", "dev", interface],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode == 0:
        m = _RE_IPV4.search(proc.stdout)
        if m:
            return m.group(1)
    raise RuntimeError(
        f"could not detect IPv4 address for interface {interface!r}; pass --bind explicitly"
    )


def validate_bind_host(host: str, *, allowed_bridge_ips: set[str] | None = None) -> str:
    """Reject wildcard, IPv4-mapped IPv6, multicast, public, and arbitrary LAN bind addresses."""
    ip = ipaddress.ip_address(host)
    if getattr(ip, "ipv4_mapped", None) is not None:
        raise ValueError(f"refusing IPv4-mapped IPv6 bind address {host!r}")
    if ip.is_unspecified or ip.is_multicast:
        raise ValueError(f"refusing wildcard/multicast bind address {host!r}")
    if ip.is_loopback:
        return str(ip)
    if ip.is_reserved:
        raise ValueError(f"refusing reserved bind address {host!r}")
    if isinstance(ip, ipaddress.IPv4Address):
        if allowed_bridge_ips and str(ip) in allowed_bridge_ips and ip.is_private:
            return str(ip)
        if ip in _DOCKER_BRIDGE_NET:
            return str(ip)
    raise ValueError(
        f"refusing bind address {host!r}; bind strictly to loopback or local Docker bridge IPv4"
    )


def validate_upstream_host(host: str) -> str:
    """Allow forwarding strictly to host loopback (never IPv4-mapped IPv6) to prevent open-relay SSRF."""
    ip = ipaddress.ip_address(host)
    if getattr(ip, "ipv4_mapped", None) is not None:
        raise ValueError(f"refusing IPv4-mapped IPv6 upstream target {host!r}")
    if not ip.is_loopback:
        raise ValueError(f"refusing non-loopback upstream target {host!r}")
    return str(ip)


def _write_pidfile_safe(pidfile: str) -> None:
    """Atomically write PID file with O_NOFOLLOW and 0600 permissions, refusing symlinks."""
    p = Path(pidfile)
    try:
        st = os.lstat(p)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ValueError(f"refusing non-regular/symlink pidfile: {pidfile!r}")
        os.unlink(p)
    except FileNotFoundError:
        pass
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(pidfile, flags, 0o600)
    try:
        os.write(fd, f"{os.getpid()}\n".encode("ascii"))
    finally:
        os.close(fd)


def _unlink_pidfile_safe(pidfile: str) -> None:
    try:
        st = os.lstat(pidfile)
        if stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode):
            os.unlink(pidfile)
    except OSError:
        pass


async def _close_writer_bounded(writer: asyncio.StreamWriter | None, timeout: float = 2.0) -> None:
    if writer is None:
        return
    try:
        if not writer.is_closing():
            writer.close()
        await asyncio.wait_for(writer.wait_closed(), timeout=timeout)
    except Exception:
        pass


async def _pipe(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    *,
    idle_timeout: float = 300.0,
    drain_timeout: float = 30.0,
) -> None:
    try:
        while True:
            chunk = await asyncio.wait_for(reader.read(65536), timeout=idle_timeout)
            if not chunk:
                break
            writer.write(chunk)
            await asyncio.wait_for(writer.drain(), timeout=drain_timeout)
    except (
        ConnectionResetError,
        BrokenPipeError,
        asyncio.CancelledError,
        asyncio.TimeoutError,
        OSError,
    ):
        pass
    finally:
        try:
            if not writer.is_closing() and writer.can_write_eof():
                writer.write_eof()
        except OSError:
            pass


async def _handle_client(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    upstream_host: str,
    upstream_port: int,
    sem: asyncio.Semaphore,
    active_writers: set[asyncio.StreamWriter],
    *,
    idle_timeout: float = 300.0,
) -> None:
    active_writers.add(client_writer)
    up_writer: asyncio.StreamWriter | None = None
    try:
        async with sem:
            up_reader, up_writer = await asyncio.wait_for(
                asyncio.open_connection(upstream_host, upstream_port),
                timeout=10.0,
            )
            active_writers.add(up_writer)
            t1 = asyncio.create_task(_pipe(client_reader, up_writer, idle_timeout=idle_timeout))
            t2 = asyncio.create_task(_pipe(up_reader, client_writer, idle_timeout=idle_timeout))
            try:
                _done, pending = await asyncio.wait(
                    {t1, t2},
                    return_when=asyncio.FIRST_COMPLETED,
                )
                if pending:
                    try:
                        await asyncio.wait_for(
                            asyncio.gather(*pending, return_exceptions=True),
                            timeout=5.0,
                        )
                    except asyncio.TimeoutError:
                        for task in pending:
                            task.cancel()
                        await asyncio.gather(*pending, return_exceptions=True)
            except asyncio.CancelledError:
                for task in (t1, t2):
                    task.cancel()
                await asyncio.gather(t1, t2, return_exceptions=True)
                raise
    except (asyncio.CancelledError, asyncio.TimeoutError, OSError):
        pass
    finally:
        active_writers.discard(up_writer)  # type: ignore[arg-type]
        active_writers.discard(client_writer)
        await _close_writer_bounded(up_writer, timeout=2.0)
        await _close_writer_bounded(client_writer, timeout=2.0)


async def run_relay(
    bind_host: str,
    bind_port: int,
    upstream_host: str,
    upstream_port: int,
    *,
    max_conns: int = 64,
    idle_timeout: float = 300.0,
    pidfile: str = "",
    allowed_bridge_ips: set[str] | None = None,
    stop_event: asyncio.Event | None = None,
    ready_port_cb: object | None = None,
) -> None:
    safe_bind = validate_bind_host(bind_host, allowed_bridge_ips=allowed_bridge_ips)
    safe_up = validate_upstream_host(upstream_host)
    if not (0 <= bind_port <= 65535 and 1 <= upstream_port <= 65535):
        raise ValueError("ports must be in 0..65535 (bind) and 1..65535 (upstream)")
    if idle_timeout <= 0:
        raise ValueError("idle_timeout must be positive")

    sem = asyncio.Semaphore(max(1, max_conns))
    stop = stop_event or asyncio.Event()
    loop = asyncio.get_running_loop()
    installed_sigs: list[int] = []
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
            installed_sigs.append(sig)
        except (NotImplementedError, RuntimeError):
            pass

    active_tasks: set[asyncio.Task[None]] = set()
    active_writers: set[asyncio.StreamWriter] = set()

    def _on_connect(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        task = asyncio.create_task(
            _handle_client(
                r, w, safe_up, upstream_port, sem, active_writers, idle_timeout=idle_timeout
            )
        )
        active_tasks.add(task)
        task.add_done_callback(active_tasks.discard)

    server = await asyncio.start_server(
        _on_connect,
        host=safe_bind,
        port=bind_port,
        reuse_address=True,
    )
    actual_port = bind_port
    if server.sockets:
        actual_port = int(server.sockets[0].getsockname()[1])
    if callable(ready_port_cb):
        ready_port_cb(actual_port)

    if pidfile:
        _write_pidfile_safe(pidfile)

    print(
        f"[strata-docker-relay] listening on {safe_bind}:{actual_port} -> {safe_up}:{upstream_port}",
        flush=True,
    )
    try:
        await stop.wait()
    finally:
        server.close()
        for w in list(active_writers):
            try:
                w.close()
            except Exception:
                pass
        for t in list(active_tasks):
            t.cancel()
        if active_tasks:
            try:
                await asyncio.wait_for(
                    asyncio.gather(*active_tasks, return_exceptions=True),
                    timeout=2.0,
                )
            except asyncio.TimeoutError:
                pass
        try:
            await asyncio.wait_for(server.wait_closed(), timeout=2.0)
        except asyncio.TimeoutError:
            pass
        for sig in installed_sigs:
            try:
                loop.remove_signal_handler(sig)
            except (NotImplementedError, RuntimeError, ValueError):
                pass
        if pidfile:
            _unlink_pidfile_safe(pidfile)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Bind strictly to docker0/loopback and relay TCP traffic to local Strata proxy."
    )
    parser.add_argument("--interface", default="docker0", help="Docker bridge interface (default: docker0)")
    parser.add_argument("--bind", default="", help="Explicit loopback or Docker bridge IPv4 bind address")
    parser.add_argument("--listen-port", type=int, default=18084, help="Bridge listen port (default: 18084)")
    parser.add_argument("--upstream-host", default="127.0.0.1", help="Loopback upstream host (default: 127.0.0.1)")
    parser.add_argument("--upstream-port", type=int, default=8004, help="Strata proxy port (default: 8004)")
    parser.add_argument("--max-conns", type=int, default=64, help="Max concurrent proxied streams")
    parser.add_argument("--idle-timeout", type=float, default=300.0, help="Idle stream timeout in seconds")
    parser.add_argument("--pidfile", default="", help="Optional PID file path")
    args = parser.parse_args(argv)

    try:
        allowed: set[str] = set()
        if args.bind:
            bind_host = args.bind
        else:
            bind_host = detect_docker_bridge_ipv4(args.interface)
            allowed.add(bind_host)
        asyncio.run(
            run_relay(
                bind_host,
                args.listen_port,
                args.upstream_host,
                args.upstream_port,
                max_conns=args.max_conns,
                idle_timeout=args.idle_timeout,
                pidfile=args.pidfile,
                allowed_bridge_ips=allowed or None,
            )
        )
    except Exception as exc:
        if isinstance(exc, OSError) and exc.errno == errno.EEXIST:
            print(f"[strata-docker-relay] error: pidfile race/exists: {exc}", file=sys.stderr)
        else:
            print(f"[strata-docker-relay] error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
