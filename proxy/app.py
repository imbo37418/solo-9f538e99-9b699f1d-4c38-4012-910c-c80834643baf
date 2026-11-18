#!/usr/bin/env python3
"""遥测 UDP 代理 + 操作网页。

功能要点：
- 按客户端 IP:端口建立会话，空闲超时（默认 5 秒）后过期；
- 建会话时把该会话固定到当前目标接收器（A/B），会话期间不随切换改变；
- 每个会话使用一条独立的、已 connect 的上游 UDP 套接字（独立本地端口），
  因此回包天然只能属于一个会话：只把该会话对应接收器的回包送回该客户端；
- 会话过期即关闭其上游端口，且端口进入冷却期不再分配，
  所以旧会话迟到的回包不可能落到同 IP:端口重建的新会话里；
- 报文与回包原样透传，不做任何修改；
- 当前目标保存在 SQLite，重启后保留；会话全在内存，重启即清空；
- 切换目标时先落库再生效，保存失败则保留原目标；
- 可在网页上隔离某个终端的当前会话：隔离期间收到的上行报文先暂存、不转发，
  已有报文对应的回包仍按原规则下发；每个隔离会话最多暂存 16 条 / 16 KiB、
  最长 20 秒，超限报文当场丢弃并计数；
- 网页可放行（按接收顺序发往该会话原定接收器，失败时未发报文继续暂存）
  或丢弃暂存；会话过期、隔离超时或重启都会清除暂存；
- 针对已过期/旧会话的操作一律拒绝（会话 key 在进程内唯一，重启后不会复用）；
- Flask 网页可切换目标、发送试传报文、隔离/放行/丢弃、查看会话与报文日志。
"""

import asyncio
import collections
import concurrent.futures
import os
import secrets
import socket
import sqlite3
import threading
import time

from flask import Flask, flash, jsonify, redirect, render_template, request, url_for

# ---------------- 配置 ----------------
UDP_LISTEN_HOST = os.environ.get("UDP_LISTEN_HOST", "0.0.0.0")
UDP_LISTEN_PORT = int(os.environ.get("UDP_LISTEN_PORT", "9000"))
HTTP_HOST = os.environ.get("HTTP_HOST", "0.0.0.0")
HTTP_PORT = int(os.environ.get("HTTP_PORT", "8080"))
DB_PATH = os.environ.get(
    "DB_PATH", os.path.join(os.path.dirname(os.path.abspath(__file__)), "proxy.db")
)
SESSION_IDLE_TIMEOUT = float(os.environ.get("SESSION_IDLE_TIMEOUT", "5"))
UPSTREAM_PORT_MIN = int(os.environ.get("UPSTREAM_PORT_MIN", "20000"))
UPSTREAM_PORT_MAX = int(os.environ.get("UPSTREAM_PORT_MAX", "29999"))
# 上游端口关闭后的冷却时间：冷却期内不再分配该端口，
# 保证旧会话迟到的回包不会被复用同端口的新会话收到。应大于接收器最大回包延迟。
UPSTREAM_PORT_COOLDOWN = float(os.environ.get("UPSTREAM_PORT_COOLDOWN", "30"))
LOG_KEEP = int(os.environ.get("LOG_KEEP", "1000"))

# 隔离暂存上限：每个隔离会话最多 16 条、共 16 KiB，隔离持续不超过 20 秒。
QUARANTINE_MAX_MESSAGES = int(os.environ.get("QUARANTINE_MAX_MESSAGES", "16"))
QUARANTINE_MAX_BYTES = int(os.environ.get("QUARANTINE_MAX_BYTES", str(16 * 1024)))
QUARANTINE_TTL = float(os.environ.get("QUARANTINE_TTL", "20"))

RECEIVERS = {
    "A": (
        os.environ.get("RECEIVER_A_HOST", "127.0.0.1"),
        int(os.environ.get("RECEIVER_A_PORT", "9001")),
    ),
    "B": (
        os.environ.get("RECEIVER_B_HOST", "127.0.0.1"),
        int(os.environ.get("RECEIVER_B_PORT", "9002")),
    ),
}
DEFAULT_TARGET = os.environ.get("DEFAULT_TARGET", "A")


def fmt_addr(addr):
    return f"{addr[0]}:{addr[1]}"


def preview(data: bytes) -> str:
    """报文内容展示：可打印文本原样显示，否则用 hex。"""
    try:
        text = data.decode("utf-8")
        if all(ch.isprintable() or ch in "\r\n\t" for ch in text):
            return text if len(text) <= 200 else text[:200] + "…"
    except UnicodeDecodeError:
        pass
    hexed = data.hex()
    return "hex:" + (hexed if len(hexed) <= 200 else hexed[:200] + "…")


def fmt_ts(ts: float) -> str:
    return time.strftime("%H:%M:%S", time.localtime(ts)) + f".{int((ts % 1) * 1000):03d}"


# 本次进程的启动标识：拼进会话 key，重启后旧 key 一定不再有效，
# 网页对重启前会话的隔离/放行/丢弃操作会被拒绝。
BOOT_ID = secrets.token_hex(4)


# ---------------- SQLite：目标持久化 + 报文日志 ----------------
class Store:
    """线程安全的 SQLite 存取。目标(target)落库，重启后保留。"""

    def __init__(self, path):
        directory = os.path.dirname(os.path.abspath(path))
        os.makedirs(directory, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
        )
        self._conn.execute(
            """CREATE TABLE IF NOT EXISTS message_log (
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   ts REAL NOT NULL,
                   client TEXT NOT NULL DEFAULT '',
                   session_id INTEGER NOT NULL DEFAULT 0,
                   direction TEXT NOT NULL,
                   receiver TEXT NOT NULL DEFAULT '',
                   payload TEXT NOT NULL DEFAULT '',
                   note TEXT NOT NULL DEFAULT '')"""
        )
        self._conn.commit()
        row = self._conn.execute("SELECT value FROM settings WHERE key='target'").fetchone()
        if row and row[0] in RECEIVERS:
            self._target = row[0]
        else:
            self._target = DEFAULT_TARGET if DEFAULT_TARGET in RECEIVERS else sorted(RECEIVERS)[0]
            self._conn.execute(
                "INSERT OR REPLACE INTO settings(key,value) VALUES('target',?)", (self._target,)
            )
            self._conn.commit()
        self._inserts = 0

    def get_target(self):
        with self._lock:
            return self._target

    def set_target(self, target):
        """先持久化，成功后才切换内存中的当前目标；失败则抛异常并保留原目标。"""
        if target not in RECEIVERS:
            raise ValueError(f"未知接收器: {target!r}")
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO settings(key,value) VALUES('target',?)", (target,)
            )
            self._conn.commit()
            self._target = target

    def log(self, direction, client="", session_id=0, receiver="", payload="", note=""):
        try:
            with self._lock:
                self._conn.execute(
                    "INSERT INTO message_log(ts,client,session_id,direction,receiver,payload,note)"
                    " VALUES(?,?,?,?,?,?,?)",
                    (time.time(), client, session_id, direction, receiver, payload, note),
                )
                self._conn.commit()
                self._inserts += 1
                if self._inserts % 200 == 0:
                    self._conn.execute(
                        "DELETE FROM message_log WHERE id < "
                        "(SELECT COALESCE(MIN(id),0) FROM "
                        "(SELECT id FROM message_log ORDER BY id DESC LIMIT ?))",
                        (LOG_KEEP,),
                    )
                    self._conn.commit()
        except sqlite3.Error:
            pass  # 日志失败绝不影响转发

    def recent_messages(self, limit=100):
        with self._lock:
            rows = self._conn.execute(
                "SELECT id,ts,client,session_id,direction,receiver,payload,note "
                "FROM message_log ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        cols = ("id", "ts", "client", "session_id", "direction", "receiver", "payload", "note")
        return [dict(zip(cols, r)) for r in rows]

    def latest_receiver_for_client(self, client):
        with self._lock:
            row = self._conn.execute(
                "SELECT receiver FROM message_log WHERE client=? AND direction='c2r' "
                "ORDER BY id DESC LIMIT 1",
                (client,),
            ).fetchone()
        return row[0] if row else None


# ---------------- 上游端口分配（带冷却期） ----------------
class PortAllocator:
    """显式管理上游本地端口：关闭后冷却期内不再分配，
    确保旧会话迟到的回包不会被复用同端口的新会话收到。"""

    def __init__(self, low, high, cooldown):
        self.low, self.high, self.cooldown = low, high, cooldown
        self._next = low
        self._in_use = set()
        self._closed = {}  # port -> 关闭时刻(monotonic)
        self._lock = threading.Lock()

    def allocate(self):
        with self._lock:
            now = time.monotonic()
            for _ in range(self.high - self.low + 1):
                port = self._next
                self._next += 1
                if self._next > self.high:
                    self._next = self.low
                if port in self._in_use:
                    continue
                closed_at = self._closed.get(port)
                if closed_at is not None and now - closed_at < self.cooldown:
                    continue
                self._in_use.add(port)
                self._closed.pop(port, None)
                return port
        raise RuntimeError("上游 UDP 端口耗尽")

    def release(self, port):
        with self._lock:
            self._in_use.discard(port)
            self._closed[port] = time.monotonic()

    def discard(self, port):
        """分配后绑定失败：不进入冷却，直接可用。"""
        with self._lock:
            self._in_use.discard(port)


# ---------------- 会话与转发 ----------------
class Quarantine:
    """一个会话的隔离暂存区：按接收顺序保存尚未发往接收器的报文。"""

    __slots__ = ("started", "items", "nbytes")

    def __init__(self, started):
        self.started = started
        self.items = collections.deque()  # bytes，按接收顺序
        self.nbytes = 0


class Session:
    __slots__ = (
        "id", "key", "client_addr", "receiver_name", "receiver_addr",
        "upstream_port", "transport", "state", "closed",
        "created", "last_activity", "pending",
        "quarantine", "q_released", "q_discarded",
    )

    def __init__(self, sid, client_addr):
        self.id = sid
        # 进程内唯一的会话标识：重启后不会复用，网页对旧会话的操作可据此拒绝。
        self.key = f"{BOOT_ID}.{secrets.token_urlsafe(12)}"
        self.client_addr = client_addr
        self.receiver_name = ""
        self.receiver_addr = None
        self.upstream_port = None
        self.transport = None
        self.state = "opening"  # opening -> open -> closed
        self.closed = False
        self.created = time.monotonic()
        self.last_activity = self.created
        self.pending = []
        self.quarantine = None
        self.q_released = 0
        self.q_discarded = 0


class ClientProtocol(asyncio.DatagramProtocol):
    """面向遥测终端的 UDP 端。"""

    def __init__(self, state):
        self.state = state

    def datagram_received(self, data, addr):
        self.state.on_client_datagram(data, addr)

    def error_received(self, exc):
        pass


class UpstreamProtocol(asyncio.DatagramProtocol):
    """每个会话一条、已 connect 到其接收器的上游 UDP 端。
    只有该会话对应接收器的回包会到达这里。"""

    def __init__(self, state):
        self.state = state
        self.session = None

    def datagram_received(self, data, addr):
        sess = self.session
        if sess is not None:
            self.state.on_upstream_datagram(sess, data)

    def error_received(self, exc):
        pass  # 如对端 ICMP 不可达，忽略


class ProxyState:
    def __init__(self, store):
        self.store = store
        self.loop = None
        self.client_transport = None
        self.sessions = {}  # client_addr -> Session（仅事件循环线程修改）
        self.lock = threading.RLock()
        self.next_session_id = 1
        self.ports = PortAllocator(UPSTREAM_PORT_MIN, UPSTREAM_PORT_MAX, UPSTREAM_PORT_COOLDOWN)
        # 进程内累计的隔离放行/丢弃条数（会话结束后仍可见）。
        self.q_released_total = 0
        self.q_discarded_total = 0

    async def start(self):
        transport, _ = await self.loop.create_datagram_endpoint(
            lambda: ClientProtocol(self),
            local_addr=(UDP_LISTEN_HOST, UDP_LISTEN_PORT),
        )
        self.client_transport = transport
        self.loop.create_task(self._sweeper())
        print(f"[proxy] 客户端 UDP 监听 {UDP_LISTEN_HOST}:{UDP_LISTEN_PORT}", flush=True)
        print(f"[proxy] 空闲会话超时 {SESSION_IDLE_TIMEOUT}s，当前目标 {self.store.get_target()}",
              flush=True)
        print(f"[proxy] 隔离暂存上限 {QUARANTINE_MAX_MESSAGES} 条 / {QUARANTINE_MAX_BYTES}B，"
              f"最长 {QUARANTINE_TTL}s", flush=True)

    # ---- 客户端方向 ----
    def on_client_datagram(self, data, addr):
        now = time.monotonic()
        with self.lock:
            sess = self.sessions.get(addr)
            if sess is not None and sess.closed:
                sess = None
            if (sess is not None and sess.state == "open"
                    and now - sess.last_activity > SESSION_IDLE_TIMEOUT):
                self._close_session(sess, "idle-timeout")
                sess = None
            if sess is None:
                # 建会话：固定到“当前”目标接收器
                sess = Session(self.next_session_id, addr)
                self.next_session_id += 1
                self.sessions[addr] = sess
                sess.pending.append(data)
                self.loop.create_task(self._open_session(sess))
                return
            sess.last_activity = now
            if sess.state == "opening":
                sess.pending.append(data)
                return
        self._forward(sess, data)

    def _quarantine_accept(self, sess, data):
        """调用方需持有 self.lock。暂存已满则丢弃并计数。"""
        q = sess.quarantine
        if (len(q.items) >= QUARANTINE_MAX_MESSAGES
                or q.nbytes + len(data) > QUARANTINE_MAX_BYTES):
            sess.q_discarded += 1
            self.q_discarded_total += 1
            self.store.log("drop", client=fmt_addr(sess.client_addr), session_id=sess.id,
                           receiver=sess.receiver_name, payload=preview(data),
                           note=f"隔离暂存已满（{QUARANTINE_MAX_MESSAGES} 条/"
                                f"{QUARANTINE_MAX_BYTES}B），丢弃")
            return
        q.items.append(data)
        q.nbytes += len(data)
        self.store.log("hold", client=fmt_addr(sess.client_addr), session_id=sess.id,
                       receiver=sess.receiver_name, payload=preview(data),
                       note=f"已隔离，暂存不转发（{len(q.items)} 条/{q.nbytes}B）")

    def _expire_quarantine(self, sess, reason):
        """调用方需持有 self.lock。清除暂存、计数并解除隔离。"""
        q, sess.quarantine = sess.quarantine, None
        if q is None:
            return 0
        n = len(q.items)
        q.items.clear()
        q.nbytes = 0
        if n:
            sess.q_discarded += n
            self.q_discarded_total += n
        self.store.log("event", client=fmt_addr(sess.client_addr), session_id=sess.id,
                       receiver=sess.receiver_name,
                       note=f"{reason}，清除暂存 {n} 条（按丢弃计）")
        return n

    async def _open_session(self, sess):
        target = self.store.get_target()  # 建会话时固定接收器
        host, port = RECEIVERS[target]
        client = fmt_addr(sess.client_addr)
        try:
            transport = None
            upstream_port = None
            last_err = None
            for _ in range(8):
                upstream_port = self.ports.allocate()
                try:
                    transport, proto = await self.loop.create_datagram_endpoint(
                        lambda: UpstreamProtocol(self),
                        local_addr=("0.0.0.0", upstream_port),
                        remote_addr=(host, port),  # connect：只收该接收器的回包
                    )
                    break
                except OSError as exc:
                    last_err = exc
                    self.ports.discard(upstream_port)
            if transport is None:
                raise last_err or RuntimeError("无可用上游端口")
            with self.lock:
                if sess.closed:
                    transport.close()
                    self.ports.release(upstream_port)
                    return
                sess.receiver_name = target
                sess.receiver_addr = (host, port)
                sess.upstream_port = upstream_port
                sess.transport = transport
                sess.state = "open"
                proto.session = sess
                pending, sess.pending = sess.pending, []
            self.store.log("event", client=client, session_id=sess.id, receiver=target,
                           note=f"会话建立，固定到接收器 {target}（上游端口 {upstream_port}）")
            for data in pending:
                # 建会话期间若被隔离，待发报文同样改为暂存（_forward 内统一处理）。
                with self.lock:
                    if sess.closed:
                        return
                self._forward(sess, data)
        except Exception as exc:
            self.store.log("event", client=client, session_id=sess.id,
                           note=f"会话建立失败: {exc}")
            self.close_session(sess, f"open-failed: {exc}")

    def _forward(self, sess, data):
        """正常透传一条上行报文；若该会话处于隔离期则改为暂存。"""
        with self.lock:
            if sess.closed or sess.transport is None:
                return
            now = time.monotonic()
            q = sess.quarantine
            if q is not None:
                if now - q.started > QUARANTINE_TTL:
                    # 隔离超时：先清除暂存，本条及之后的报文恢复正常转发。
                    self._expire_quarantine(sess, "隔离超时，暂存已清除")
                else:
                    self._quarantine_accept(sess, data)
                    return
            sess.last_activity = now
        try:
            sess.transport.sendto(data)  # 已 connect，原样发往该会话的接收器
        except Exception as exc:
            self.store.log("event", client=fmt_addr(sess.client_addr), session_id=sess.id,
                           note=f"转发失败: {exc}")
            return
        self.store.log("c2r", client=fmt_addr(sess.client_addr), session_id=sess.id,
                       receiver=sess.receiver_name, payload=preview(data))

    # ---- 接收器方向 ----
    def on_upstream_datagram(self, sess, data):
        now = time.monotonic()
        with self.lock:
            if sess.closed or self.sessions.get(sess.client_addr) is not sess:
                self.store.log("drop", client=fmt_addr(sess.client_addr), session_id=sess.id,
                               receiver=sess.receiver_name, payload=preview(data),
                               note="旧会话迟到的回包，已丢弃")
                return
            if now - sess.last_activity > SESSION_IDLE_TIMEOUT:
                self._close_session(sess, "idle-timeout")
                self.store.log("drop", client=fmt_addr(sess.client_addr), session_id=sess.id,
                               receiver=sess.receiver_name, payload=preview(data),
                               note="回包到达时会话已过期，已丢弃")
                return
            sess.last_activity = now
        self.client_transport.sendto(data, sess.client_addr)  # 原样送回该客户端
        self.store.log("r2c", client=fmt_addr(sess.client_addr), session_id=sess.id,
                       receiver=sess.receiver_name, payload=preview(data))

    # ---- 会话生命周期 ----
    def _close_session(self, sess, reason):
        """调用方需持有 self.lock。"""
        if sess.closed:
            return
        sess.closed = True
        sess.state = "closed"
        self._expire_quarantine(sess, "会话关闭")  # 暂存随会话清除，不再放行
        if self.sessions.get(sess.client_addr) is sess:
            del self.sessions[sess.client_addr]
        transport, sess.transport = sess.transport, None
        port, sess.upstream_port = sess.upstream_port, None
        if transport is not None:
            transport.close()  # 迟到的回包到此端口将被系统丢弃
        if port is not None:
            self.ports.release(port)  # 进入冷却期，冷却内不再分配
        self.store.log("event", client=fmt_addr(sess.client_addr), session_id=sess.id,
                       receiver=sess.receiver_name, note=f"会话关闭（{reason}）")

    def close_session(self, sess, reason):
        with self.lock:
            self._close_session(sess, reason)

    async def _sweeper(self):
        while True:
            await asyncio.sleep(0.25)
            now = time.monotonic()
            with self.lock:
                expired = [s for s in self.sessions.values()
                           if not s.closed and now - s.last_activity > SESSION_IDLE_TIMEOUT]
                for sess in expired:
                    self._close_session(sess, "idle-timeout")
                # 隔离超时：清除暂存并解除隔离，会话本身照常转发。
                timed_out = [s for s in self.sessions.values()
                             if s.quarantine is not None
                             and now - s.quarantine.started > QUARANTINE_TTL]
                for sess in timed_out:
                    self._expire_quarantine(sess, "隔离超时，暂存已清除")

    def snapshot_sessions(self):
        now = time.monotonic()
        with self.lock:
            out = []
            for s in sorted(self.sessions.values(), key=lambda x: x.id):
                q = s.quarantine
                out.append({
                    "id": s.id,
                    "key": s.key,
                    "client": fmt_addr(s.client_addr),
                    "receiver": s.receiver_name or "?",
                    "upstream_port": s.upstream_port,
                    "state": s.state,
                    "idle": round(now - s.last_activity, 1),
                    "age": round(now - s.created, 1),
                    "quarantined": q is not None,
                    "q_count": len(q.items) if q is not None else 0,
                    "q_bytes": q.nbytes if q is not None else 0,
                    "q_remaining": round(QUARANTINE_TTL - (now - q.started), 1) if q else None,
                    "q_released": s.q_released,
                    "q_discarded": s.q_discarded,
                })
            return out

    def quarantine_stats(self):
        with self.lock:
            return self.q_released_total, self.q_discarded_total

    # ---- 网页操作：隔离 / 放行 / 丢弃（Flask 线程调用，转到事件循环线程执行） ----
    def _run_on_loop(self, fn):
        """在事件循环线程执行 fn(state) 并同步等待结果。
        放行时的 sendto 因此始终发生在事件循环线程，线程安全。"""
        loop = self.loop
        if loop is None or loop.is_closed():
            raise RuntimeError("代理尚未启动")
        fut = asyncio.run_coroutine_threadsafe(self._call_locked(fn), loop)
        return fut.result(timeout=5)

    async def _call_locked(self, fn):
        with self.lock:
            return fn(self)

    def _find_active(self, key):
        """调用方需持有 self.lock。按 key 找到仍在活动的会话，否则 None。"""
        for sess in self.sessions.values():
            if sess.key == key and not sess.closed:
                return sess
        return None

    def isolate_session(self, key):
        return self._run_on_loop(lambda st: st._isolate(key))

    def release_session(self, key):
        return self._run_on_loop(lambda st: st._release(key))

    def discard_session(self, key):
        return self._run_on_loop(lambda st: st._discard(key))

    def _isolate(self, key):
        """调用方需持有 self.lock。"""
        sess = self._find_active(key)
        if sess is None:
            return False, "会话已过期或不存在，操作已拒绝"
        if sess.quarantine is not None:
            return False, "该会话已处于隔离状态"
        if sess.state != "open" or sess.transport is None:
            return False, "会话尚未就绪，请稍后再试"
        sess.quarantine = Quarantine(time.monotonic())
        self.store.log("event", client=fmt_addr(sess.client_addr), session_id=sess.id,
                       receiver=sess.receiver_name,
                       note=f"网页隔离该会话（暂存上限 {QUARANTINE_MAX_MESSAGES} 条/"
                            f"{QUARANTINE_MAX_BYTES}B，最长 {QUARANTINE_TTL:.0f}s）")
        return True, (f"已隔离 {fmt_addr(sess.client_addr)}：上行报文暂存不转发，"
                      f"此前报文的回包仍照常下发。")

    def _release(self, key):
        """调用方需持有 self.lock。
        把暂存报文按接收顺序发往该会话原定接收器；发送失败的报文留在队首继续待处理，
        不计作已放行。整个放行在事件循环线程一次性完成，期间到达的新报文
        只能在放行之后处理，因此不会越过暂存队列。"""
        sess = self._find_active(key)
        if sess is None:
            return False, "会话已过期或不存在，操作已拒绝"
        q = sess.quarantine
        if q is None:
            return False, "该会话未处于隔离状态"
        if not q.items:
            sess.quarantine = None
            self.store.log("event", client=fmt_addr(sess.client_addr), session_id=sess.id,
                           receiver=sess.receiver_name, note="网页放行：暂存为空")
            return True, "暂存为空，已解除隔离"
        sent = 0
        failed = None
        while q.items:
            if sess.closed:
                failed = "会话已关闭"
                break
            if sess.transport is None:
                failed = "会话尚未就绪"
                break
            data = q.items[0]
            try:
                sess.transport.sendto(data)  # 已 connect：发往该会话原定接收器
            except Exception as exc:
                failed = str(exc)
                break
            q.items.popleft()
            q.nbytes -= len(data)
            sent += 1
            sess.last_activity = time.monotonic()
            sess.q_released += 1
            self.q_released_total += 1
            self.store.log("c2r", client=fmt_addr(sess.client_addr), session_id=sess.id,
                           receiver=sess.receiver_name, payload=preview(data),
                           note="隔离放行")
        if failed is not None:
            # 未发报文仍留待处理，不能记作已放行；隔离状态保持。
            self.store.log("event", client=fmt_addr(sess.client_addr), session_id=sess.id,
                           receiver=sess.receiver_name,
                           note=f"放行中断（{failed}），剩余 {len(q.items)} 条仍暂存待处理")
            return False, (f"仅放行 {sent} 条后发送失败：{failed}；"
                           f"剩余 {len(q.items)} 条仍暂存待处理。")
        sess.quarantine = None
        self.store.log("event", client=fmt_addr(sess.client_addr), session_id=sess.id,
                       receiver=sess.receiver_name,
                       note=f"网页放行完成：{sent} 条已发往接收器 {sess.receiver_name}")
        return True, f"已按接收顺序放行 {sent} 条到接收器 {sess.receiver_name}"

    def _discard(self, key):
        """调用方需持有 self.lock。"""
        sess = self._find_active(key)
        if sess is None:
            return False, "会话已过期或不存在，操作已拒绝"
        q = sess.quarantine
        if q is None:
            return False, "该会话未处于隔离状态"
        n = len(q.items)
        q.items.clear()
        q.nbytes = 0
        sess.q_discarded += n
        self.q_discarded_total += n
        sess.quarantine = None
        self.store.log("event", client=fmt_addr(sess.client_addr), session_id=sess.id,
                       receiver=sess.receiver_name,
                       note=f"网页丢弃暂存 {n} 条，解除隔离")
        return True, f"已丢弃暂存 {n} 条，解除隔离"


# ---------------- Flask 网页 ----------------
store = Store(DB_PATH)
state = ProxyState(store)
app = Flask(__name__)
app.secret_key = os.urandom(16)

_last_test = {}
_last_test_lock = threading.Lock()

DIRECTION_LABELS = {
    "c2r": "客户端→接收器",
    "r2c": "接收器→客户端",
    "event": "事件",
    "drop": "丢弃",
    "hold": "隔离暂存",
}


def _format_message(m):
    m = dict(m)
    m["ts"] = fmt_ts(m["ts"])
    m["direction"] = DIRECTION_LABELS.get(m["direction"], m["direction"])
    return m


@app.get("/")
def index():
    with _last_test_lock:
        lt = dict(_last_test) if _last_test else None
    return render_template(
        "index.html",
        target=store.get_target(),
        receivers={k: f"{h}:{p}" for k, (h, p) in RECEIVERS.items()},
        idle_timeout=SESSION_IDLE_TIMEOUT,
        udp_listen_port=UDP_LISTEN_PORT,
        last_test=lt,
        q_limits={
            "max_messages": QUARANTINE_MAX_MESSAGES,
            "max_bytes": QUARANTINE_MAX_BYTES,
            "ttl": QUARANTINE_TTL,
        },
    )


@app.get("/api/state")
def api_state():
    with _last_test_lock:
        lt = dict(_last_test) if _last_test else None
    released, discarded = state.quarantine_stats()
    return jsonify({
        "target": store.get_target(),
        "receivers": {k: f"{h}:{p}" for k, (h, p) in RECEIVERS.items()},
        "idle_timeout": SESSION_IDLE_TIMEOUT,
        "quarantine_limits": {
            "max_messages": QUARANTINE_MAX_MESSAGES,
            "max_bytes": QUARANTINE_MAX_BYTES,
            "ttl": QUARANTINE_TTL,
        },
        "quarantine_totals": {"released": released, "discarded": discarded},
        "sessions": state.snapshot_sessions(),
        "messages": [_format_message(m) for m in store.recent_messages(100)],
        "last_test": lt,
    })


@app.post("/switch")
def switch():
    target = request.form.get("target", "")
    try:
        store.set_target(target)
        store.log("event", note=f"网页切换目标为接收器 {target}")
        flash(f"已切换到接收器 {target}。新会话走 {target}，旧会话继续走原接收器直至过期。", "ok")
    except Exception as exc:
        flash(f"切换保存失败，保留原目标 {store.get_target()}。原因：{exc}", "error")
    return redirect(url_for("index"))


def _quarantine_action(action, key):
    """网页隔离操作入口：会话 key 无效或会话已过期一律拒绝。"""
    key = (key or "").strip()
    if not key:
        return False, "缺少会话标识，操作已拒绝"
    try:
        if action == "isolate":
            return state.isolate_session(key)
        if action == "release":
            return state.release_session(key)
        if action == "discard":
            return state.discard_session(key)
    except Exception as exc:
        return False, f"操作失败：{exc}"
    return False, f"未知操作 {action!r}"


@app.post("/quarantine")
def quarantine():
    action = request.form.get("action", "")
    result = _quarantine_action(action, request.form.get("key", ""))
    flash(result[1], "ok" if result[0] else "error")
    return redirect(url_for("index"))


@app.post("/api/quarantine")
def api_quarantine():
    action = request.form.get("action", "")
    ok, msg = _quarantine_action(action, request.form.get("key", ""))
    return jsonify({"ok": ok, "message": msg}), (200 if ok else 409)


@app.post("/test")
def test():
    global _last_test
    result = run_test(
        payload=request.form.get("payload", "PING"),
        delay_s=request.form.get("delay", "").strip(),
        client_port_s=request.form.get("client_port", "").strip(),
        wait_s=request.form.get("wait", "10").strip(),
    )
    with _last_test_lock:
        _last_test = result
    return redirect(url_for("index"))


def run_test(payload, delay_s, client_port_s, wait_s):
    """从网页后端经代理发一条试传报文并等待回包。"""
    try:
        wait = min(max(float(wait_s), 0.5), 60.0)
    except ValueError:
        wait = 10.0
    wire = payload
    try:
        delay = float(delay_s)
        if delay > 0:
            wire = f"DELAY:{delay}:{payload}"  # 接收器识别的延迟回包指令
    except ValueError:
        pass
    data = wire.encode()
    result = {"time": fmt_ts(time.time()), "payload": wire, "ok": False,
              "reply": "", "error": "", "rtt": None, "client": "", "receiver": None}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if client_port_s:
            sock.bind(("0.0.0.0", int(client_port_s)))
        sock.settimeout(wait)
        sock.connect(("127.0.0.1", UDP_LISTEN_PORT))
        result["client"] = fmt_addr(sock.getsockname())
        t0 = time.monotonic()
        sock.send(data)
        try:
            reply = sock.recv(65535)
            result["ok"] = True
            result["rtt"] = round(time.monotonic() - t0, 3)
            result["reply"] = preview(reply)
        except socket.timeout:
            result["error"] = f"等待回包超时（{wait}s）"
    except Exception as exc:
        result["error"] = f"发送失败：{exc}"
    finally:
        sock.close()
    time.sleep(0.05)  # 等代理把日志落库
    if result["client"]:
        result["receiver"] = store.latest_receiver_for_client(result["client"])
    return result


# ---------------- 启动：asyncio 线程 + Flask 主线程 ----------------
def _run_loop():
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    state.loop = loop
    loop.run_until_complete(state.start())
    loop.run_forever()


def main():
    t = threading.Thread(target=_run_loop, name="udp-proxy-loop", daemon=True)
    t.start()
    print(f"[proxy] 操作网页 http://{HTTP_HOST}:{HTTP_PORT}", flush=True)
    app.run(host=HTTP_HOST, port=HTTP_PORT, threaded=True, use_reloader=False)


if __name__ == "__main__":
    main()
