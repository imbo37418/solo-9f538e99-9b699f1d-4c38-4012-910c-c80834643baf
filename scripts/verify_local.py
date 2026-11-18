#!/usr/bin/env python3
"""本地端到端验证：不依赖 Docker，直接以子进程启动两个接收器和代理，
逐项验证需求行为。用法：python3 scripts/verify_local.py
"""

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROXY_PY = os.path.join(ROOT, "proxy", "app.py")
RECEIVER_PY = os.path.join(ROOT, "receiver", "receiver.py")

UDP_PORT = 19000
HTTP_PORT = 18080
BASE = f"http://127.0.0.1:{HTTP_PORT}"

_failures = []


def check(name, cond, detail=""):
    mark = "PASS" if cond else "FAIL"
    print(f"[{mark}] {name}" + (f"  -- {detail}" if detail and not cond else ""))
    if not cond:
        _failures.append(name)


def http_get(path):
    with urllib.request.urlopen(BASE + path, timeout=10) as r:
        return json.load(r)


def http_post(path, data):
    with urllib.request.urlopen(
        BASE + path, data=urllib.parse.urlencode(data).encode(), timeout=40
    ) as r:
        return r.status


def q_action(action, key):
    """调用网页隔离操作 API，返回 (ok, message)。"""
    req = urllib.request.Request(
        BASE + "/api/quarantine",
        data=urllib.parse.urlencode({"action": action, "key": key}).encode(),
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            body = json.load(r)
            return body["ok"], body["message"]
    except urllib.error.HTTPError as e:
        body = json.load(e)
        return body["ok"], body["message"]


def wait_http_up(timeout=20):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            http_get("/api/state")
            return True
        except Exception:
            time.sleep(0.3)
    return False


def udp_client():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect(("127.0.0.1", UDP_PORT))
    return s


def send_recv(sock, payload: bytes, timeout=5.0):
    sock.settimeout(timeout)
    sock.send(payload)
    return sock.recv(65535)


def log_entries(client=None, direction=None, text=None):
    msgs = http_get("/api/state")["messages"]
    out = []
    for m in msgs:
        if client and m["client"] != client:
            continue
        if direction and m["direction"] != direction:
            continue
        if text and text not in m["payload"] and text not in m["note"]:
            continue
        out.append(m)
    return out


def find_session(client):
    for s in http_get("/api/state")["sessions"]:
        if s["client"] == client:
            return s
    return None


def state_totals():
    return http_get("/api/state")["quarantine_totals"]


def drain(sock, seconds=0.4):
    """在 seconds 内收集所有可收报文。"""
    out = []
    sock.settimeout(0.05)
    t0 = time.time()
    while time.time() - t0 < seconds:
        try:
            out.append(sock.recv(65535))
        except socket.timeout:
            pass
    return out


def start_receiver(name, port, logdir):
    env = dict(os.environ, RECEIVER_NAME=name, LISTEN_PORT=str(port), REPLY_DELAY="0")
    log = open(os.path.join(logdir, f"receiver-{name}.log"), "w")
    return subprocess.Popen([sys.executable, RECEIVER_PY], env=env,
                            stdout=log, stderr=subprocess.STDOUT)


def start_proxy(db_path, logdir, tag, **extra_env):
    env = dict(
        os.environ,
        UDP_LISTEN_PORT=str(UDP_PORT), HTTP_PORT=str(HTTP_PORT),
        RECEIVER_A_HOST="127.0.0.1", RECEIVER_A_PORT="19001",
        RECEIVER_B_HOST="127.0.0.1", RECEIVER_B_PORT="19002",
        SESSION_IDLE_TIMEOUT="5", DB_PATH=db_path,
    )
    env.update({k: str(v) for k, v in extra_env.items()})
    log = open(os.path.join(logdir, f"proxy-{tag}.log"), "w")
    return subprocess.Popen([sys.executable, PROXY_PY], env=env,
                            stdout=log, stderr=subprocess.STDOUT)


def main():
    tmp = tempfile.mkdtemp(prefix="proxy-verify-")
    db_path = os.path.join(tmp, "proxy.db")
    procs = [start_receiver("A", 19001, tmp), start_receiver("B", 19002, tmp)]
    proxy = start_proxy(db_path, tmp, "run1")
    procs.append(proxy)
    try:
        if not wait_http_up():
            check("代理启动", False, f"日志见 {tmp}")
            return 1
        print(f"--- 环境就绪（日志目录 {tmp}）---")

        # 1. 初始目标为 A，报文原样往返
        st = http_get("/api/state")
        check("初始目标为 A", st["target"] == "A")
        c1 = udp_client()
        client1 = f"127.0.0.1:{c1.getsockname()[1]}"
        m1 = b"m1-hello"
        check("报文原样回传", send_recv(c1, m1) == m1)
        time.sleep(0.2)
        e = log_entries(client1, "客户端→接收器", "m1-hello")
        check("m1 实际去向为接收器 A", e and e[0]["receiver"] == "A", str(e))

        # 2. 二进制原样透传
        blob = bytes(range(256))
        check("二进制报文原样透传", send_recv(c1, blob) == blob)

        # 3. 网页切换目标到 B
        http_post("/switch", {"target": "B"})
        check("切换后当前目标为 B", http_get("/api/state")["target"] == "B")

        # 4. 旧会话（空闲超时内）仍走原接收器 A
        m2 = b"m2-stick"
        check("旧会话报文仍有回包", send_recv(c1, m2) == m2)
        time.sleep(0.2)
        e = log_entries(client1, "客户端→接收器", "m2-stick")
        check("切换后旧会话继续走接收器 A", e and e[0]["receiver"] == "A", str(e))

        # 5. 空闲 5 秒过期后，同 IP:端口 重建会话走新接收器 B
        print("--- 等待 6 秒让会话空闲过期 ---")
        time.sleep(6)
        m3 = b"m3-newsession"
        check("新会话报文有回包", send_recv(c1, m3) == m3)
        time.sleep(0.2)
        e = log_entries(client1, "客户端→接收器", "m3-newsession")
        check("过期重建的新会话走接收器 B", e and e[0]["receiver"] == "B", str(e))

        # 6. 旧会话迟到的回包：同 IP:端口 重建会话也收不到
        c2 = udp_client()
        client2 = f"127.0.0.1:{c2.getsockname()[1]}"
        t0 = time.time()
        c2.send(b"DELAY:7:late1")          # 接收器 7 秒后才回包；会话 5 秒即过期
        time.sleep(6 - (time.time() - t0))  # 等到会话过期之后
        check("过期后新会话报文有回包", send_recv(c2, b"ping2", timeout=3) == b"ping2")
        # 旧回包在 t0+7 到达，等到 t0+9 确认没有迟到回包送进来
        got_late = False
        c2.settimeout(0.2)
        while time.time() - t0 < 9:
            try:
                if b"late1" in c2.recv(65535):
                    got_late = True
            except socket.timeout:
                pass
        check("旧会话迟到的回包未送达重建的会话", not got_late)
        time.sleep(0.3)
        e = log_entries(client2, "接收器→客户端", "late1")
        check("日志中无 late1 的回包下发记录", not e, str(e))

        # 7. 网页试传报文
        http_post("/test", {"payload": "webtest1", "wait": "5", "delay": "0",
                            "client_port": ""})
        time.sleep(0.2)
        lt = http_get("/api/state")["last_test"]
        check("网页试传成功且回包一致",
              lt and lt["ok"] and lt["reply"] == "webtest1", str(lt))
        check("网页试传显示实际去向为 B", lt and lt["receiver"] == "B", str(lt))

        # 8. 会话隔离：暂存、放行、其他终端照常、旧会话操作被拒
        print("--- 会话隔离：暂存与放行 ---")
        cq = udp_client()
        clientq = f"127.0.0.1:{cq.getsockname()[1]}"
        # 先用该端口收发一条，确认会话建立并记录原定接收器
        check("隔离前报文有回包", send_recv(cq, b"pre-iso") == b"pre-iso")
        time.sleep(0.2)
        sess = find_session(clientq)
        check("网页能看到该会话及其 key", bool(sess and sess.get("key")), str(sess))
        qkey = sess["key"]
        receiver_before = sess["receiver"]
        ok, msg = q_action("isolate", qkey)
        check("隔离当前会话成功", ok, msg)

        # 隔离后发送 3 条：暂存不转发，客户端收不到回包
        for i in range(3):
            cq.send(f"held-{i}".encode())
            time.sleep(0.05)
        got = drain(cq, 0.6)
        check("隔离期间上行报文不转发（无回包）",
              not any(b"held-" in g for g in got), str(got))
        time.sleep(0.2)
        sess = find_session(clientq)
        check("网页显示暂存 3 条", sess and sess["q_count"] == 3
              and sess["quarantined"], str(sess))
        check("暂存期间接收器未收到 held 报文",
              not log_entries(direction="客户端→接收器", text="held-"))
        # 其他终端照常转发
        co = udp_client()
        check("其他终端在隔离期间照常转发", send_recv(co, b"other-ok") == b"other-ok")

        # 隔离前已发出、回包尚未到达的报文：回包仍按原规则送回该客户端
        print("--- 隔离前已发报文的回包仍照常下发 ---")
        cr2 = udp_client()
        clientr2 = f"127.0.0.1:{cr2.getsockname()[1]}"
        cr2.send(b"DELAY:1:pre-iso-reply")   # 接收器 1 秒后才回包
        time.sleep(0.15)
        # 等到会话建立并可被隔离
        t0 = time.time()
        rsess = None
        while time.time() - t0 < 2:
            rsess = find_session(clientr2)
            if rsess and rsess["state"] == "open":
                break
            time.sleep(0.05)
        ok, msg = q_action("isolate", rsess["key"])
        check("有在途回包的会话可被隔离", ok, msg)
        got = drain(cr2, 1.5)
        check("隔离前已发报文的回包仍送达", b"DELAY:1:pre-iso-reply" in got, str(got))
        q_action("discard", rsess["key"])

        # 放行：按接收顺序发往该会话原定接收器
        ok, msg = q_action("release", qkey)
        check("放行暂存成功", ok, msg)
        got = drain(cq, 1.0)
        check("放行后客户端按序收到 3 条回包",
              got == [b"held-0", b"held-1", b"held-2"], str(got))
        time.sleep(0.2)
        raws = [m for m in log_entries(direction="客户端→接收器", text="held-")]
        for i, m in enumerate(reversed(raws)):
            check(f"放行第 {i + 1} 条去向为原定接收器 {receiver_before}",
                  m["receiver"] == receiver_before, str(m))
        sess = find_session(clientq)
        check("放行后暂存清空且解除隔离",
              sess and not sess["quarantined"] and sess["q_released"] == 3, str(sess))

        # 放行中到达的新报文不得越过暂存队列：暂存 A 后发送 B 再放行，
        # 接收顺序应为 A 在前（B 不可能出现在 A 之前）。
        ok, _ = q_action("isolate", qkey)
        cq.send(b"ord-A")
        time.sleep(0.05)
        ok2, _ = q_action("release", qkey)
        cq.send(b"ord-B")
        got = drain(cq, 1.0)
        check("隔离后放行再到达的新报文排在暂存之后",
              b"ord-A" in got and b"ord-B" in got
              and got.index(b"ord-A") < got.index(b"ord-B"), str(got))

        # 针对旧会话（已过期）的操作必须拒绝
        print("--- 会话过期后拒绝旧操作 ---")
        old_key = qkey
        time.sleep(6)  # 等待会话空闲过期
        lost = find_session(clientq)
        check("会话空闲后从活动列表移除", lost is None, str(lost))
        ok, msg = q_action("isolate", old_key)
        check("对已过期会话执行隔离被拒绝", not ok, msg)
        ok, msg = q_action("release", old_key)
        check("对已过期会话执行放行被拒绝", not ok, msg)
        ok, msg = q_action("discard", old_key)
        check("对已过期会话执行丢弃被拒绝", not ok, msg)
        # 同一 IP:端口 的新会话拿到新 key，旧暂存不会跟随
        cq2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        cq2.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        old_port = cq.getsockname()[1]
        cq.close()
        time.sleep(0.1)
        cq2.bind(("0.0.0.0", old_port))
        cq2.connect(("127.0.0.1", UDP_PORT))
        check("同端口新会话报文有回包", send_recv(cq2, b"fresh") == b"fresh")
        time.sleep(0.2)
        nsess = find_session(f"127.0.0.1:{old_port}")
        check("同 IP:端口 重建的新会话不复用旧 key",
              nsess and nsess["key"] != old_key, str(nsess))
        check("新会话没有旧暂存", nsess and nsess["q_count"] == 0
              and not nsess["quarantined"], str(nsess))

        # 9. 暂存上限：最多 16 条，超额丢弃并计数；丢弃操作
        print("--- 暂存上限与丢弃 ---")
        cu = udp_client()
        clientu = f"127.0.0.1:{cu.getsockname()[1]}"
        send_recv(cu, b"cap-init")
        time.sleep(0.1)
        ukey = find_session(clientu)["key"]
        q_action("isolate", ukey)
        before_discarded = state_totals()["discarded"]
        for i in range(20):
            cu.send(f"cap-{i:02d}".encode())
        time.sleep(0.4)
        usess = find_session(clientu)
        check("暂存不超过 16 条", usess and usess["q_count"] == 16, str(usess))
        check("超额报文计入丢弃数（4 条）",
              state_totals()["discarded"] - before_discarded >= 4,
              str(state_totals()))
        ok, msg = q_action("discard", ukey)
        check("丢弃暂存成功", ok, msg)
        usess = find_session(clientu)
        check("丢弃后暂存为空并解除隔离",
              usess and usess["q_count"] == 0 and not usess["quarantined"], str(usess))
        check("被丢弃的报文未送往接收器",
              not log_entries(direction="客户端→接收器", text="cap-0"))

        # 10. 字节上限 16 KiB（用较少的大报文触发）
        print("--- 字节上限 ---")
        cb = udp_client()
        clientb = f"127.0.0.1:{cb.getsockname()[1]}"
        send_recv(cb, b"byte-init")
        time.sleep(0.1)
        bkey = find_session(clientb)["key"]
        q_action("isolate", bkey)
        big = b"x" * 6000  # 3 条 = 18000B 超过 16384B，第 3 条应被丢弃
        for _ in range(3):
            cb.send(big)
            time.sleep(0.05)
        time.sleep(0.3)
        bsess = find_session(clientb)
        check("字节上限生效（仅暂存 2 条 12000B）",
              bsess and bsess["q_count"] == 2 and bsess["q_bytes"] == 12000, str(bsess))
        q_action("discard", bkey)
        check("大报文未送往接收器",
              not log_entries(direction="客户端→接收器", text="xxxxx"))

        # 11. 隔离超时（缩短为 1 秒）：暂存清除、计丢弃，之后恢复转发
        print("--- 隔离超时（1s）---")
        proxy.terminate()
        proxy.wait(timeout=10)
        proxy = start_proxy(db_path, tmp, "ttl", QUARANTINE_TTL="1")
        procs.append(proxy)
        check("短隔离超时代理重启", wait_http_up())
        ct = udp_client()
        clientt = f"127.0.0.1:{ct.getsockname()[1]}"
        check("短超时代理会话正常", send_recv(ct, b"ttl-init") == b"ttl-init")
        time.sleep(0.1)
        tkey = find_session(clientt)["key"]
        q_action("isolate", tkey)
        before_discarded = state_totals()["discarded"]
        ct.send(b"ttl-held")
        time.sleep(0.2)
        check("隔离期间暂存 1 条", find_session(clientt)["q_count"] == 1)
        time.sleep(1.3)
        tsess = find_session(clientt)
        check("隔离超时后自动解除并清除暂存",
              tsess and not tsess["quarantined"] and tsess["q_count"] == 0, str(tsess))
        check("超时清除的暂存计入丢弃",
              state_totals()["discarded"] - before_discarded >= 1, str(state_totals()))
        check("超时后新报文恢复转发", send_recv(ct, b"after-ttl") == b"after-ttl")
        check("超时清除的报文未送往接收器",
              not log_entries(direction="客户端→接收器", text="ttl-held"))

        # 12. 切换目标后，旧的暂存仍发往会话原定接收器
        print("--- 切换后放行仍走原接收器 ---")
        http_post("/switch", {"target": "A"})
        cs = udp_client()
        clients = f"127.0.0.1:{cs.getsockname()[1]}"
        send_recv(cs, b"stay-init")
        time.sleep(0.1)
        ssess = find_session(clients)
        skey, orig_recv = ssess["key"], ssess["receiver"]
        q_action("isolate", skey)
        cs.send(b"sticky-held")
        time.sleep(0.1)
        http_post("/switch", {"target": "B"})
        q_action("release", skey)
        got = drain(cs, 0.8)
        check("切换目标后放行仍送到原定接收器",
              b"sticky-held" in got, str(got))
        time.sleep(0.2)
        e = log_entries(direction="客户端→接收器", text="sticky-held")
        check("日志显示放行去向为原定接收器",
              e and e[0]["receiver"] == orig_recv, str(e))
        http_post("/switch", {"target": "B"})

        # 13. 重启：暂存清除
        print("--- 重启清除暂存 ---")
        cr = udp_client()
        clientr = f"127.0.0.1:{cr.getsockname()[1]}"
        send_recv(cr, b"pre-restart-q")
        time.sleep(0.1)
        rkey = find_session(clientr)["key"]
        q_action("isolate", rkey)
        cr.send(b"restart-held")
        time.sleep(0.2)
        check("重启前暂存存在", find_session(clientr)["q_count"] == 1)
        proxy.terminate()
        proxy.wait(timeout=10)
        proxy = start_proxy(db_path, tmp, "run2")
        procs.append(proxy)
        check("代理重启后恢复", wait_http_up())
        st = http_get("/api/state")
        check("重启后目标保留为 B", st["target"] == "B")
        check("重启后会话已清空", st["sessions"] == [])
        check("重启后暂存统计清零",
              st["quarantine_totals"] == {"released": 0, "discarded": 0},
              str(st["quarantine_totals"]))
        ok, msg = q_action("release", rkey)
        check("重启后针对旧会话的放行被拒绝", not ok, msg)
        check("重启后接收器未收到重启前暂存报文",
              not log_entries(direction="客户端→接收器", text="restart-held"))
        c3 = udp_client()
        c3.send(b"after-restart")  # 旧会话若未清空仍在 5 秒空闲窗口内
        c3.settimeout(3)
        c3.recv(65535)
        time.sleep(0.2)
        e = log_entries(f"127.0.0.1:{c3.getsockname()[1]}", "事件", "会话建立")
        check("重启后同客户端重建了全新会话", len(e) >= 1, str(e))

        # 9. 切换保存失败时保留原目标（进程内模拟数据库故障）
        sys.path.insert(0, os.path.join(ROOT, "proxy"))
        os.environ["DB_PATH"] = os.path.join(tmp, "other.db")
        import importlib
        import app as proxy_app
        importlib.reload(proxy_app)
        s = proxy_app.Store(os.path.join(tmp, "t.db"))
        s.set_target("B")
        s._conn.close()  # 模拟存储故障
        failed = False
        try:
            s.set_target("A")
        except Exception:
            failed = True
        check("保存失败时切换报错且保留原目标", failed and s.get_target() == "B")

        # 10. 放行发送失败：未发报文仍待处理，不计作已放行（进程内构造）
        class _DummyStore:
            def log(self, *a, **k):
                pass

        class _FailingTransport:
            def __init__(self):
                self.sent = []

            def sendto(self, data):
                if data == b"fail-me":
                    raise OSError("模拟发送失败")
                self.sent.append(data)

        ps = proxy_app.ProxyState(_DummyStore())
        sess = proxy_app.Session(1, ("127.0.0.1", 5555))
        sess.state = "open"
        sess.receiver_name = "A"
        sess.transport = _FailingTransport()
        ps.sessions[sess.client_addr] = sess
        with ps.lock:
            ps._isolate(sess.key)
            for payload in (b"ok-1", b"fail-me", b"ok-2"):
                ps._quarantine_accept(sess, payload)
            ok, msg = ps._release(sess.key)
        check("放行中途发送失败即报告失败", not ok, msg)
        check("发送失败前的报文已按序发出",
              sess.transport.sent == [b"ok-1"], str(sess.transport.sent))
        check("发送失败的报文仍留在暂存队首",
              list(sess.quarantine.items) == [b"fail-me", b"ok-2"],
              str(list(sess.quarantine.items)))
        check("失败的报文不计入已放行",
              sess.q_released == 1 and ps.q_released_total == 1,
              f"{sess.q_released}/{ps.q_released_total}")
        with ps.lock:
            # 恢复发送能力后重新放行：剩余报文按原顺序补发
            sess.transport.sendto = sess.transport.sent.append
            ok, msg = ps._release(sess.key)
        check("恢复后再次放行成功", ok, msg)
        check("剩余报文按原顺序补发",
              sess.transport.sent == [b"ok-1", b"fail-me", b"ok-2"],
              str(sess.transport.sent))
        check("放行完成后解除隔离", sess.quarantine is None)
        ok, msg = ps._release(sess.key)
        check("未隔离的会话再次放行被拒绝", not ok, msg)

    finally:
        for p in procs:
            try:
                p.terminate()
            except Exception:
                pass
        for p in procs:
            try:
                p.wait(timeout=5)
            except Exception:
                p.kill()

    print("---")
    if _failures:
        print(f"共 {len(_failures)} 项失败: {_failures}")
        return 1
    print("全部验证通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
