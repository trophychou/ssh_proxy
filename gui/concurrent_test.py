#!/usr/bin/env python3
"""
SSH代理并发测试工具 - 用线程池发起指定数量的SSH连接
用法: python concurrent_test.py <并发数> [代理IP] [代理端口]
默认: python concurrent_test.py 1000 192.168.63.128 2222
"""
import sys
import time
import threading
import paramiko

def test_connection(host, port, user, password, cmd, results, idx):
    """单个连接测试"""
    try:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(hostname=host, port=port, username=user,
                      password=password, timeout=10)
        _, stdout, stderr = client.exec_command(cmd, timeout=10)
        out = stdout.read().decode('utf-8', 'replace')
        client.close()
        results[idx] = ("OK", out.strip())
    except Exception as e:
        results[idx] = ("FAIL", str(e)[:60])

def main():
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 200
    host = sys.argv[2] if len(sys.argv) > 2 else "192.168.63.128"
    port = int(sys.argv[3]) if len(sys.argv) > 3 else 2222
    user = "ikun"
    password = "ikun"
    cmd = "echo ok"

    results = [None] * count
    threads = []
    ok = 0
    fail = 0

    print(f"SSH Proxy 并发测试工具")
    print(f"目标: {host}:{port}  并发数: {count}")
    print(f"开始时间: {time.strftime('%H:%M:%S')}")
    print("-" * 50)

    start = time.time()

    # 分批启动，每批 50 个，避免瞬间压垮系统
    batch = 50
    for offset in range(0, count, batch):
        batch_count = min(batch, count - offset)
        batch_threads = []
        for i in range(offset, offset + batch_count):
            t = threading.Thread(target=test_connection,
                                args=(host, port, user, password, cmd, results, i))
            t.start()
            batch_threads.append(t)

        # 等这批完成
        for t in batch_threads:
            t.join(timeout=15)

        # 统计这批
        batch_ok = sum(1 for r in results[offset:offset+batch_count] if r and r[0] == "OK")
        print(f"  已连接: {offset+batch_count:4d}/{count:4d}  成功: {batch_ok}  耗时: {time.time()-start:.1f}s")

    elapsed = time.time() - start

    ok = sum(1 for r in results if r and r[0] == "OK")
    fail = count - ok

    print("-" * 50)
    print(f"结果: 成功 {ok}/{count} ({100*ok/count:.1f}%)  失败 {fail}  总耗时 {elapsed:.1f}s")
    print(f"结束时间: {time.strftime('%H:%M:%S')}")

    if fail > 0:
        # 显示前几个失败原因
        failures = [r for r in results if r and r[0] == "FAIL"]
        print(f"\n失败示例 (共{fail}个):")
        for f in failures[:5]:
            print(f"  {f[1]}")

if __name__ == "__main__":
    main()
