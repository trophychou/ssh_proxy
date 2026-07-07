#!/usr/bin/env python3
"""SSH代理客户端 - 设置侧边栏 + 宋体"""
import tkinter as tk
from tkinter import scrolledtext
import threading, os, tempfile
import paramiko

D1="#0d1117"; D2="#161b22"; D3="#21262d"; B="#30363d"
BL="#58a6ff"; GR="#3fb950"; RD="#f85149"; WH="#c9d1d9"; GY="#8b949e"

class SSHClient:
    def __init__(self, root):
        self.root = root
        self.root.title("SSH Proxy Client")
        self.root.geometry("860x620")
        self.root.minsize(600, 400)
        self.root.configure(bg=D1)

        self.proxy_host = tk.StringVar(value="192.168.63.128")
        self.proxy_port = tk.StringVar(value="2222")
        self.username = tk.StringVar(value="ikun")
        self.password = tk.StringVar(value="ikun")
        self.command = tk.StringVar(value="")
        self.settings_visible = tk.BooleanVar(value=True)

        self.build_ui()

    def _lighten(self, h):
        r, g, b = int(h[1:3],16), int(h[3:5],16), int(h[5:7],16)
        return f"#{min(255,r+35):02x}{min(255,g+35):02x}{min(255,b+35):02x}"

    def btn(self, p, text, bg, cmd, bold=False, sz=10, w=None):
        opts = {"text": text, "font": ("宋体", sz, "bold" if bold else "normal"),
                "fg": "white", "bg": bg, "padx": 10, "pady": 3, "cursor": "hand2"}
        if w: opts["width"] = w
        b = tk.Label(p, **opts)
        b.bind("<Button-1>", lambda e: cmd())
        b.bind("<Enter>", lambda e, b=b, bb=bg: b.config(bg=self._lighten(bb)))
        b.bind("<Leave>", lambda e, b=b, bb=bg: b.config(bg=bb))
        return b

    def make_entry(self, parent, var, show=False, width=22):
        e = tk.Entry(parent, textvariable=var, width=width, font=("宋体", 10),
                    bg=D3, fg=WH, insertbackground=WH, relief=tk.FLAT, bd=5)
        if show: e.config(show="•")
        return e

    def build_ui(self):
        # === HEADER ===
        hd = tk.Frame(self.root, bg=D2, height=46)
        hd.pack(fill=tk.X); hd.pack_propagate(False)
        left = tk.Frame(hd, bg=D2); left.pack(side=tk.LEFT, padx=14)
        tk.Label(left, text="SSH Proxy Client", font=("宋体", 14, "bold"),
                fg=WH, bg=D2).pack(side=tk.LEFT)
        tk.Label(left, text="│", fg=B, bg=D2).pack(side=tk.LEFT, padx=8)
        self.addr_label = tk.Label(left, text="192.168.63.128:2222",
                                    font=("宋体", 10), fg=GY, bg=D2)
        self.addr_label.pack(side=tk.LEFT)

        right = tk.Frame(hd, bg=D2); right.pack(side=tk.RIGHT, padx=12)
        ts = tk.Label(right, text="⚙", font=("宋体", 16), fg=GY, bg=D2, cursor="hand2")
        ts.pack(side=tk.RIGHT, padx=6); ts.bind("<Button-1>", lambda e: self.toggle_settings())
        self.btn(right, "🔗 Shell", GR, self.interactive_connect, bold=True, sz=10).pack(side=tk.RIGHT, padx=4)

        # === BODY ===
        body = tk.Frame(self.root, bg=D1)
        body.pack(fill=tk.BOTH, expand=True)

        # Settings sidebar
        self.sidebar = tk.Frame(body, bg=D2, width=220)
        self.sidebar.pack(side=tk.LEFT, fill=tk.Y)
        self.sidebar.pack_propagate(False)

        tk.Label(self.sidebar, text="  连接设置", font=("宋体", 11, "bold"),
                fg=WH, bg=D2).pack(anchor=tk.W, pady=(14,10), padx=14)

        fields = [
            ("服务器 IP", self.proxy_host, False),
            ("端口", self.proxy_port, False),
            ("用户名", self.username, False),
            ("密码", self.password, True),
        ]
        for label, var, show in fields:
            row = tk.Frame(self.sidebar, bg=D2)
            row.pack(fill=tk.X, padx=14, pady=2)
            tk.Label(row, text=label, fg=GY, bg=D2, font=("宋体", 9),
                    width=7, anchor=tk.W).pack(side=tk.LEFT)
            self.make_entry(row, var, show, width=14).pack(side=tk.LEFT)

        tk.Label(self.sidebar, text="", bg=D2).pack(pady=6)

        self.save_btn = self.btn(self.sidebar, "保存设置", BL, self.save_settings, sz=9)
        self.save_btn.pack(pady=4)

        # Main area
        main = tk.Frame(body, bg=D1)
        main.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        # Command input
        cmd_row = tk.Frame(main, bg=D2, height=38)
        cmd_row.pack(fill=tk.X, padx=(8,0), pady=(0,6))
        cmd_row.pack_propagate(False)
        tk.Label(cmd_row, text=" $", font=("宋体", 13, "bold"),
                fg=GR, bg=D2).pack(side=tk.LEFT, padx=(10,4))
        self.cmd_entry = tk.Entry(cmd_row, textvariable=self.command,
                                   font=("宋体", 11), bg=D2, fg=WH,
                                   insertbackground=WH, relief=tk.FLAT, bd=6)
        self.cmd_entry.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self.cmd_entry.bind("<Return>", lambda e: self.exec_command())
        self.btn(cmd_row, "执行", BL, self.exec_command, bold=True, sz=10).pack(side=tk.RIGHT, padx=(6,10))

        # Output console
        out_fr = tk.Frame(main, bg=D2)
        out_fr.pack(fill=tk.BOTH, expand=True, padx=(8,0))
        th = tk.Frame(out_fr, bg=D3, height=26)
        th.pack(fill=tk.X); th.pack_propagate(False)
        tk.Label(th, text="  控制台输出", font=("宋体", 9), fg=GY, bg=D3).pack(side=tk.LEFT)
        self.btn(th, "清空", D3, lambda: self.output.delete(1.0,tk.END), sz=9).pack(side=tk.RIGHT, padx=6)

        self.output = scrolledtext.ScrolledText(
            out_fr, bg=D1, fg="#e6edf3", font=("宋体", 10),
            wrap=tk.WORD, relief=tk.FLAT, bd=0, padx=10, pady=6,
            insertbackground=WH, selectbackground=BL)
        self.output.pack(fill=tk.BOTH, expand=True)
        self.output.tag_config("err", foreground=RD)
        self.output.tag_config("ok", foreground=GR)
        self.output.tag_config("cmd", foreground=BL)
        self.output.tag_config("info", foreground=GY)

        # Status bar
        sb = tk.Frame(self.root, bg=D2, height=26)
        sb.pack(fill=tk.X, side=tk.BOTTOM); sb.pack_propagate(False)
        tk.Label(sb, text="就绪", font=("宋体", 9), fg=GY, bg=D2).pack(side=tk.LEFT, padx=14)

    def toggle_settings(self):
        if self.settings_visible.get():
            self.sidebar.pack_forget()
            self.settings_visible.set(False)
        else:
            self.sidebar.pack(side=tk.LEFT, fill=tk.Y, before=self.root.winfo_children()[1].winfo_children()[1])
            self.settings_visible.set(True)

    def save_settings(self):
        self.addr_label.config(text=f"{self.proxy_host.get()}:{self.proxy_port.get()}")
        self.log("✅ 设置已保存", "ok")

    def log(self, text, tag=None):
        self.output.insert(tk.END, text+"\n", tag or "")
        self.output.see(tk.END)

    def run_cmd(self, cmd):
        self.cmd_entry.config(state=tk.DISABLED)
        def worker():
            try:
                c = paramiko.SSHClient(); c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                c.connect(hostname=self.proxy_host.get(), port=int(self.proxy_port.get()),
                         username=self.username.get(), password=self.password.get(), timeout=15)
                t = c.get_transport(); ch = t.open_session(); ch.exec_command(cmd)
                # Collect ALL output with timeout
                import time, select
                ch.settimeout(2.0)
                all_out = b""; all_err = b""
                try:
                    while True:
                        data = ch.recv(4096)
                        if not data: break
                        all_out += data
                except: pass
                try:
                    while True:
                        data = ch.recv_stderr(4096)
                        if not data: break
                        all_err += data
                except: pass
                ch.close(); c.close()
                if all_out:
                    self.root.after(0, lambda o=all_out.decode('utf-8','replace'): self.log(o.rstrip()))
                if all_err:
                    self.root.after(0, lambda e=all_err.decode('utf-8','replace'): self.log(f"ERR: {e.rstrip()}", "err"))
                if not all_out and not all_err:
                    self.root.after(0, lambda: self.log("(无输出)", "info"))
            except paramiko.AuthenticationException:
                self.root.after(0, lambda: self.log("❌ 认证失败", "err"))
            except Exception as e:
                self.root.after(0, lambda: self.log(f"❌ {e}", "err"))
            finally:
                self.root.after(0, lambda: self.cmd_entry.config(state=tk.NORMAL))
        threading.Thread(target=worker, daemon=True).start()

    def exec_command(self):
        cmd = self.command.get().strip()
        if not cmd: return
        self.log(f"\n$ {cmd}", "cmd")
        self.command.set("")  # 清空输入
        self.run_cmd(cmd)

    def interactive_connect(self):
        self.log("正在打开 Shell...", "info")
        vbs = f'''Set WshShell = WScript.CreateObject("WScript.Shell")
WshShell.Run "cmd /c title SSH Shell && ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p {self.proxy_port.get()} {self.username.get()}@{self.proxy_host.get()}", 1
WScript.Sleep 2500
WshShell.SendKeys "{self.password.get()}"
WshShell.SendKeys "~"
'''
        tmp = os.path.join(tempfile.gettempdir(), "ssh_shell.vbs")
        with open(tmp,'w') as f: f.write(vbs)
        os.system(f'start wscript //B "{tmp}"')
        self.log("✅ Shell 窗口已打开", "ok")

if __name__ == "__main__":
    root = tk.Tk()
    SSHClient(root)
    root.mainloop()
