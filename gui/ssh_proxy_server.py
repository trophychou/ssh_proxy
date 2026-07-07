#!/usr/bin/env python3
"""
SSH代理 - 服务管理面板 (含过滤规则管理)
"""
import tkinter as tk
from tkinter import ttk, scrolledtext, simpledialog, messagebox
import threading, os, json, paramiko

D1="#0d1117"; D2="#161b22"; D3="#21262d"; B="#30363d"
BL="#58a6ff"; GR="#3fb950"; RD="#f85149"; WH="#c9d1d9"; GY="#8b949e"; OR="#d2991d"

RULES_PATH = "/etc/ssh_proxy/filter_rules.conf"

class FilterRuleDialog(tk.Toplevel):
    def __init__(self, parent, rule=None):
        super().__init__(parent); self.title("编辑规则" if rule else "添加规则")
        self.geometry("600x450"); self.configure(bg=D2); self.result = None
        self.transient(parent); self.grab_set()

        self.fields = {}
        defaults = rule or {"id":"rule-new","name":"","pattern":"","match_type":"regex",
                            "action":"deny","message":"","target_users":"*",
                            "target_backends":"*","priority":"50","enabled":True}

        canvas = tk.Canvas(self, bg=D2, highlightthickness=0)
        scrollbar = tk.Scrollbar(self, orient=tk.VERTICAL, command=canvas.yview)
        scroll_frame = tk.Frame(canvas, bg=D2)
        scroll_frame.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.create_window((0,0), window=scroll_frame, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)

        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        labels = {
            "id":"规则ID","name":"名称","pattern":"匹配模式","match_type":"匹配类型(regex/exact/glob)",
            "action":"动作(deny/warn/log/allow)","message":"提示消息","target_users":"目标用户",
            "target_backends":"目标后端","priority":"优先级","enabled":"启用(true/false)"
        }

        for i, (key, label) in enumerate(labels.items()):
            tk.Label(scroll_frame, text=label, fg=GY, bg=D2, font=("宋体",10)).grid(row=i,column=0,sticky=tk.W,padx=10,pady=3)
            val = defaults.get(key, "")
            e = tk.Entry(scroll_frame, width=55, font=("宋体",10), bg=D3,fg=WH,insertbackground=WH,relief=tk.FLAT,bd=5)
            e.insert(0, str(val))
            e.grid(row=i, column=1, padx=10, pady=3)
            self.fields[key] = e

        # Buttons
        bf = tk.Frame(self, bg=D2)
        bf.pack(pady=12)
        for text, bg, cmd in [("保存",GR,self.save),("取消",GY,self.destroy)]:
            b = tk.Label(bf, text=text, font=("宋体",11,"bold"), fg="white",bg=bg,padx=20,pady=5,cursor="hand2")
            b.pack(side=tk.LEFT, padx=10)
            b.bind("<Button-1>", lambda e,c=cmd: c())

    def save(self):
        self.result = {k: e.get() for k, e in self.fields.items()}
        # Convert types
        try: self.result["priority"] = int(self.result["priority"])
        except: self.result["priority"] = 50
        self.result["enabled"] = self.result["enabled"].lower() in ("true","1","yes")
        self.destroy()

class ProxyManager:
    def __init__(self, root):
        self.root = root
        self.root.title("SSH Proxy Manager")
        self.root.geometry("750x600")
        self.root.minsize(600, 500)
        self.root.configure(bg=D1)

        self.vm_ip = tk.StringVar(value="192.168.63.128")
        self.vm_user = tk.StringVar(value="ikun")
        self.vm_pass = tk.StringVar(value="ikun")
        self.web_port = tk.StringVar(value="8080")
        self.proxy_status = tk.StringVar(value="● 未检测")
        self.rules = []
        self.rules_modified = False

        self.build_ui()
        self.root.after(500, self.check_status)
        self.root.after(3000, self.auto_refresh)  # 每3秒自动刷新

    def _lighten(self, h):
        r,g,b=int(h[1:3],16),int(h[3:5],16),int(h[5:7],16)
        return f"#{min(255,r+35):02x}{min(255,g+35):02x}{min(255,b+35):02x}"

    def btn(self, p, text, bg, cmd, bold=False, sz=10, w=None):
        opts = {"text":text,"font":("宋体",sz,"bold" if bold else "normal"),
                "fg":"white","bg":bg,"padx":10,"pady":3,"cursor":"hand2"}
        if w: opts["width"]=w
        b = tk.Label(p, **opts)
        b.bind("<Button-1>", lambda e:cmd())
        b.bind("<Enter>", lambda e,b=b,bb=bg: b.config(bg=self._lighten(bb)))
        b.bind("<Leave>", lambda e,b=b,bb=bg: b.config(bg=bb))
        return b

    def build_ui(self):
        # Header
        hd = tk.Frame(self.root, bg=D2, height=46)
        hd.pack(fill=tk.X); hd.pack_propagate(False)
        tk.Label(hd, text="SSH Proxy Manager", font=("宋体",14,"bold"),fg=WH,bg=D2).pack(side=tk.LEFT,padx=14)

        # Status + service buttons
        card = tk.Frame(self.root, bg=D2)
        card.pack(fill=tk.X, padx=10, pady=8)
        tk.Label(card, text="服务状态:", font=("宋体",10),fg=GY,bg=D2).pack(side=tk.LEFT,padx=(12,4))
        self.status_label = tk.Label(card, textvariable=self.proxy_status, font=("宋体",12,"bold"),fg=GY,bg=D2)
        self.status_label.pack(side=tk.LEFT, padx=6)

        for text, bg, cmd in [("▶ 启动",GR,self.start_proxy),("■ 停止",RD,self.stop_proxy),
                               ("🔍 检查",BL,self.check_status),("⚡ 并发测试",OR,self.concurrent_test),
                               ("🌐 Web","#6e40c9",
                                lambda:os.startfile(f"http://{self.vm_ip.get()}:{self.web_port.get()}"))]:
            self.btn(card, text, bg, cmd, bold=True, sz=9).pack(side=tk.RIGHT, padx=3)

        # Stats bar
        stats = tk.Frame(self.root, bg=D2)
        stats.pack(fill=tk.X, padx=10, pady=(0,6))
        self.stat_labels = {}
        for name, label in [("sessions","总会话"),("processed","已处理命令"),("blocked","已拦截命令"),("backends","后端数")]:
            sf = tk.Frame(stats, bg=D2); sf.pack(side=tk.LEFT, padx=18)
            tk.Label(sf, text=label, font=("宋体",9),fg=GY,bg=D2).pack(side=tk.LEFT)
            val = tk.Label(sf, text="--", font=("宋体",11,"bold"),fg=WH,bg=D2)
            val.pack(side=tk.LEFT, padx=4)
            self.stat_labels[name] = val
        self.btn(stats, "刷新统计", D3, self.refresh_stats, sz=9).pack(side=tk.RIGHT)

        # Tab bar
        tabs = tk.Frame(self.root, bg=D1)
        tabs.pack(fill=tk.X, padx=10)
        self.tab_buttons = {}
        self.tab_frames = {}
        for name in ["审计日志", "RPC认证", "过滤规则", "连接配置", "运行日志"]:
            f = tk.Frame(self.root, bg=D1)
            self.tab_frames[name] = f
            btn = tk.Label(tabs, text=name, font=("宋体",10,"bold" if name=="过滤规则" else "normal"),
                          fg=BL if name=="过滤规则" else GY, bg=D1, padx=16, pady=6, cursor="hand2")
            btn.pack(side=tk.LEFT)
            btn.bind("<Button-1>", lambda e, n=name: self.show_tab(n))
            self.tab_buttons[name] = btn

        # ===== AUDIT LOG TAB =====
        af = self.tab_frames["审计日志"]
        atb = tk.Frame(af, bg=D2, height=36)
        atb.pack(fill=tk.X, padx=10, pady=(10,4))
        self.btn(atb, "🔄 刷新日志", BL, self.load_audit_log, bold=True, sz=9).pack(side=tk.LEFT, padx=3)
        tk.Label(atb, text="最近100条命令记录", font=("宋体",9),fg=GY,bg=D2).pack(side=tk.LEFT, padx=10)

        # Audit log using Treeview table
        columns = ("时间","会话","用户","后端","动作","命令")
        self.audit_tree = ttk.Treeview(af, columns=columns, show="headings",
                                        height=15, selectmode="browse")
        for col in columns:
            self.audit_tree.heading(col, text=col)
        col_widths = [130, 80, 60, 80, 55, 300]
        for col, w in zip(columns, col_widths):
            self.audit_tree.column(col, width=w, anchor=tk.CENTER)
        self.audit_tree.column("命令", anchor=tk.W)

        # Scrollbar
        tree_scroll = ttk.Scrollbar(af, orient=tk.VERTICAL, command=self.audit_tree.yview)
        self.audit_tree.configure(yscrollcommand=tree_scroll.set)
        self.audit_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=10, pady=(4,10))
        tree_scroll.pack(side=tk.RIGHT, fill=tk.Y, padx=(0,10), pady=(4,10))

        # Style for treeview
        style = ttk.Style()
        style.configure("Treeview", background=D1, foreground=WH, fieldbackground=D1, font=("宋体",9))
        style.configure("Treeview.Heading", background=D3, foreground=WH, font=("宋体",9,"bold"))
        style.map("Treeview", background=[("selected", BL)])

        # ===== RPC TAB =====
        rf = self.tab_frames["RPC认证"]
        rtb = tk.Frame(rf, bg=D2, height=36)
        rtb.pack(fill=tk.X, padx=10, pady=(10,4))
        self.btn(rtb, "▶ 启动Mock RPC", GR, self.start_mock_rpc, bold=True, sz=9).pack(side=tk.LEFT, padx=3)
        self.btn(rtb, "■ 停止Mock RPC", RD, self.stop_mock_rpc, sz=9).pack(side=tk.LEFT, padx=3)
        self.rpc_status_label = tk.Label(rtb, text="● 未启动", font=("宋体",10),fg=GY,bg=D2)
        self.rpc_status_label.pack(side=tk.LEFT, padx=10)

        self.rpc_text = scrolledtext.ScrolledText(rf, bg=D1, fg="#e6edf3", font=("宋体",10),
                                                    wrap=tk.WORD, relief=tk.FLAT, bd=0, padx=10, pady=6)
        self.rpc_text.pack(fill=tk.BOTH, expand=True, padx=10, pady=(4,10))
        self.rpc_text.tag_config("req", foreground=BL)
        self.rpc_text.tag_config("resp", foreground=GR)
        self.rpc_text.tag_config("info", foreground=GY)

        # ===== FILTER RULES TAB =====
        f = self.tab_frames["过滤规则"]
        self.show_tab("过滤规则")

        # Toolbar
        tb = tk.Frame(f, bg=D2, height=36)
        tb.pack(fill=tk.X, padx=10, pady=(10,4))
        self.btn(tb, "+ 添加规则", GR, self.add_rule, bold=True, sz=9).pack(side=tk.LEFT, padx=3)
        self.btn(tb, "✎ 编辑选中", BL, self.edit_rule, sz=9).pack(side=tk.LEFT, padx=3)
        self.btn(tb, "✕ 删除选中", RD, self.delete_rule, sz=9).pack(side=tk.LEFT, padx=3)
        self.btn(tb, "📥 加载规则", D3, self.load_rules, sz=9).pack(side=tk.LEFT, padx=3)
        self.btn(tb, "📤 保存规则", "#6e40c9", self.save_rules, sz=9).pack(side=tk.LEFT, padx=3)
        self.btn(tb, "🔄 热重载", OR, self.reload_rules, sz=9).pack(side=tk.LEFT, padx=3)

        # Rules listbox
        self.rules_list = tk.Listbox(f, bg=D1, fg=WH, font=("宋体",10), selectbackground=BL,
                                      selectforeground="white", relief=tk.FLAT, bd=0)
        self.rules_list.pack(fill=tk.BOTH, expand=True, padx=10, pady=(4,10))
        self.rules_list.bind("<Double-Button-1>", lambda e: self.edit_rule())

        # ===== CONFIG TAB =====
        cfg = self.tab_frames["连接配置"]
        cf = tk.Frame(cfg, bg=D2)
        cf.pack(fill=tk.X, padx=10, pady=10)
        tk.Label(cf, text="虚拟机连接配置", font=("宋体",11,"bold"),fg=WH,bg=D2).pack(anchor=tk.W,padx=14,pady=(10,6))
        for label, var, show in [("IP地址",self.vm_ip,False),("用户名",self.vm_user,False),
                                  ("密码",self.vm_pass,True),("Web端口",self.web_port,False)]:
            r = tk.Frame(cf, bg=D2); r.pack(fill=tk.X, padx=14, pady=2)
            tk.Label(r, text=label, fg=GY, bg=D2, font=("宋体",10),width=8,anchor=tk.E).pack(side=tk.LEFT)
            e = tk.Entry(r, textvariable=var, font=("宋体",10),bg=D3,fg=WH,insertbackground=WH,relief=tk.FLAT,bd=5,width=30)
            if show: e.config(show="•")
            e.pack(side=tk.LEFT, padx=8)

        # ===== LOG TAB =====
        logf = self.tab_frames["运行日志"]
        self.log_text = scrolledtext.ScrolledText(logf, bg=D1, fg="#98c379", font=("宋体",10),
                                                   wrap=tk.WORD, relief=tk.FLAT, bd=0, padx=10, pady=6)
        self.log_text.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

    def show_tab(self, name):
        for n, b in self.tab_buttons.items():
            if n == name: b.config(fg=BL, font=("宋体",10,"bold"))
            else: b.config(fg=GY, font=("宋体",10,"normal"))
        for n, f in self.tab_frames.items():
            if n == name: f.pack(fill=tk.BOTH, expand=True, padx=0)
            else: f.pack_forget()
        if name == "审计日志":
            self.load_audit_log()

    def log(self, msg):
        self.log_text.insert(tk.END, msg+"\n")
        self.log_text.see(tk.END)

    def ssh_connect(self):
        c = paramiko.SSHClient(); c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        c.connect(hostname=self.vm_ip.get(), username=self.vm_user.get(),
                  password=self.vm_pass.get(), timeout=10)
        return c

    def ssh_exec(self, cmd):
        c = self.ssh_connect()
        _, stdout, stderr = c.exec_command(cmd, timeout=30)
        out = stdout.read().decode('utf-8','replace')
        err = stderr.read().decode('utf-8','replace')
        c.close()
        return out+err

    def bg(self, fn):
        def w():
            try: fn()
            except Exception as e: self.root.after(0, lambda: self.log(f"❌ {e}"))
        threading.Thread(target=w, daemon=True).start()

    def _set_status(self, text, color):
        self.proxy_status.set(text)
        self.status_label.config(fg=color)

    def start_proxy(self):
        self.log("▶ 启动代理...")
        def do():
            self.ssh_exec("pkill -9 ssh_proxy_main 2>/dev/null; pkill -9 ssh_proxy_web 2>/dev/null; sleep 1; "
                         "nohup ssh_proxy_main -c /etc/ssh_proxy/ssh_proxy.conf > /tmp/proxy.log 2>&1 & "
                         "sleep 2; "
                         "nohup ssh_proxy_web -c /etc/ssh_proxy/ssh_proxy.conf > /tmp/web.log 2>&1 & "
                         "echo DONE")
            self.root.after(0, lambda: self.log("✅ 代理启动完成"))
            self.root.after(0, lambda: self._set_status("● 运行中", GR))
        self.bg(do)

    def stop_proxy(self):
        self.log("■ 停止代理...")
        def do():
            self.ssh_exec("pkill -9 ssh_proxy_main 2>/dev/null; pkill -9 ssh_proxy_web 2>/dev/null; echo STOPPED")
            self.root.after(0, lambda: self.log("✅ 代理已停止"))
            self.root.after(0, lambda: self._set_status("● 已停止", RD))
        self.bg(do)

    def auto_refresh(self):
        """每3秒自动更新统计和审计日志"""
        if self.proxy_status.get().startswith("● 运行中"):
            self.refresh_stats()
            self.load_audit_log()
            if self.rpc_status_label.cget("text").startswith("● 运行中"):
                self.refresh_rpc_log()
        self.root.after(3000, self.auto_refresh)

    def check_status(self):
        def do():
            try:
                out = self.ssh_exec("pgrep -c ssh_proxy_main 2>/dev/null || echo 0")
                c = int(out.strip()) if out.strip().isdigit() else 0
                self.root.after(0, lambda: self._set_status(f"● 运行中 ({c}进程)" if c>0 else "● 未运行",
                                                              GR if c>0 else RD))
                self.root.after(0, lambda: self.log(f"✅ 代理{'运行中' if c>0 else '未运行'} ({c}进程)"))
                if c > 0: self.refresh_stats()
            except:
                self.root.after(0, lambda: self._set_status("● 无法连接", RD))
        self.bg(do)

    def load_audit_log(self):
        def do():
            try:
                out = self.ssh_exec("tail -100 /var/log/ssh_proxy/audit.log 2>/dev/null")
                self.root.after(0, lambda: self.audit_tree.delete(*self.audit_tree.get_children()))
                if not out.strip(): return
                import re
                data = []
                for line in out.strip().split('\n'):
                    m = re.search(r'\[([^\]]+)\]', line); time = m.group(1) if m else ""
                    m = re.search(r'session=(\S+)', line); session = m.group(1) if m else ""
                    m = re.search(r'user=(\S+)', line); user = m.group(1) if m else ""
                    m = re.search(r'backend=(\S+)', line); backend = m.group(1) if m else ""
                    m = re.search(r'action=(\S+)', line); action = m.group(1) if m else ""
                    m = re.search(r'cmd="([^"]*)"', line); cmd = m.group(1) if m else ""
                    tag = "normal"
                    if action == "DENY": tag = "deny"
                    elif action == "WARN": tag = "warn"
                    data.append((time[:19], session[:8], user, backend, action, cmd[:60], tag))
                # Batch insert all rows, then scroll to bottom
                def populate():
                    self.audit_tree.tag_configure("deny", foreground=RD)
                    self.audit_tree.tag_configure("warn", foreground=OR)
                    for row in data:
                        self.audit_tree.insert("", tk.END, values=row[:6], tags=(row[6],))
                    children = self.audit_tree.get_children()
                    if children:
                        self.audit_tree.see(children[-1])
                self.root.after(0, populate)
            except Exception as e:
                self.root.after(0, lambda: self.log(f"❌ {e}"))
        self.bg(do)

    def concurrent_test(self):
        n = simpledialog.askinteger("并发测试",
            "输入并发连接数 (已实测1000):", minvalue=10, maxvalue=1000, initialvalue=200)
        if not n: return
        self.log(f"⚡ 开始 {n} 并发测试...")
        def do():
            out = self.ssh_exec(f"python3 /mnt/hgfs/ssh_proxy/gui/concurrent_test.py {n} 127.0.0.1 2222 2>&1")
            for line in out.split('\n'):
                if "成功" in line:
                    self.root.after(0, lambda l=line: self.log(f"✅ {l.strip()}"))
            import time; time.sleep(2)
            self.root.after(0, self.refresh_stats)
            self.root.after(0, self.check_status)
        self.bg(do)

    def start_mock_rpc(self):
        self.log("启动 Mock RPC 认证服务...")
        def do():
            script = '''from http.server import HTTPServer,BaseHTTPRequestHandler
import json
class H(BaseHTTPRequestHandler):
 def do_POST(self):
  b=self.rfile.read(int(self.headers['Content-Length'])).decode()
  with open("/tmp/rpc_log.txt","a") as f:
   if '/verify' in self.path:
    f.write(f"[RPC VERIFY] <- {b}\\n");resp=b'{"ok":true}'
   elif '/get_credentials' in self.path:
    f.write(f"[RPC CREDS] <- {b}\\n");resp=b'{"username":"ikun","password":"ikun"}'
   else:
    f.write(f"[RPC OTHER] {self.path} <- {b}\\n");resp=b'{"ok":true}'
   f.write(f"[RPC] -> {resp.decode()}\\n")
  self.send_response(200);self.send_header('Content-Type','application/json');self.end_headers()
  self.wfile.write(resp)
 def log_message(self,*a):pass
HTTPServer(('',9999),H).serve_forever()
'''
            self.ssh_exec(f"sudo fuser -k 9999/tcp 2>/dev/null; echo ''>/tmp/rpc_log.txt")
            self.ssh_exec(f"echo '{script}' > /tmp/mock_rpc.py")
            self.ssh_exec("nohup python3 /tmp/mock_rpc.py > /dev/null 2>&1 & sleep 1; echo STARTED")
            self.root.after(0, lambda: self.log("✅ Mock RPC 已启动 (端口9999)"))
            self.root.after(0, lambda: self.rpc_status_label.config(text="● 运行中", fg=GR))
            self.root.after(0, self.refresh_rpc_log)
        self.bg(do)

    def stop_mock_rpc(self):
        self.log("停止 Mock RPC...")
        def do():
            self.ssh_exec("sudo fuser -k 9999/tcp 2>/dev/null; echo STOPPED")
            self.root.after(0, lambda: self.log("✅ Mock RPC 已停止"))
            self.root.after(0, lambda: self.rpc_status_label.config(text="● 未启动", fg=GY))
        self.bg(do)

    def refresh_rpc_log(self):
        def do():
            try:
                out = self.ssh_exec("cat /tmp/rpc_log.txt 2>/dev/null | tail -50")
                self.root.after(0, lambda: self.rpc_text.delete(1.0, tk.END))
                for line in out.split('\n'):
                    if 'VERIFY' in line or 'CREDS' in line:
                        self.root.after(0, lambda l=line: self.rpc_text.insert(tk.END, l+"\n", "req"))
                    elif '[RPC] ->' in line:
                        self.root.after(0, lambda l=line: self.rpc_text.insert(tk.END, l+"\n", "resp"))
                    elif line.strip():
                        self.root.after(0, lambda l=line: self.rpc_text.insert(tk.END, l+"\n", "info"))
            except: pass
        self.bg(do)

    def refresh_stats(self):
        def do():
            try:
                # Count audit log entries
                total = self.ssh_exec(
                    "wc -l < /var/log/ssh_proxy/audit.log 2>/dev/null || echo 0").strip()
                blocked = self.ssh_exec(
                    "grep -c 'action=DENY' /var/log/ssh_proxy/audit.log 2>/dev/null || echo 0").strip()
                sessions = self.ssh_exec(
                    "wc -l < /var/log/ssh_proxy/audit.log 2>/dev/null || echo 0").strip()

                self.root.after(0, lambda: self.stat_labels["sessions"].config(text=str(sessions)))
                self.root.after(0, lambda: self.stat_labels["processed"].config(text=str(total)))
                self.root.after(0, lambda: self.stat_labels["blocked"].config(text=str(blocked)))
            except: pass
        self.bg(do)

    # ===== Rule management =====
    def load_rules(self):
        self.log("📥 加载过滤规则...")
        def do():
            try:
                c = self.ssh_connect()
                sftp = c.open_sftp()
                content = sftp.open(RULES_PATH,'r').read().decode('utf-8')
                sftp.close(); c.close()
                self.rules = json.loads(content)
                self.root.after(0, self.refresh_rule_list)
                self.root.after(0, lambda: self.log(f"✅ 加载了 {len(self.rules)} 条规则"))
            except Exception as e:
                self.root.after(0, lambda: self.log(f"❌ {e}"))
        self.bg(do)

    def save_rules(self):
        if not self.rules:
            self.log("⚠ 没有规则可保存，请先加载")
            return
        self.log("📤 保存规则...")
        def do():
            try:
                content = json.dumps(self.rules, indent=2, ensure_ascii=False)
                c = self.ssh_connect()
                sftp = c.open_sftp()
                with sftp.open(RULES_PATH, 'w') as f:
                    f.write(content)
                sftp.close(); c.close()
                self.root.after(0, lambda: self.log("✅ 规则已保存"))
            except Exception as e:
                self.root.after(0, lambda: self.log(f"❌ {e}"))
        self.bg(do)

    def reload_rules(self):
        self.log("🔄 热重载规则...")
        def do():
            out = self.ssh_exec("pkill -HUP ssh_proxy_main 2>/dev/null; echo RELOADED")
            self.root.after(0, lambda: self.log("✅ 热重载信号已发送"))
        self.bg(do)

    def refresh_rule_list(self):
        self.rules_list.delete(0, tk.END)
        for r in self.rules:
            action = r.get('action','?')
            enabled = "✓" if r.get('enabled',True) else "✗"
            pattern = r.get('pattern','')[:30]
            self.rules_list.insert(tk.END,
                f"[{enabled}] {r.get('id','?')} | {action.upper():5s} | prio={r.get('priority',0):3d} | {pattern:30s} | {r.get('name','')[:40]}")

    def add_rule(self):
        dlg = FilterRuleDialog(self.root)
        self.root.wait_window(dlg)
        if dlg.result:
            self.rules.append(dlg.result)
            self.refresh_rule_list()
            self.rules_modified = True
            self.log(f"✅ 规则已添加: {dlg.result['id']} (未保存，请点保存)")

    def edit_rule(self):
        sel = self.rules_list.curselection()
        if not sel:
            self.log("⚠ 请先选中一条规则")
            return
        idx = sel[0]
        dlg = FilterRuleDialog(self.root, self.rules[idx])
        self.root.wait_window(dlg)
        if dlg.result:
            self.rules[idx] = dlg.result
            self.refresh_rule_list()
            self.rules_modified = True
            self.log(f"✅ 规则已修改: {dlg.result['id']} (未保存，请点保存)")

    def delete_rule(self):
        sel = self.rules_list.curselection()
        if not sel:
            self.log("⚠ 请先选中一条规则")
            return
        idx = sel[0]
        r = self.rules.pop(idx)
        self.refresh_rule_list()
        self.rules_modified = True
        self.log(f"✅ 规则已删除: {r.get('id','?')} (未保存，请点保存)")


if __name__ == "__main__":
    root = tk.Tk()
    ProxyManager(root)
    root.mainloop()
