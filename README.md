# SSH Proxy - SSH代理服务器

一个用C语言实现的SSH代理服务器，支持多客户端连接、数据转发、命令拦截过滤、认证代填和Web管理界面。

## 功能特性

1. **SSH代理转发** - 支持同时1000+个SSH客户端连接，将数据转发到不同的后端服务器
2. **认证代填** - 保存后端服务器的密码或认证公钥（支持通过RPC接口从第三方系统获取认证信息）
3. **命令解析和记录** - 截获并记录客户端发往后端的命令行
4. **命令过滤** - 根据配置的规则禁止某些命令或发出告警
5. **配置和状态** - 通过本地配置文件或远程RPC配置参数，本地显示状态或通过RPC接口发送状态信息
6. **Web管理界面** - 显示SSH服务器信息和当前登录会话状态

## 系统架构

```
SSH客户端 → [libssh服务端] → [通道桥接] → [终端解析器] → [过滤引擎] → [libssh客户端] → 后端服务器
                                                               ↑
                                                        [审计日志]
                                Web管理界面 ↔ [IPC] ↔ [主进程]
```

### 双进程模型

- **ssh_proxy_main**: SSH代理主进程，处理所有SSH会话、命令过滤、IPC服务端
- **ssh_proxy_web**: Web管理进程，嵌入式HTTP服务器，通过Unix域套接字与主进程通信

### 线程模型

- 主事件线程（libevent + epoll）处理所有SSH I/O（非阻塞）
- 工作线程池处理CPU密集型任务（正则匹配、RPC调用、密钥交换）

## 编译和安装

### 依赖库

**Ubuntu/Debian:**
```bash
sudo apt install build-essential pkg-config \
    libssh-dev libevent-dev libmicrohttpd-dev \
    libjansson-dev libcurl4-openssl-dev libssl-dev
```

**RHEL/CentOS/Fedora:**
```bash
sudo dnf install gcc make pkgconfig \
    libssh-devel libevent-devel libmicrohttpd-devel \
    jansson-devel libcurl-devel openssl-devel
```

### 编译

```bash
make all        # 编译所有二进制文件
make proxy      # 仅编译SSH代理守护进程
make web        # 仅编译Web管理服务器
```

### 安装

```bash
sudo make install
```

安装路径：
- `/usr/local/sbin/ssh_proxy_main` - SSH代理主程序
- `/usr/local/sbin/ssh_proxy_web` - Web管理服务器
- `/etc/ssh_proxy/` - 配置文件目录
- `/usr/local/share/ssh_proxy/web/` - Web前端文件

## 配置

### 主配置文件 (`config/ssh_proxy.conf`)

```json
{
    "listen_address": "0.0.0.0",
    "listen_port": 2222,
    "max_sessions": 0,
    "worker_threads": 0,
    "log_level": 1,
    "web_enabled": true,
    "web_port": 8443,
    "terminal_parser_enabled": true
}
```

### 后端服务器配置 (`config/backends.conf`)

```json
[
    {
        "name": "production-server-1",
        "host": "192.168.1.100",
        "port": 22,
        "auth_type": "password",
        "username": "admin",
        "password": "your_password"
    }
]
```

### 过滤规则配置 (`config/filter_rules.conf`)

```json
[
    {
        "id": "rule-001",
        "name": "Block rm -rf on root",
        "pattern": "^\\s*rm\\s+.*-rf\\s+/",
        "match_type": "regex",
        "action": "deny",
        "message": "DANGER: This command is blocked.",
        "target_users": "*",
        "target_backends": "production-*",
        "priority": 100,
        "enabled": true
    }
]
```

规则动作类型：
- `allow` - 允许执行（默认）
- `deny` - 禁止执行，向客户端显示拒绝消息
- `warn` - 允许执行但显示警告
- `log` - 允许执行并记录到审计日志

匹配类型：
- `exact` - 精确匹配
- `regex` - 正则表达式匹配
- `glob` - 通配符匹配

## 运行

### 启动SSH代理守护进程

```bash
# 前台运行
./bin/ssh_proxy_main -c ./config/ssh_proxy.conf

# 后台守护进程模式
./bin/ssh_proxy_main -c ./config/ssh_proxy.conf -d
```

### 启动Web管理服务器

```bash
./bin/ssh_proxy_web -c ./config/ssh_proxy.conf
```

浏览器访问: `http://localhost:8443`

### 命令行选项

```
  -c, --config FILE    配置文件路径
  -p, --proxy          作为SSH代理运行（默认）
  -w, --web            作为Web管理服务器运行
  -d, --daemon         后台守护进程模式
  -h, --help           显示帮助信息
  -v, --version        显示版本信息
```

## 使用示例

### 连接到SSH代理

```bash
ssh -p 2222 user@proxy-server
```

客户端连接到代理的2222端口后，代理会根据配置将连接转发到对应的后端服务器，并自动填入认证凭据。

### Web管理界面

Web界面提供以下功能：
- **仪表盘** - 活跃会话数、命令统计等概览信息
- **会话管理** - 查看所有活跃会话，可强制终止
- **过滤规则** - 查看和重载过滤规则
- **审计日志** - 查看命令执行历史记录

## 项目结构

```
ssh_proxy/
├── bin/                    # 编译输出
├── build/                  # 构建中间文件
├── config/                 # 配置文件
├── include/                # C头文件（14个）
├── src/                    # C源文件（14个）
├── web/                    # Web前端文件
│   ├── index.html
│   ├── css/dashboard.css
│   └── js/
│       ├── app.js          # SPA框架和API通信
│       ├── sessions.js     # 会话管理
│       ├── stats.js        # 审计日志显示
│       └── filters.js      # 过滤规则管理
├── Makefile                # 构建系统
└── README.md
```

## 核心模块说明

| 模块 | 文件 | 功能 |
|------|------|------|
| 公共定义 | `include/common.h` | 宏定义、枚举、类型别名 |
| 缓冲区 | `src/buffer.c` | 动态字节缓冲区 |
| 日志系统 | `src/logger.c` | 结构化日志和审计日志 |
| 线程池 | `src/thread_pool.c` | 固定大小工作线程池 |
| 配置管理 | `src/config.c` | JSON配置文件加载 |
| SSH代理 | `src/ssh_proxy.c` | 事件循环、连接管理 |
| 会话管理 | `src/ssh_session.c` | 会话生命周期 |
| 通道桥接 | `src/ssh_channel.c` | SSH通道数据中继 |
| 认证模块 | `src/auth.c` | 客户端认证、后端凭据管理 |
| 终端解析 | `src/terminal_parser.c` | VT100/ANSI终端解析 |
| 过滤引擎 | `src/filter_engine.c` | 命令规则匹配 |
| IPC通信 | `src/ipc.c` | Unix域套接字通信 |
| RPC客户端 | `src/rpc_client.c` | HTTP/RPC调用 |
| Web服务器 | `src/web_server.c` | REST API和静态文件服务 |

## 许可证

本项目仅供学习和研究使用。
