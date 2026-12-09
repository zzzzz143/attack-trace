"""集中配置。

所有连接参数、阈值、路径都在这里，禁止在业务脚本里硬编码。
支持三种来源，优先级从高到低：
  1. 进程环境变量
  2. 项目根目录下的 .env 文件
  3. 本文件内的默认值
"""

from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


def _load_dotenv(path: Path) -> None:
    """极简 .env 解析：KEY=VALUE，忽略注释与空行，不覆盖已有环境变量。"""
    if not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip("'\"")
        if key and key not in os.environ:
            os.environ[key] = value


_load_dotenv(BASE_DIR / ".env")


def _str(name: str, default: str) -> str:
    return os.environ.get(name, default)


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


# --------------------------------------------------------------------------
# ClickHouse（日志/流量侧）
# --------------------------------------------------------------------------
CH_URL = _str("CH_URL", "http://127.0.0.1:18001")
CH_SOCKET = _str("CH_SOCKET", "")
CH_USER = _str("CH_USER", "default")
CH_PASS = _str("CH_PASS", "")
CH_EXPORT_PASS = _str("CH_EXPORT_PASS", "") or CH_PASS
CH_TIMEOUT = _float("CH_TIMEOUT", 120.0)

# --------------------------------------------------------------------------
# 设备库（交换机侧：ARP 表 / MAC 表 / LLDP，另一台 ClickHouse）
# --------------------------------------------------------------------------
# 与日志侧不是同一套库。netdev 库记录的是各交换机每轮采集到的 ARP 表和 MAC 表，
# 用来把「一个 IP」继续追到「哪台交换机、哪个端口、哪个 VLAN」——
# 服务器这类没有登录账号的资产，认证库查不到，只能靠它定位到物理位置。
# 一般通过 SSH 隧道暴露到本地：ssh -N -L 127.0.0.1:18002:127.0.0.1:8123 user@host -p 2023
CH2_URL = _str("CH2_URL", "http://127.0.0.1:18002")
CH2_SOCKET = _str("CH2_SOCKET", "")
CH2_USER = _str("CH2_USER", "default")
CH2_PASS = _str("CH2_PASS", "")
CH2_TIMEOUT = _float("CH2_TIMEOUT", 90.0)
DEVICE_DB = _bool("DEVICE_DB", True)
# 查 MAC/ARP 时往前看多少小时。设备库保留 30 天，历史告警也能回溯。
DEVICE_WINDOW_HOURS = _int("DEVICE_WINDOW_HOURS", 6)

# --------------------------------------------------------------------------
# MariaDB（认证/资产侧）
# --------------------------------------------------------------------------
DB_HOST = _str("DB_HOST", "127.0.0.1")
DB_PORT = _int("DB_PORT", 13306)
DB_SOCKET = _str("DB_SOCKET", "")
DB_USER = _str("DB_USER", "trace_user")
DB_PASS = _str("DB_PASS", "")
DB_NAME = _str("DB_NAME", "radiusview")

# --------------------------------------------------------------------------
# 网络判定
# --------------------------------------------------------------------------
# 2026-11 用 APNIC RDAP + 校园 ARP/BRAS 实测重新核对过。
# 分层不是形式主义：不同来源的证据强度差很多，混成一个元组会让下游
# 把"推测"当"事实"用。
#
#   OWNED       RDAP 有独立对象、直接登记给 USTC，整段归学校，可强判；
#   INFERRED    落在 CERNET 区域共享大段内、实测由校内使用的子段。
#               边界是从 ARP 反推的，不是注册事实，只能当弱证据；
#   NAT_EGRESS  校内大量终端共用的出口地址。命中即"背后有几十上百个人"，
#               不能当独立资产，也不能只凭 IP 定人；
#   CGNAT       RFC6598 运营商级 NAT 段，不可路由，只能是出口内侧。
#
# 旧版本是 6 个字符串前缀 + ip.startswith()，有三个实际问题：
#   ① 100.64/10 不是公网段，混进来语义就错了；
#   ② /16 粒度把同区域其他高校的地址也算成了本校
#      （211.86.0.0/15、222.192.0.0/14、114.214.0.0/16 都是区域共享段）；
#   ③ 漏掉了 202.141.160.0/19 —— RDAP 登记的 SG-USTC，学校自有段。
CAMPUS_OWNED_CIDRS = (
    "202.38.64.0/19",      # USTC-CN，计算机系
    "202.141.160.0/19",    # SG-USTC，金寨路，直接登记给学校
)

# 注册事实（APNIC RDAP，2026-11 逐块核对）。只用于**解释**"为什么判不出来"，
# 绝不用来扩权：
#   202.38.64.0/19   → USTC-CN      「The University of Science and Technology
#                                      of China, Department of Computer Science」
#   202.141.160.0/19 → SG-USTC      「University of Science and Technology of
#                                      China, Jinzhai Road」
#   210.40.0.0/13    → CERNET-CN    区域段（USTC 只是其中一个使用单位）
#   114.214.0.0/16   → NJR-CERNET   南京区域网
#   211.86.0.0/15    → CERNET-CN    南京区域网
#   222.192.0.0/14   → NJR-CERNET   南京区域网
#
# 关键结论：**区域段不能当自有段用**。210.45.x、114.214.x、211.86.x、222.195.x
# 的 RDAP 对象是 CERNET 南京/北京节点，里面混着其他学校；本校只用了其中若干
# 子段，边界只能靠实测（ARP/认证）定。所以 INFERRED 保持"实测在用部分"，
# 不因为落在区域段里就整段认领。
# 反过来，落在区域段、又不在实测子段内的地址，只能说"本校未观测到使用"，
# 既不能说"校外"，也不能说"校内"——这才是最准确的说法。
# (网段, RDAP 登记名称, 性质, 说明)
CAMPUS_REGISTRY_BLOCKS = (
    ("202.38.64.0/19", "USTC-CN", "owned", "USTC 计算机系，独立对象"),
    ("202.141.160.0/19", "SG-USTC", "owned", "USTC 金寨路，独立对象"),
    ("210.40.0.0/13", "CERNET-CN", "regional", "CERNET 区域段"),
    ("202.38.96.0/19", "CERNET-CN", "regional", "紧接 USTC 自有 /19 之后的 CERNET 段"),
    ("114.214.0.0/16", "NJR-CERNET", "regional", "南京区域网"),
    ("211.86.0.0/15", "CERNET-CN", "regional", "南京区域网"),
    ("222.192.0.0/14", "NJR-CERNET", "regional", "南京区域网"),
)

CAMPUS_INFERRED_CIDRS = (
    "202.38.96.0/24",      # 设备管理段（紧接 202.38.64.0/19 之后，见下）
    "210.45.64.0/18",      # 210.40.0.0/13 内实测在用部分
    "211.86.144.0/20",     # 211.86.0.0/15 内实测在用部分，其余属南京地区其他学校
    "222.195.64.0/19",     # 222.192.0.0/14 内实测在用部分
    "114.214.160.0/19",    # 114.214.0.0/16 内实测在用部分
    "114.214.192.0/18",
)

# 出口地址：实测每地址约 60 个终端共用（nateduroam 14,984 人 / eduroam_dq 15,811 人）。
NAT_EGRESS_CIDRS = (
    "218.22.21.0/24",      # 电信线路出口，Vlan10=DianXin
    # 盛网后门线路出口（Vlan30）。2026-11-02..05 零转换，属"已配置未启用"，
    # 见 NAT_INACTIVE_CIDRS。仍留在这里：一旦启用，不能把出口当独立主机。
    "210.45.226.0/24",
    # 联通线路出口。地址本身登记在联通名下，但 nat_logs 显示校内 5,823 个地址
    # 经它出网（1 小时 1,500 万条会话），必须当成校内出口处理，
    # 否则从这条线出去的违规外联会被判成"校外地址"，整条链路丢失。
    "218.104.71.166/32",
    # 210.45.118.0/24 以前当成"NAT 设备内侧接口"，但 nat_logs 里它是 nat_address，
    # 每个地址一小时服务 1,050–1,081 个内网源（100.65.x 的 CGNAT 用户）。
    # 它是 NAT 链上的共享出口，按网关处理会把上千人当成一台设备。
    "210.45.118.0/24",
    # CGNAT 用户（100.64/10）的主出口。iwan_flow 里 96 个地址服务 1.9 万个源，
    # 一周 11.8 亿条会话。ARP 表里这 97 个地址全挂在同一个 MAC b043-9a12-0010
    # 下面，看起来像"一台机器占了 97 个 IP"，实际是出口池。
    "222.195.81.0/24",
    # 单位出口池。iwan_flow 里 221 个地址服务 5,712 个源，一周 1.4 亿条会话。
    "211.86.159.0/24",
    # 孤立出口：地址落在学校自有的 202.141.160.0/19 里，但 nat_logs 显示它一小时
    # 服务 6,600 个内网源——整段是自有段不代表每个地址都是主机。
    "202.141.176.10/32",
)

# NAT 设备内侧接口。目前没有确认的地址——210.45.118.0/24 经 nat_logs 证实是
# 共享出口，已挪到 NAT_EGRESS_CIDRS。保留常量是为了调用方不用改。
NAT_GATEWAY_CIDRS: tuple[str, ...] = ()

# 两层 NAT 的中间层：iwan 先把 100.64/10 转成这些地址，边界设备还要再转一次。
# 2026-11-05 全天 nat_logs 实测：222.195.81.x 的 97 个地址、211.86.159.x 的 221 个地址
# 都既是 nat_address（第一层的产物）又是 source_address（第二层的输入）。
NAT_MIDDLE_CIDRS = (
    "222.195.81.0/24",     # 96 地址 / 1.9 万源，一周 11.8 亿条会话
    "211.86.159.0/24",     # 221 地址 / 5,712 源
)

# 第一层产物里"直接就是互联网出口"的那批（第 5 类）。
# 与 NAT_MIDDLE_CIDRS 的区别是路由走向，不是地址属性：这批转出来就不再转换，
# 中间池那批还要被边界设备再转一次。判定要带时间戳，链路调整后可能换类。
NAT_DIRECT_EGRESS_CIDRS = (
    "210.45.118.0/24",     # eduroam 出口，16 个地址 / 1.95 万个 CGNAT 源
)

# 配置成出口、但观测窗口内没有任何转换记录的段（第 8 类）。
# 保留在 NAT_EGRESS_CIDRS 里是为了保守：万一哪天启用，不能把出口当独立主机。
NAT_INACTIVE_CIDRS = (
    "210.45.226.0/24",     # 盛网后门线路，2026-11-02..05 零转换
)

# 访客无线池（第 7 类）：固定公网地址，背后几十台不认证设备。
# 不能按 IP 指人，也不能当独立资产——它本质上是再一层 NAT。
# 2026-11 实测：三个 /22 共 3,072 个地址，2,887 个在册，每地址 32–90 个 MAC，
# 认证用户名一律为 N/A（vlanid=195 WLAN_ustc_guset_ipv6）。
GUEST_NAT_CIDRS = (
    "202.141.180.0/22",
    "202.141.184.0/22",
    "202.141.188.0/22",
)

# 最外层出口（第 4 类）：实测做过转换、且本身不是第一层产物的地址，共 11 个。
# 告警里的 src_ip 若是它们，必须连做两跳反查才能落到人：
#   nat_logs:  218.104.71.166 → 222.195.81.x
#   iwan_flow: 222.195.81.x  → 100.64.y → 账号
#
# 早期版本只写了 3 个（把 218.22.21.23 当成 218.22.21.0/24 的全部），
# 2026-11-02..05 四天实测该 /24 里 9 个地址都有转换记录，其余 8 个各服务
# 140–160 个源。漏掉它们会让这些出口上的告警少做一跳反查。
# 210.45.118.x 不在这里——它是第 5 类，单层出口，只需一跳。
NAT_BORDER_HOSTS = (
    "202.141.176.10",      # 学校自有 /19 里的边界出口
    "218.104.71.166",      # 电信线路
    "218.22.21.2",         # 以下 9 个同属电信线路出口池
    "218.22.21.3",
    "218.22.21.4",
    "218.22.21.7",
    "218.22.21.8",
    "218.22.21.14",
    "218.22.21.15",
    "218.22.21.16",
    "218.22.21.23",        # 扛主要流量，与上面 8 个并列而非替代关系
)

# 运营商级 NAT（RFC6598）。不是公网，别放进"公网出口"判断。
CGNAT_CIDRS = ("100.64.0.0/10",)

# 不属于学校、但实测在校园二层网段里出现过的地址。出现即重点核查。
FOREIGN_CIDRS = {
    "218.22.0.0/15": "CHINANET-AH 中国电信安徽",
    "210.72.0.0/17": "CSTNET 中科院网络",
    "36.36.0.0/16": "Topway 深圳天威视讯（36.36.36.1 疑为配置遗留假地址）",
}

# 兼容旧名，语义 = 学校自有 + 实测在用 + 出口池。
# 新代码请直接用上面的分层常量做 CIDR 匹配，不要再拿它拼字符串前缀。
CAMPUS_PUBLIC_CIDRS = CAMPUS_OWNED_CIDRS + CAMPUS_INFERRED_CIDRS + NAT_EGRESS_CIDRS

# --------------------------------------------------------------------------
# 分析窗口
# --------------------------------------------------------------------------
WINDOW_HOURS = _int("WINDOW_HOURS", 6)          # 事件基准时间窗半径
MAX_EXTENSIONS = _int("MAX_EXTENSIONS", 2)      # 链式扩展次数上限
MAX_BACKTRACK_DAYS = _int("MAX_BACKTRACK_DAYS", 7)

# --------------------------------------------------------------------------
# 调度与配额
# --------------------------------------------------------------------------
MAX_EVENTS_PER_RUN = _int("MAX_EVENTS_PER_RUN", 50)
STATE_DB = _str("STATE_DB", str(BASE_DIR / "state.db"))
ALERT_TZ_OFFSET_HOURS = _int("ALERT_TZ_OFFSET_HOURS", 8)
# 一批里连续多少条任务都因为"数据源连不上"失败就熔断整批。
# 数据源挂了还硬跑，产出的是一堆空报告，比不跑更误导人。
ABORT_AFTER_CONSECUTIVE_ERRORS = _int("ABORT_AFTER_CONSECUTIVE_ERRORS", 3)

# Router / Worker / Watchdog
# 借鉴 Super-agent 的调度模型：Router 只做分诊和记账，Worker 是纯函数（不碰数据库），
# 状态全部由 Router 单点写入；Worker 崩了或超时，由 Watchdog 回收重排。
WORKER_CONCURRENCY = _int("WORKER_CONCURRENCY", 4)   # 并发 worker 数
NAT_FORWARD_ENABLED = _bool("NAT_FORWARD_ENABLED", True)
TASK_TIMEOUT = _int("TASK_TIMEOUT", 240)             # 单个任务墙钟上限（秒）
MAX_ATTEMPTS = _int("MAX_ATTEMPTS", 3)               # 同一任务最多重试几次，超限转人工
HANDOFF_SCORE = _int("HANDOFF_SCORE", 100)           # 达到该分数且无法自动处置时转人工

# --------------------------------------------------------------------------
# 溯源图
# --------------------------------------------------------------------------
GRAPH_ENABLED = _bool("GRAPH_ENABLED", True)
GRAPH_MIN_SCORE = _int("GRAPH_MIN_SCORE", 60)        # 风险分达到该值才画图（PNG 约 50KB/张）
# 图的权威版本只有一份：由 analyze_* 从结构化证据确定性生成。
# 这个开关只决定「研判时要不要让模型额外给一份图规格」，给了也只归档、绝不渲染——
# 模型能编 IP，而图在读者眼里等同于证据，不能有一张来路不明的图。
GRAPH_FROM_LLM = _bool("GRAPH_FROM_LLM", False)

# 降噪：这些动作明确代表"已拦截"，优先进入分析
BLOCKING_ACTIONS = ("Drop", "Reset", "Block", "Deny")

# 降噪：即使 Action 是 Permix & Logging，只要命中下列关键词仍需分析
WATCHLIST_KEYWORDS = (
    "Proxy_Tool",
    "FRP",
    "NPS",
    "Tunnel",
    "ZeroTier",
    "Chisel",
    "Socks5",
    "LCX",
    "iepose",
    "Penetration_Behavior",
    "Mine",
    "Miner",
    "Mining",
    "Stratum",
    "Monero",
    "xmrig",
    "Coin",
    "C2",
    "Reverse_Shell",
    "SilverFox",
    "PoisonRat",
    "Gh0st",
    "_RAT_",
    "Cobalt",
    "Sliver",
    "Backdoor",
    "Trojan",
    "Botnet",
    "Worm",
    "Exploit",
    "Remote_Code_Execution",
    "Remote_Commond_Execution",
    "Remote_Code_Executiom",
    "Command_Injection",
    "Code_Injection",
    "Deserialization",
    "Data_Leak",
    "Sensitive_File",
    "Webshell",
)

# 降噪：已知的低价值告警家族（爬虫、扫描器、连通性探测），单独出现时丢弃。
# 注意不要加 "Heartbeat"：FRP/NPS 反连的心跳正是内网穿透的关键证据
# （11-02 当天 FRP 心跳 8011 条 / 1270 个源），一并过滤会漏掉整类威胁。
BENIGN_KEYWORDS = (
    "Crawler",
    "Bytespider",
    "Friendly_Scanner",
    "WEB_SERVER_HTTPing",
    "Fingerprint",
)

# 频次维度阈值
FREQ_SRC_MULTI_DST = _int("FREQ_SRC_MULTI_DST", 3)     # 维度A：单源打多目标
FREQ_DST_MULTI_SRC = _int("FREQ_DST_MULTI_SRC", 5)     # 维度B：多源打单目标
FREQ_SAME_PAIR = _int("FREQ_SAME_PAIR", 50)            # 维度C：同源同目标同端口高频

# 值得在报告里点名的端口（远程管理 / 代理 / P2P / 数据库）
SUSPICIOUS_PORTS = {
    "22": "SSH",
    "23": "Telnet",
    "445": "SMB",
    "1433": "MSSQL",
    "3306": "MySQL",
    "3389": "RDP",
    "6379": "Redis",
    "9993": "ZeroTier",
    "7001": "FRP/NPS",
    "8081": "代理常用",
    "6881": "BitTorrent",
    "6882": "BitTorrent",
    "6883": "BitTorrent",
    "51413": "Transmission",
    "6969": "BT Tracker",
    "2710": "BT Tracker",
}

# --------------------------------------------------------------------------
# 风险打分的权重
# --------------------------------------------------------------------------
# 事件把同一 (源, 目标, 端口, 手法) 的告警折叠成一行，条数存在 event_count 里。
# 以前只在 >=50 时统一加 10 分，结果是"打了 50 次"和"打了 5000 次"完全一样。
# 这里按量级分档，越密集加得越多（持续爆破/持续外连才排得上来）。
# 写成 (阈值, 加分)，从大到小匹配第一个满足的档位。
EVENT_COUNT_TIERS = (
    (5000, 25),
    (1000, 20),
    (200, 15),
    (50, 10),
    (10, 5),
)

# --------------------------------------------------------------------------
# 事件类别：入侵 vs 违规外联
# --------------------------------------------------------------------------
# 设备（IPS）报上来的东西不是一个性质：
#   入侵     被攻破/正在被攻击，要应急响应——封 IP、查主机、看数据出去没有
#   违规外联 用梯子/内网穿透/隧道/下载工具，违反的是管理制度，要通报整改
# 两者混在一个分数里排序，结果就是 ZeroTier 心跳（一天上万次）排在真实攻击前面。
# 按名字判定，先匹配"入侵"，再匹配"违规外联"，都不中就归"其他"。
EVENT_CATEGORIES = (
    ("intrusion", ("Exploit", "Injection", "Webshell", "Backdoor", "Trojan", "Botnet",
                   "Worm", "C2", "Reverse_Shell", "SilverFox", "PoisonRat", "Gh0st", "_RAT_",
                   "Cobalt", "Sliver", "Data_Leak", "Sensitive_File", ".git_config", ".svn",
                   "Ransom", "Mine", "Miner", "Mining", "Stratum", "Monero", "xmrig", "Coin",
                   "Remote_Code_Execution", "Remote_Commond_Execution", "Remote_Code_Executiom",
                   "Deserialization", "Directory_Traversal", "File_Inclusion", "File_Include",
                   "Unauthorized_Access", "auto_prepend_file", "CVE-",
                   "Brute", "Blasting", "Weak_Password", "default_credential", "Malware")),
    ("misuse", ("Proxy_Tool", "ZeroTier", "FRP", "NPS", "Tunnel", "Socks5", "Chisel",
                "Port_Forwarding", "LCX", "iepose", "Penetration_Behavior",
                "BitTorrent", "Torrent", "Transmission", "VPN", "Proxy")),
)
CATEGORY_LABELS = {
    "intrusion": "入侵",
    "misuse": "违规外联",
    "other": "其他",
}
# 次数加分的上限：心跳类流量天然高频，不能让"打得多"等于"更严重"
CATEGORY_COUNT_CAP = {"intrusion": 25, "misuse": 10, "other": 15}
# 排序修正：同样分数下入侵优先，违规外联靠后。只影响排队顺序，不改报告里的分数。
CATEGORY_SORT_OFFSET = {"intrusion": 30, "misuse": -30, "other": 0}
# 等级优先：IPS 的等级是厂商判定过的，比我们自己拼出来的分数更可信，
# 所以排队时先比等级、同级内再比分数。
# 权重必须远大于 risk_score 的量级（实测最高一百多分），否则类别修正和频次
# 加分照样能把一条 MEDIUM 顶到 CRITICAL 前面——实测 CRITICAL 平均排在第 583 位，
# 一批 50 条根本轮不到。
SEVERITY_SORT_WEIGHT = {"CRITICAL": 2000, "HIGH": 1000, "MEDIUM": 0, "LOW": -1000}
# 跨阶段失陷闭环（如入向漏洞利用 + 出向远控/穿透/挖矿）的排队提权：
# 华为 IPS 对很多反弹隧道/木马心跳只标 MEDIUM，若不按攻击链闭环提权，
# 真正已失陷的主机会被上千条已拦截的单点 HIGH 扫描压在后面。
CHAIN_CLOSURE_PROMOTE = _int("CHAIN_CLOSURE_PROMOTE", 1100)

# --------------------------------------------------------------------------
# 端口归属的时间容差
# --------------------------------------------------------------------------
# 同一个 (公网IP, 端口) 会被不同用户先后占用，所以"这个端口当时是谁的"只能按
# 告警时刻去对。但告警不是瞬间产生的：IPS 抓包 → 会话结束/超时 → 出告警，
# 可能晚几秒到几分钟；流表那边也可能晚落盘。要求"逐秒覆盖"会把正确的人排除掉。
#
#   NAT_MATCH_TOLERANCE  正常延迟范围，落在里面就当作同一时刻，报告不额外提示
#   NAT_MATCH_MAX_GAP    最大可接受偏差，超过就不归因给任何人（宁可未归属，
#                        也不要指到一个几十分钟前用过这个端口的人身上）
NAT_MATCH_TOLERANCE = _int("NAT_MATCH_TOLERANCE", 300)       # ±5 分钟
NAT_MATCH_MAX_GAP = _int("NAT_MATCH_MAX_GAP", 1800)          # ±30 分钟
# 无线 syslog 是周期上报的（实测某账号 720 秒一条）：只按「±容差内有没有记录」
# 判在线，会把一直在线的人判成"那一刻没会话"，上游于是退到端口上的下一个候选。
# 相邻两条记录间隔不超过这个值，就视为同一次在线会话。
WIRELESS_SESSION_GAP = _int("WIRELESS_SESSION_GAP", 1500)

# --------------------------------------------------------------------------
# 横向扩散的合并策略
# --------------------------------------------------------------------------
# 入向报告会把「这个攻击者还打了谁」一并标记为已处理，避免一个扫描器打下 642 台
# 资产就生成 642 份报告。但合并掉的资产自己出了问题就没人看了，所以留一道闸：
# 扩散目标若自己命中了高危信号（关注家族/被拦截），就不合并、单独排队出报告。
SPREAD_MERGE = _bool("SPREAD_MERGE", True)
# 判为"高危、必须单独分析"的关键词：工具/木马/挖矿/隧道/后门类手法
SPREAD_ESCALATE_KEYWORDS = (
    "Mining", "Stratum", "Miner", "Coin",
    "Tunnel", "Chisel", "Socks5", "Reverse",
    "Backdoor", "Trojan", "RAT", "C2", "Webshell", "Botnet", "Worm",
    "Exploit", "Data_Leak",
)

# --------------------------------------------------------------------------
# 报告与 LLM
# --------------------------------------------------------------------------
UNTIL_DONE_MAX_MINUTES = _int("UNTIL_DONE_MAX_MINUTES", 240)
VERIFY_ROUNDS_MAX = _int("VERIFY_ROUNDS_MAX", 3)
CLAIM_RESET_MAX = _int("CLAIM_RESET_MAX", 3)  # 同一事件认领核对失败的次数上限，超了转人工，不再来回退  # 复核退回后自动重跑的最多轮数，超了转人工  # --until-done 的总时长上限，防止数据源抽风时无限重试
DB_TIMEOUT = _int("DB_TIMEOUT", 20)
# 同时在飞的数据库请求上限：按三台独立后端服务器拆分独立限流闸门，防止日志库百亿流表慢查询阻塞毫秒级认证库与设备库查询。
DB_PARALLEL_MAX = _int("DB_PARALLEL_MAX", 12)          # 兼容旧配置总默认值
CH1_PARALLEL_MAX = _int("CH1_PARALLEL_MAX", 8)         # 日志库 ClickHouse (5分片分布式大表)
CH2_PARALLEL_MAX = _int("CH2_PARALLEL_MAX", 12)        # 设备库 ClickHouse (netdev)
MARIA_PARALLEL_MAX = _int("MARIA_PARALLEL_MAX", 16)    # 认证库 MariaDB (radiusview)
MARIA_POOL_MAX = _int("MARIA_POOL_MAX", 16)            # MariaDB 长连接池最大空闲连接数
CH_HTTP_COMPRESSION = _bool("CH_HTTP_COMPRESSION", True)  # ClickHouse HTTP 响应 gzip 压缩
BATCH_MEMO_TTL = _float("BATCH_MEMO_TTL", 3600.0)      # 批处理内历史不可变窗口缓存有效期（秒）
REPORT_DIR = _str("REPORT_DIR", str(BASE_DIR / "behavior_report"))
TRACE_REPORT_DIR = _str("TRACE_REPORT_DIR", str(BASE_DIR / "trace_report"))
REPORT_PARTITION_BY_DATE = _bool("REPORT_PARTITION_BY_DATE", True)

# --------------------------------------------------------------------------
# 连续运行调度与保留期默认参数（前端配置持久化于 state.db.scheduler_config，此处为初始兜底默认值）
# --------------------------------------------------------------------------
SCHED_ENABLED = _bool("SCHED_ENABLED", False)
SCHED_RUN_TIME = _str("SCHED_RUN_TIME", "02:30")                  # 北京时间 HH:MM，默认 02:30 避开跨零点流表/90m慢表落盘期
SCHED_UNTIL_DONE = _bool("SCHED_UNTIL_DONE", True)                # True=跑到当日队列收敛+时刻级认领复核；False=单批定额
SCHED_VERIFY_CLAIMS = _bool("SCHED_VERIFY_CLAIMS", True)
SCHED_SKIP_PREFLIGHT = _bool("SCHED_SKIP_PREFLIGHT", False)
SCHED_RETRY_ON_OUTAGE = _bool("SCHED_RETRY_ON_OUTAGE", True)
SCHED_RETRY_INTERVAL_MINUTES = _int("SCHED_RETRY_INTERVAL_MINUTES", 30)
SCHED_MAX_RETRIES = _int("SCHED_MAX_RETRIES", 4)
SCHED_CATCHUP_ENABLED = _bool("SCHED_CATCHUP_ENABLED", True)
SCHED_CATCHUP_DAYS = _int("SCHED_CATCHUP_DAYS", 3)                # 停机恢复后最多自动回补最近 N 天（受 netdev 30 天保留期约束）
SCHED_AUTO_RELOAD_INDEX = _bool("SCHED_AUTO_RELOAD_INDEX", True)
SCHED_AUTO_SYNC_SA = _bool("SCHED_AUTO_SYNC_SA", True)            # 批处理完成后自动将高危攻击链/疑难案卷同步至 Super-Agent 工单池
SCHED_SA_MIN_TIER = _str("SCHED_SA_MIN_TIER", "P1")               # P0 | P1
SCHED_SA_MAX_NEW_TICKETS = _int("SCHED_SA_MAX_NEW_TICKETS", 12)
SCHED_RETENTION_ENABLED = _bool("SCHED_RETENTION_ENABLED", False)
SCHED_REPORT_RETENTION_DAYS = _int("SCHED_REPORT_RETENTION_DAYS", 90)
SCHED_STATE_RETENTION_DAYS = _int("SCHED_STATE_RETENTION_DAYS", 180)
LLM_API_KEY = _str("LLM_API_KEY", "")
SA_WORKER_BACKEND = _str("SA_WORKER_BACKEND", "openai").strip().lower()
LLM_BASE_URL = _str("LLM_BASE_URL", "https://api.llm.ustc.edu.cn/v1/")
LLM_MODEL = _str("LLM_MODEL", "deepseek-flash-2")
LLM_TIMEOUT = _float("LLM_TIMEOUT", 180.0)
LLM_MAX_RETRIES = _int("LLM_MAX_RETRIES", 3)
LLM_MAX_CHARS = _int("LLM_MAX_CHARS", 24000)
