# k8s-net-probe

极客范的 eBPF 容器网络延迟分析工具

## 功能特性

- 🚀 **内核级监控**: 基于 eBPF 技术，在内核层面抓取 TCP 数据包，性能开销极低
- 🐳 **自动容器发现**: 自动感知本地 Docker 容器，无需手动配置
- 📊 **实时指标**: 实时统计容器间的延迟、丢包率、吞吐量
- 🌐 **ASCII 拓扑图**: 终端动态渲染网络拓扑图，直观展示容器间流量
- 🎯 **问题定位**: 自动识别高延迟、高丢包的连接，快速定位网络问题
- 📝 **报告生成**: 一键生成详细的网络分析报告

## 系统要求

- Linux Kernel >= 4.16 (支持 eBPF)
- Python >= 3.9
- BCC (BPF Compiler Collection)
- Docker (可选，用于容器元数据)

## 安装

### 1. 安装 BCC (必需)

```bash
# Ubuntu/Debian
sudo apt-get install bpfcc-tools linux-headers-$(uname -r)

# CentOS/RHEL
sudo yum install bcc bcc-tools kernel-devel-$(uname -r)

# 验证安装
python3 -c "from bcc import BPF; print('BCC OK')"
```

### 2. 安装 Python 依赖

```bash
pip install -r requirements.txt
pip install -e .
```

## 快速开始

### 检查环境

```bash
sudo k8s-net-probe check
```

### 查看容器列表

```bash
sudo k8s-net-probe containers
```

### 启动交互式拓扑图

```bash
sudo k8s-net-probe topo
```

### 命令行监控模式

```bash
# 监控 30 秒，按延迟排序
sudo k8s-net-probe monitor -d 30 --sort-by latency

# 按丢包率排序，显示前 10 条
sudo k8s-net-probe monitor --sort-by loss -n 10
```

### 查看问题连接

```bash
# 显示丢包率大于 1% 的连接
sudo k8s-net-probe problems --min-loss 1
```

### 生成分析报告

```bash
# 采样 60 秒，生成报告
sudo k8s-net-probe report -d 60 -o network-report.txt
```

## 架构说明

```
┌─────────────────────────────────────────────────────────┐
│                     CLI (Click)                         │
├─────────────────────────────────────────────────────────┤
│  topo  │  monitor  │  problems  │  containers  │ report │
└───────────────────────┬─────────────────────────────────┘
                        │
┌───────────────────────▼─────────────────────────────────┐
│                  Traffic Analyzer                       │
├───────────────────────┬─────────────────────────────────┤
│  Container Discovery  │       Stats Aggregation         │
└───────────────────────┼─────────────────────────────────┘
                        │
┌───────────────────────▼─────────────────────────────────┐
│                  BPF Probe Manager                      │
├─────────────────────────────────────────────────────────┤
│  BPF Program Loader  │  Perf Buffer  │  Event Handler   │
└───────────────────────┬─────────────────────────────────┘
                        │
┌───────────────────────▼─────────────────────────────────┐
│                eBPF C Code (Kernel)                     │
├─────────────────────────────────────────────────────────┤
│  tcp_probe  │  tcp_set_state  │  tcp_retransmit_skb     │
└─────────────────────────────────────────────────────────┘
```

## 核心模块

| 模块 | 功能 |
|------|------|
| `ebpf_probe.c` | eBPF C 探针代码，挂载到内核钩子 |
| `probe_manager.py` | BPF 程序加载、事件处理 |
| `docker_discovery.py` | Docker 容器发现和元数据收集 |
| `traffic_analyzer.py` | 流量分析、统计聚合 |
| `ui/topology.py` | Textual 终端拓扑图 UI |
| `cli.py` | Click CLI 入口 |

## eBPF 探针挂载点

- **tcp_probe**: 捕获 TCP 数据包发送事件，测量延迟
- **tcp_set_state**: 跟踪 TCP 连接状态变化
- **tcp_retransmit_skb**: 捕获 TCP 重传事件，统计丢包

## 常见问题

### Q: 为什么需要 root 权限？
A: eBPF 程序加载需要 `CAP_BPF` 和 `CAP_SYS_ADMIN` 权限。

### Q: 支持 Kubernetes 吗？
A: 支持！本工具运行在 K8s 节点上，自动识别节点上的所有 Pod 容器。

### Q: 性能开销大吗？
A: eBPF 在内核中运行，开销非常小（< 5% CPU），适合生产环境使用。

### Q: 没有 BCC 可以运行吗？
A: BCC 是必需的依赖，用于编译和加载 eBPF 程序。

## License

MIT
