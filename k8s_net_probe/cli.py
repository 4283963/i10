import os
import sys
import time
import signal
import logging
import atexit
from typing import Optional
from functools import wraps
from datetime import datetime

import click

from . import __version__
from .traffic_analyzer import TrafficAnalyzer
from .ui.topology import NetworkTopologyApp
from .traffic_archive import ArchiveReplay, ArchiveRecord, ArchiveType

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)

_active_analyzer: Optional[TrafficAnalyzer] = None
_shutdown_in_progress = False


def check_root():
    if os.geteuid() != 0:
        click.echo("⚠️  Warning: This tool requires root privileges for eBPF operations.", err=True)
        click.echo("   Please run with sudo or as root.", err=True)
        sys.exit(1)


def format_bytes(bytes_val: int) -> str:
    if bytes_val < 1024:
        return f"{bytes_val} B"
    elif bytes_val < 1024 * 1024:
        return f"{bytes_val / 1024:.1f} KB"
    elif bytes_val < 1024 * 1024 * 1024:
        return f"{bytes_val / (1024 * 1024):.1f} MB"
    else:
        return f"{bytes_val / (1024 * 1024 * 1024):.1f} GB"


def format_latency(us: float) -> str:
    if us < 1000:
        return f"{us:.0f} μs"
    elif us < 1000000:
        return f"{us / 1000:.2f} ms"
    else:
        return f"{us / 1000000:.2f} s"


def graceful_shutdown(signum, frame):
    global _shutdown_in_progress

    if _shutdown_in_progress:
        click.echo("\n⏳ Force shutdown in progress...", err=True)
        sys.exit(1)

    _shutdown_in_progress = True
    signal_name = signal.Signals(signum).name

    click.echo()
    click.echo(f"🛑 Received {signal_name} signal, initiating graceful shutdown...")
    logger.info(f"Received {signal_name} signal, shutting down gracefully")

    cleanup_resources()

    click.echo("✅ All resources cleaned up. Goodbye!")
    sys.exit(0)


def cleanup_resources():
    global _active_analyzer

    if _active_analyzer is not None:
        try:
            click.echo("   🧹 Stopping eBPF probes...")
            if _active_analyzer.is_archiving():
                archive_stats = _active_analyzer.get_archive_stats()
                if archive_stats:
                    click.echo(
                        f"   💾 Archive: {archive_stats['records_written']} records, "
                        f"{archive_stats['bytes_written'] / 1024 / 1024:.2f} MB written"
                    )
            _active_analyzer.stop()
            logger.info("TrafficAnalyzer stopped successfully")
        except Exception as e:
            logger.error(f"Error stopping TrafficAnalyzer: {e}")
            click.echo(f"   ⚠️  Error stopping analyzer: {e}", err=True)
        finally:
            _active_analyzer = None

    click.echo("   ✅ BPF links destroyed and kernel probes unloaded")


def register_signal_handlers():
    signal.signal(signal.SIGINT, graceful_shutdown)
    signal.signal(signal.SIGTERM, graceful_shutdown)
    signal.signal(signal.SIGHUP, graceful_shutdown)

    if hasattr(signal, 'SIGQUIT'):
        signal.signal(signal.SIGQUIT, graceful_shutdown)

    atexit.register(cleanup_resources)
    logger.info("Signal handlers registered for SIGINT, SIGTERM, SIGHUP, SIGQUIT")


def with_analyzer(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        global _active_analyzer

        output_dir = kwargs.pop("output_dir", None)
        compress = kwargs.pop("compress", False)

        check_root()
        register_signal_handlers()

        if output_dir:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_dir = os.path.join(output_dir, f"capture_{timestamp}")
            click.echo(f"💾 Traffic archiving enabled: {output_dir}")
            if compress:
                click.echo("   GZIP compression enabled")

        analyzer = TrafficAnalyzer(
            archive_dir=output_dir,
            archive_compress=compress,
        )
        if not analyzer.start():
            click.echo("❌ Failed to start eBPF probe. Please check BCC/libbpf installation.", err=True)
            click.echo("   Required: Linux kernel >= 4.16 with BPF support", err=True)
            sys.exit(1)

        _active_analyzer = analyzer
        logger.info("TrafficAnalyzer started and registered as active")

        try:
            return func(analyzer, *args, **kwargs)
        except Exception as e:
            logger.exception(f"Error in command {func.__name__}: {e}")
            click.echo(f"\n❌ Error: {e}", err=True)
            sys.exit(1)
        finally:
            cleanup_resources()

    return wrapper


@click.group(invoke_without_command=True)
@click.version_option(__version__, prog_name="k8s-net-probe")
@click.option("--verbose", "-v", is_flag=True, help="Enable verbose logging")
@click.pass_context
def main(ctx: click.Context, verbose: bool):
    """
    k8s-net-probe - 基于 eBPF 的容器网络延迟分析工具

    一个极客范的命令行工具，用于排查 K8s 节点上容器间通信慢的问题。
    采用 eBPF 技术在内核层面抓取 TCP 数据包，实时分析延迟和丢包率。

    支持 BCC 和 libbpf (CO-RE) 两种运行模式。
    支持流量轨迹归档与重放（--output-dir）。
    """
    if verbose:
        logging.getLogger().setLevel(logging.DEBUG)
        logger.debug("Verbose logging enabled")

    if ctx.invoked_subcommand is None:
        click.echo(ctx.get_help())


@main.command()
@click.option("--duration", "-d", type=int, default=0, help="监控持续时间（秒），0 表示无限持续")
@click.option("--output", "-o", type=click.Path(), help="输出报告文件路径")
@click.option("--output-dir", type=click.Path(), help="流量轨迹归档输出目录（JSONL 格式）")
@click.option("--compress", is_flag=True, help="启用 GZIP 压缩归档")
@with_analyzer
def topo(analyzer: TrafficAnalyzer, duration: int, output: Optional[str],
         output_dir: Optional[str], compress: bool):
    """
    启动交互式拓扑图界面，实时展示容器间网络流量

    按 Ctrl+C 退出监控。
    使用 --output-dir 启用流量轨迹归档。
    """
    click.echo("🚀 Starting network topology monitor...")
    click.echo("   Press Ctrl+C to stop")
    if output_dir:
        click.echo(f"   💾 Archiving traffic to: {output_dir}")
    click.echo()

    try:
        app = NetworkTopologyApp(analyzer)
        app.run()
    except KeyboardInterrupt:
        click.echo("\n🛑 User requested stop")
    except Exception as e:
        logger.error(f"Error running topology app: {e}")
        click.echo(f"❌ Error: {e}", err=True)
        raise


@main.command()
@click.option("--duration", "-d", type=int, default=10, help="监控持续时间（秒）")
@click.option("--sort-by", type=click.Choice(["latency", "loss", "bytes", "packets"]),
              default="latency", help="排序方式")
@click.option("--limit", "-n", type=int, default=20, help="显示的连接数量")
@click.option("--output-dir", type=click.Path(), help="流量轨迹归档输出目录（JSONL 格式）")
@click.option("--compress", is_flag=True, help="启用 GZIP 压缩归档")
@with_analyzer
def monitor(analyzer: TrafficAnalyzer, duration: int, sort_by: str, limit: int,
            output_dir: Optional[str], compress: bool):
    """
    命令行模式监控，实时输出容器间流量统计

    使用 --output-dir 启用流量轨迹归档。
    """
    click.echo(f"🚀 Monitoring for {duration} seconds...")
    if output_dir:
        click.echo(f"💾 Archiving traffic to: {output_dir}")
    click.echo("=" * 100)

    start_time = time.time()
    try:
        while time.time() - start_time < duration:
            analyzer.analyze()
            links = analyzer.get_container_links()

            if sort_by == "latency":
                links.sort(key=lambda x: x.avg_latency_us, reverse=True)
            elif sort_by == "loss":
                links.sort(key=lambda x: x.loss_rate, reverse=True)
            elif sort_by == "bytes":
                links.sort(key=lambda x: x.total_bytes, reverse=True)
            else:
                links.sort(key=lambda x: x.total_packets, reverse=True)

            click.clear()

            status_line = f"📊 Network Traffic Monitor - {int(time.time() - start_time)}s / {duration}s"
            if analyzer.is_archiving():
                archive_stats = analyzer.get_archive_stats()
                if archive_stats:
                    status_line += f" | 💾 {archive_stats['records_written']} records"
            click.echo(status_line)
            click.echo("=" * 100)
            click.echo(f"{'源容器':<20} {'→ 目标容器':<20} {'延迟':>12} {'丢包率':>8} {'流量':>12} {'包数':>8}")
            click.echo("-" * 100)

            for link in links[:limit]:
                src = link.src_container.short_name if link.src_container else link.src_ip
                dst = link.dst_container.short_name if link.dst_container else link.dst_ip

                click.echo(
                    f"{src:<20} {dst:<20} "
                    f"{format_latency(link.avg_latency_us):>12} "
                    f"{link.loss_rate * 100:>7.2f}% "
                    f"{format_bytes(link.total_bytes):>12} "
                    f"{link.total_packets:>8}"
                )

            if not links:
                click.echo("   暂无数据...")

            time.sleep(1.0)

    except KeyboardInterrupt:
        click.echo("\n🛑 Stopped by user")

    click.echo("\n✅ Monitoring complete")


@main.command()
@click.option("--limit", "-n", type=int, default=10, help="显示数量")
@click.option("--min-loss", type=float, default=0.0, help="最小丢包率（百分比）")
@click.option("--output-dir", type=click.Path(), help="流量轨迹归档输出目录（JSONL 格式）")
@click.option("--compress", is_flag=True, help="启用 GZIP 压缩归档")
@with_analyzer
def problems(analyzer: TrafficAnalyzer, limit: int, min_loss: float,
             output_dir: Optional[str], compress: bool):
    """
    显示有问题的连接（高延迟/高丢包）

    使用 --output-dir 启用流量轨迹归档。
    """
    click.echo("🔍 Scanning for network problems... (press Ctrl+C to stop)")
    if output_dir:
        click.echo(f"💾 Archiving traffic to: {output_dir}")
    click.echo()

    try:
        while True:
            analyzer.analyze()
            problem_links = analyzer.get_top_problems(limit=limit)
            problem_links = [l for l in problem_links if l.loss_rate >= min_loss / 100]

            click.clear()

            status = "🔴 Problem Connections"
            if analyzer.is_archiving():
                archive_stats = analyzer.get_archive_stats()
                if archive_stats:
                    status += f" | 💾 {archive_stats['records_written']} records"
            click.echo(status)
            click.echo("=" * 100)
            click.echo(f"{'源容器':<20} {'→ 目标容器':<20} {'延迟(μs)':>10} {'丢包率':>10} {'重传数':>10}")
            click.echo("-" * 100)

            for link in problem_links:
                src = link.src_container.short_name if link.src_container else link.src_ip
                dst = link.dst_container.short_name if link.dst_container else link.dst_ip

                color = "red" if link.loss_rate > 0.05 else "yellow"
                click.echo(
                    click.style(
                        f"{src:<20} {dst:<20} "
                        f"{link.avg_latency_us:>10.0f} "
                        f"{link.loss_rate * 100:>9.2f}% "
                        f"{link.total_retransmits:>10}",
                        fg=color
                    )
                )

            if not problem_links:
                click.echo(click.style("   ✅ 未发现严重问题", fg="green"))

            time.sleep(2.0)

    except KeyboardInterrupt:
        click.echo("\n🛑 Stopped by user")


@main.command()
@click.argument("input_dir", type=click.Path(exists=True))
@click.option("--speed", type=float, default=1.0, help="重放速度倍数，默认 1.0x")
@click.option("--type", "record_types", multiple=True,
              type=click.Choice(["packet_event", "connection_stats", "container_info", "container_link", "all"]),
              default=["all"], help="重放的记录类型，可多次指定")
@click.option("--summary", is_flag=True, help="只显示归档摘要，不进行重放")
def replay(input_dir: str, speed: float, record_types: tuple, summary: bool):
    """
    重放归档的流量轨迹数据

    INPUT_DIR: 归档目录路径（由 --output-dir 生成）
    """
    try:
        replay_obj = ArchiveReplay(input_dir)
    except (FileNotFoundError, ValueError) as e:
        click.echo(f"❌ {e}", err=True)
        sys.exit(1)

    summary_data = replay_obj.get_summary()

    click.echo("📼 Traffic Archive Replay")
    click.echo("=" * 60)
    click.echo(f"📂 Input directory: {input_dir}")
    click.echo(f"📊 Record counts:")
    for rtype, count in summary_data["record_counts"].items():
        click.echo(f"   {rtype:<20} {count:>8} records")

    if summary_data["time_range"]:
        tr = summary_data["time_range"]
        duration = tr["duration"]
        click.echo(f"⏱️  Time range: {datetime.fromtimestamp(tr['start'])} → {datetime.fromtimestamp(tr['end'])}")
        click.echo(f"📈 Duration: {duration:.1f} seconds ({duration / 60:.1f} minutes)")

    if summary:
        click.echo("\n✅ Summary complete")
        return

    if "all" in record_types:
        types_to_play = None
        type_str = "all types"
    else:
        types_to_play = list(record_types)
        type_str = ", ".join(record_types)

    click.echo()
    click.echo(f"▶️  Replaying {type_str} at {speed}x speed...")
    click.echo("   Press Ctrl+C to stop")
    click.echo("-" * 60)

    count = 0
    start_time = time.time()

    def progress_callback(record: ArchiveRecord):
        nonlocal count
        count += 1
        if count % 1000 == 0:
            elapsed = time.time() - start_time
            rate = count / max(1, elapsed)
            click.echo(f"\r   Processed {count} records ({rate:.0f}/s)", nl=False)

    try:
        replay_obj.replay(
            callback=progress_callback,
            speed=speed,
            record_types=types_to_play,
        )
        click.echo()
        click.echo(f"\n✅ Replay complete: {count} records processed")
    except KeyboardInterrupt:
        click.echo()
        click.echo(f"\n🛑 Replay stopped: {count} records processed")


@main.command()
def containers():
    """
    列出所有检测到的 Docker 容器
    """
    register_signal_handlers()

    analyzer = TrafficAnalyzer()
    if not analyzer.docker_discovery.connect():
        click.echo("❌ Failed to connect to Docker daemon", err=True)
        sys.exit(1)

    containers_list = analyzer.get_all_containers()

    if not containers_list:
        click.echo("📭 No running containers found")
        return

    click.echo(f"📦 Found {len(containers_list)} running containers:")
    click.echo()
    click.echo(f"{'容器 ID':<14} {'名称':<25} {'IP 地址':<18} {'PID':>8} {'NetNS':>10}")
    click.echo("-" * 80)

    for container in containers_list:
        ip = container.ip_addresses[0] if container.ip_addresses else "N/A"
        click.echo(
            f"{container.short_id:<14} "
            f"{container.short_name:<25} "
            f"{ip:<18} "
            f"{container.pid:>8} "
            f"{container.netns:>10}"
        )

    analyzer.docker_discovery.close()


@main.command()
def check():
    """
    检查环境依赖和权限
    """
    click.echo("🔍 Checking environment...")
    click.echo()

    all_ok = True

    if os.geteuid() == 0:
        click.echo("✅ Root privileges: OK")
    else:
        click.echo("❌ Root privileges: FAILED (need sudo)")
        all_ok = False

    if sys.platform != "linux":
        click.echo(f"⚠️  Platform: {sys.platform} (Linux required for eBPF)")
        all_ok = False
    else:
        click.echo(f"✅ Platform: {sys.platform}")

    try:
        uname = os.uname()
        kernel_version = uname.release
        click.echo(f"✅ Kernel version: {kernel_version}")
    except Exception as e:
        click.echo(f"⚠️  Kernel version: Unknown ({e})")

    try:
        import docker
        client = docker.from_env()
        if client.ping():
            click.echo("✅ Docker daemon: OK")
        else:
            click.echo("⚠️ Docker daemon: Not responding")
            all_ok = False
    except ImportError:
        click.echo("❌ Docker SDK: Not installed")
        all_ok = False
    except Exception as e:
        click.echo(f"⚠️ Docker daemon: {e}")
        all_ok = False

    try:
        from bcc import BPF
        click.echo("✅ BCC (eBPF): OK")
    except ImportError:
        click.echo("⚠️ BCC (eBPF): Not installed (fallback to libbpf)")
        try:
            import libbpf
            click.echo("✅ libbpf (CO-RE): OK")
        except ImportError:
            click.echo("❌ libbpf: Not installed")
            click.echo("   Install either BCC or libbpf:")
            click.echo("   - BCC: https://github.com/iovisor/bcc/blob/master/INSTALL.md")
            click.echo("   - libbpf: pip install libbpf")
            all_ok = False
    except Exception as e:
        click.echo(f"❌ BCC (eBPF): {e}")
        all_ok = False

    try:
        import bpf
        click.echo("✅ libbpf Python bindings: OK")
    except ImportError:
        click.echo("ℹ️  libbpf Python bindings: Optional (for CO-RE support)")

    try:
        import textual
        click.echo(f"✅ Textual UI: v{textual.__version__}")
    except ImportError:
        click.echo("⚠️ Textual UI: Not installed (only needed for 'topo' command)")

    if os.path.exists("/sys/kernel/debug/tracing"):
        click.echo("✅ Kernel tracing: Available")
    else:
        click.echo("⚠️ Kernel tracing: /sys/kernel/debug/tracing not found")
        all_ok = False

    if os.path.exists("/sys/kernel/btf/vmlinux"):
        click.echo("✅ BTF (BPF Type Format): Available (CO-RE supported)")
    else:
        click.echo("⚠️ BTF: Not available (CO-RE may not work)")

    click.echo()
    if all_ok:
        click.echo(click.style("✅ All checks passed! Ready to use k8s-net-probe.", fg="green"))
    else:
        click.echo(click.style("⚠️ Some checks failed. Please fix the issues above.", fg="yellow"))
        sys.exit(1)


@main.command()
@click.option("--duration", "-d", type=int, default=30, help="采样持续时间（秒）")
@click.option("--output", "-o", type=click.Path(), default="report.txt", help="报告输出路径")
@click.option("--output-dir", type=click.Path(), help="流量轨迹归档输出目录（JSONL 格式）")
@click.option("--compress", is_flag=True, help="启用 GZIP 压缩归档")
@with_analyzer
def report(analyzer: TrafficAnalyzer, duration: int, output: str,
           output_dir: Optional[str], compress: bool):
    """
    生成网络分析报告

    使用 --output-dir 同时启用流量轨迹归档。
    """
    click.echo(f"📝 Collecting data for {duration} seconds...")
    if output_dir:
        click.echo(f"💾 Archiving traffic to: {output_dir}")

    with click.progressbar(length=duration, label="采样中") as bar:
        for i in range(duration):
            time.sleep(1.0)
            analyzer.analyze()
            bar.update(1)

    analyzer.analyze(force=True)

    containers_list = analyzer.get_all_containers()
    container_traffic = analyzer.get_all_container_traffic()
    links = analyzer.get_container_links()
    problems_list = analyzer.get_top_problems(limit=10)

    report_lines = []
    report_lines.append("=" * 80)
    report_lines.append("K8s-NET-PROBE 网络分析报告")
    report_lines.append("=" * 80)
    report_lines.append(f"生成时间: {time.strftime('%Y-%m-%d %H:%M:%S')}")
    report_lines.append(f"采样时长: {duration} 秒")

    if output_dir:
        report_lines.append(f"流量归档: {output_dir}")
        archive_stats = analyzer.get_archive_stats()
        if archive_stats:
            report_lines.append(
                f"归档记录: {archive_stats['records_written']} records, "
                f"{archive_stats['bytes_written'] / 1024 / 1024:.2f} MB"
            )

    report_lines.append("")
    report_lines.append("📦 容器统计")
    report_lines.append("-" * 80)
    report_lines.append(f"检测到容器数: {len(containers_list)}")
    report_lines.append(f"活跃容器数: {len(container_traffic)}")
    report_lines.append("")

    report_lines.append("🔗 连接统计")
    report_lines.append("-" * 80)
    report_lines.append(f"总连接数: {len(links)}")
    total_packets = sum(l.total_packets for l in links)
    total_bytes = sum(l.total_bytes for l in links)
    total_retrans = sum(l.total_retransmits for l in links)
    report_lines.append(f"总数据包: {total_packets}")
    report_lines.append(f"总流量: {format_bytes(total_bytes)}")
    report_lines.append(f"总重传: {total_retrans}")
    report_lines.append(f"整体丢包率: {total_retrans / max(1, total_packets) * 100:.2f}%")
    report_lines.append("")

    report_lines.append("🔴 问题连接 Top 10")
    report_lines.append("-" * 80)
    for i, link in enumerate(problems_list, 1):
        src = link.src_container.short_name if link.src_container else link.src_ip
        dst = link.dst_container.short_name if link.dst_container else link.dst_ip
        report_lines.append(
            f"{i:2d}. {src} → {dst}: "
            f"延迟={format_latency(link.avg_latency_us)}, "
            f"丢包率={link.loss_rate * 100:.2f}%, "
            f"重传={link.total_retransmits}"
        )
    report_lines.append("")

    report_lines.append("📊 按流量排序的连接 Top 10")
    report_lines.append("-" * 80)
    sorted_links = sorted(links, key=lambda x: x.total_bytes, reverse=True)[:10]
    for i, link in enumerate(sorted_links, 1):
        src = link.src_container.short_name if link.src_container else link.src_ip
        dst = link.dst_container.short_name if link.dst_container else link.dst_ip
        report_lines.append(
            f"{i:2d}. {src} → {dst}: "
            f"流量={format_bytes(link.total_bytes)}, "
            f"包数={link.total_packets}, "
            f"延迟={format_latency(link.avg_latency_us)}"
        )

    report_content = "\n".join(report_lines)

    with open(output, "w") as f:
        f.write(report_content)

    click.echo()
    click.echo(f"✅ Report saved to: {output}")
    click.echo()
    click.echo(report_content)


if __name__ == "__main__":
    main()
