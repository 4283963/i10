import time
from typing import List, Dict, Optional, Tuple
from dataclasses import dataclass
from textual.app import App, ComposeResult
from textual.widgets import Static, Header, Footer, DataTable
from textual.containers import Container, Horizontal, Vertical
from textual.reactive import reactive
from textual import work

from ..traffic_analyzer import TrafficAnalyzer, ContainerLink, ContainerTraffic
from ..docker_discovery import ContainerInfo


@dataclass
class TopologyNode:
    id: str
    name: str
    x: int
    y: int
    traffic: Optional[ContainerTraffic] = None


@dataclass
class TopologyEdge:
    src_id: str
    dst_id: str
    link: ContainerLink


class ASCIIArt(Static):
    def __init__(self, content: str = "", **kwargs):
        super().__init__(content, **kwargs)
        self.border_style = "cyan"


class StatsTable(Static):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.border_title = "🔴 问题连接 Top 5"
        self.border_style = "red"

    def update_stats(self, links: List[ContainerLink]):
        if not links:
            self.update("No problem connections detected")
            return

        lines = ["┌─────────────────────────────────────────────────────────────────────┐"]
        lines.append("│  源容器        →  目标容器      丢包率   延迟(us)  吞吐量(bps)   │")
        lines.append("├─────────────────────────────────────────────────────────────────────┤")

        for link in links[:5]:
            src_name = link.src_container.short_name if link.src_container else link.src_ip[:15]
            dst_name = link.dst_container.short_name if link.dst_container else link.dst_ip[:15]

            loss_rate = link.loss_rate * 100
            latency = link.avg_latency_us
            throughput = link.total_bytes * 8 / max(1, link.last_seen - link.connections[0].first_seen) if link.connections else 0

            line = f"│ {src_name:<14} → {dst_name:<14} {loss_rate:>6.1f}% {latency:>9.0f} {throughput:>12.1f} │"
            lines.append(line)

        lines.append("└─────────────────────────────────────────────────────────────────────┘")
        self.update("\n".join(lines))


class ContainerList(Static):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.border_title = "📦 活跃容器"
        self.border_style = "green"

    def update_containers(self, containers: List[ContainerTraffic]):
        lines = ["┌─────────────────────────────────────────────────────┐"]
        lines.append("│  容器名称          发送包    接收包    丢包    延迟 │")
        lines.append("├─────────────────────────────────────────────────────┤")

        for ct in containers[:10]:
            name = ct.container.short_name
            sent = ct.total_packets_sent
            recv = ct.total_packets_recv
            lost = ct.total_retransmits
            latency = ct.avg_latency_us

            line = f"│ {name:<18} {sent:>8} {recv:>8} {lost:>6} {latency:>7.0f} │"
            lines.append(line)

        if not containers:
            lines.append("│                  暂无流量数据                        │")

        lines.append("└─────────────────────────────────────────────────────┘")
        self.update("\n".join(lines))


class TopologyCanvas(Static):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.border_title = "🌐 容器网络拓扑图"
        self.border_style = "cyan"

    def _get_node_color(self, traffic: Optional[ContainerTraffic]) -> str:
        if not traffic:
            return "white"
        if traffic.total_retransmits > 100:
            return "red"
        if traffic.avg_latency_us > 10000:
            return "yellow"
        return "green"

    def _get_edge_color(self, link: ContainerLink) -> str:
        if link.loss_rate > 0.05:
            return "red"
        if link.avg_latency_us > 10000:
            return "yellow"
        return "cyan"

    def update_topology(self, containers: List[ContainerInfo], links: List[ContainerLink],
                        container_traffic: Dict[str, ContainerTraffic]):
        width = 80
        height = 20
        canvas = [[" "] * width for _ in range(height)]

        n = len(containers)
        if n == 0:
            for i in range(height):
                canvas[i] = list(f"│{' ' * (width - 2)}│")
            canvas[0] = list("┌" + "─" * (width - 2) + "┐")
            canvas[-1] = list("└" + "─" * (width - 2) + "┘")
            canvas[height // 2] = list(f"│{'等待容器数据...':^{width - 2}}│")
            self.update("".join("".join(row) for row in canvas))
            return

        nodes: List[TopologyNode] = []
        for i, container in enumerate(containers):
            angle = 2 * 3.14159 * i / max(1, n) - 3.14159 / 2
            radius = min(width, height) * 0.35
            x = int(width / 2 + radius * (1 + 0.3 * (i % 2)) * (3.14159 * abs(angle) < 1.57 and 1 or 0.8) * 0.5)
            y = int(height / 2 + radius * 0.6 * (angle / 3.14159))

            x = max(2, min(width - 20, x))
            y = max(2, min(height - 3, y))

            ct = container_traffic.get(container.container_id)
            nodes.append(TopologyNode(container.container_id, container.short_name, x, y, ct))

        node_map = {node.id: node for node in nodes}

        for link in links:
            src_id = link.src_container.container_id if link.src_container else None
            dst_id = link.dst_container.container_id if link.dst_container else None

            if src_id in node_map and dst_id in node_map:
                src = node_map[src_id]
                dst = node_map[dst_id]
                self._draw_arrow(canvas, src.x + 8, src.y, dst.x, dst.y, link)

        for node in nodes:
            self._draw_node(canvas, node)

        self.update("".join("".join(row) for row in canvas))

    def _draw_node(self, canvas, node: TopologyNode):
        name = node.name[:14]
        box_width = len(name) + 4

        for i in range(3):
            for j in range(box_width):
                if 0 <= node.y + i < len(canvas) and 0 <= node.x + j < len(canvas[0]):
                    if i == 0 and j == 0:
                        canvas[node.y + i][node.x + j] = "┌"
                    elif i == 0 and j == box_width - 1:
                        canvas[node.y + i][node.x + j] = "┐"
                    elif i == 2 and j == 0:
                        canvas[node.y + i][node.x + j] = "└"
                    elif i == 2 and j == box_width - 1:
                        canvas[node.y + i][node.x + j] = "┘"
                    elif i == 0 or i == 2:
                        canvas[node.y + i][node.x + j] = "─"
                    elif j == 0 or j == box_width - 1:
                        canvas[node.y + i][node.x + j] = "│"
                    elif i == 1:
                        text = f" {name} "
                        if j - 1 < len(text):
                            canvas[node.y + i][node.x + j] = text[j - 1]

    def _draw_arrow(self, canvas, x1, y1, x2, y2, link: ContainerLink):
        dx = x2 - x1
        dy = y2 - y1
        steps = max(abs(dx), abs(dy))

        if steps == 0:
            return

        for i in range(steps):
            x = int(x1 + dx * i / steps)
            y = int(y1 + dy * i / steps)
            if 0 <= y < len(canvas) and 0 <= x < len(canvas[0]):
                if canvas[y][x] == " ":
                    canvas[y][x] = "·"

        arrow_chars = {
            (1, 0): "→",
            (-1, 0): "←",
            (0, 1): "↓",
            (0, -1): "↑",
        }
        direction = (
            1 if dx > 0 else (-1 if dx < 0 else 0),
            1 if dy > 0 else (-1 if dy < 0 else 0)
        )
        arrow = arrow_chars.get(direction, "→")

        if link.loss_rate > 0.05:
            arrow = "⚠" + arrow

        mid_x = int((x1 + x2) / 2)
        mid_y = int((y1 + y2) / 2)
        if 0 <= mid_y < len(canvas) and 0 <= mid_x < len(canvas[0]):
            if canvas[mid_y][mid_x] in " ·":
                canvas[mid_y][mid_x] = arrow

            if link.total_bytes > 0:
                throughput = f"{link.total_bytes / 1024:.0f}KB"
                label = f"{throughput} {link.loss_rate * 100:.0f}%"
                for j, ch in enumerate(label):
                    if 0 <= mid_y + 1 < len(canvas) and 0 <= mid_x + j - len(label) // 2 < len(canvas[0]):
                        canvas[mid_y + 1][mid_x + j - len(label) // 2] = ch


class NetworkTopologyApp(App):
    CSS = """
    Screen {
        layout: vertical;
    }
    #main {
        layout: horizontal;
        height: 100%;
    }
    #left-panel {
        width: 40%;
        layout: vertical;
    }
    #right-panel {
        width: 60%;
        layout: vertical;
    }
    Static {
        height: 100%;
    }
    #topology {
        height: 70%;
    }
    #problems {
        height: 30%;
    }
    #containers {
        height: 50%;
    }
    #summary {
        height: 50%;
    }
    """

    analyzer: TrafficAnalyzer
    _running = True

    def __init__(self, analyzer: TrafficAnalyzer):
        super().__init__()
        self.analyzer = analyzer

    def compose(self) -> ComposeResult:
        yield Header()
        with Container(id="main"):
            with Vertical(id="left-panel"):
                yield ContainerList(id="containers")
                yield StatsTable(id="problems")
            with Vertical(id="right-panel"):
                yield TopologyCanvas(id="topology")
                yield Static(id="summary", border_title="📊 实时统计", border_style="blue")
        yield Footer()

    def on_mount(self) -> None:
        self.refresh_data()

    @work(exclusive=True)
    async def refresh_data(self) -> None:
        while self._running:
            self.analyzer.analyze()
            containers = self.analyzer.get_all_containers()
            container_traffic = self.analyzer.get_all_container_traffic()
            links = self.analyzer.get_container_links()
            problems = self.analyzer.get_top_problems(limit=5)

            traffic_map = {ct.container.container_id: ct for ct in container_traffic}

            topology = self.query_one("#topology", TopologyCanvas)
            topology.update_topology(containers, links, traffic_map)

            container_list = self.query_one("#containers", ContainerList)
            container_list.update_containers(container_traffic)

            stats_table = self.query_one("#problems", StatsTable)
            stats_table.update_stats(problems)

            summary = self.query_one("#summary", Static)
            total_packets = sum(ct.total_packets_sent + ct.total_packets_recv for ct in container_traffic)
            total_bytes = sum(ct.total_bytes_sent + ct.total_bytes_recv for ct in container_traffic)
            total_retrans = sum(ct.total_retransmits for ct in container_traffic)
            loss_rate = total_retrans / max(1, total_packets) * 100

            summary.update(
                f"┌─────────────────────────────────────────────────────┐\n"
                f"│  🚀 运行状态:    {'运行中' if self.analyzer.is_running() else '已停止':<34} │\n"
                f"│  📦 活跃容器:    {len(containers):<34} │\n"
                f"│  🔗 活跃连接:    {len(links):<34} │\n"
                f"│  📦 总数据包:    {total_packets:<34} │\n"
                f"│  💾 总流量:      {total_bytes / 1024 / 1024:.2f} MB{' ' * 22} │\n"
                f"│  ❌ 丢包总数:    {total_retrans:<34} │\n"
                f"│  📉 丢包率:      {loss_rate:.2f}%{' ' * 27} │\n"
                f"└─────────────────────────────────────────────────────┘"
            )

            await self.sleep(1.0)

    def on_unmount(self) -> None:
        self._running = False
