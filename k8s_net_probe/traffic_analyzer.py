import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple, Set
from collections import defaultdict
import logging

from .docker_discovery import DockerDiscovery, ContainerInfo
from .probe_manager import BPFProbeManager, ConnectionStats, PacketEvent
from .traffic_archive import TrafficArchive

logger = logging.getLogger(__name__)


@dataclass
class ContainerTraffic:
    container: ContainerInfo
    total_packets_sent: int = 0
    total_packets_recv: int = 0
    total_bytes_sent: int = 0
    total_bytes_recv: int = 0
    total_retransmits: int = 0
    avg_latency_us: float = 0.0
    connections: List[ConnectionStats] = field(default_factory=list)


@dataclass
class ContainerLink:
    src_container: Optional[ContainerInfo]
    dst_container: Optional[ContainerInfo]
    src_ip: str
    dst_ip: str
    total_packets: int = 0
    total_bytes: int = 0
    total_retransmits: int = 0
    avg_latency_us: float = 0.0
    min_latency_us: int = 0
    max_latency_us: int = 0
    last_seen: float = 0.0
    connections: List[ConnectionStats] = field(default_factory=list)

    @property
    def loss_rate(self) -> float:
        if self.total_packets > 0:
            return self.total_retransmits / max(1, self.total_packets)
        return 0.0

    @property
    def key(self) -> Tuple[str, str]:
        return (self.src_ip, self.dst_ip)


class TrafficAnalyzer:
    def __init__(self, archive_dir: Optional[str] = None,
                 archive_compress: bool = False,
                 archive_interval: float = 5.0):
        self.docker_discovery = DockerDiscovery()
        self.probe_manager = BPFProbeManager()
        self._last_analysis: float = 0
        self._analysis_interval: float = 1.0
        self._container_traffic: Dict[str, ContainerTraffic] = {}
        self._container_links: Dict[Tuple[str, str], ContainerLink] = {}
        self._unmatched_connections: List[ConnectionStats] = []

        self._archive: Optional[TrafficArchive] = None
        self._archive_dir = archive_dir
        self._archive_compress = archive_compress
        self._archive_interval = archive_interval
        self._last_archive_time: float = 0
        self._archived_container_ids: Set[str] = set()

    def start(self) -> bool:
        if not self.docker_discovery.connect():
            logger.warning("Docker not available, running without container metadata")

        if self._archive_dir:
            self._archive = TrafficArchive(
                output_dir=self._archive_dir,
                compress=self._archive_compress,
            )
            self._archive.start()
            self.probe_manager.set_archive_callback(self._archive.archive_packet_event)
            logger.info(f"Traffic archive enabled, output: {self._archive_dir}")

        return self.probe_manager.start_polling(callback=self._on_packet_event)

    def stop(self) -> None:
        self.probe_manager.stop_polling()
        self.docker_discovery.close()

        if self._archive:
            self._archive.stop()
            self._archive = None
            logger.info("Traffic archive stopped")

    def _on_packet_event(self, event: PacketEvent) -> None:
        pass

    def _ip_to_container(self, ip: str) -> Optional[ContainerInfo]:
        return self.docker_discovery.get_container_by_ip(ip)

    def _archive_containers(self) -> None:
        if not self._archive:
            return

        containers = self.docker_discovery.get_all_containers()
        for container in containers:
            if container.container_id not in self._archived_container_ids:
                self._archive.archive_container_info(container)
                self._archived_container_ids.add(container.container_id)

    def _archive_links(self) -> None:
        if not self._archive:
            return

        for link in self._container_links.values():
            self._archive.archive_container_link(link)

    def analyze(self, force: bool = False) -> None:
        now = time.time()
        if not force and (now - self._last_analysis) < self._analysis_interval:
            return

        self.docker_discovery.update_containers()
        connections = self.probe_manager.get_all_connections()

        container_traffic: Dict[str, ContainerTraffic] = {}
        container_links: Dict[Tuple[str, str], ContainerLink] = {}
        unmatched: List[ConnectionStats] = []

        all_containers = self.docker_discovery.get_all_containers()
        for container in all_containers:
            container_traffic[container.container_id] = ContainerTraffic(
                container=container
            )

        for conn in connections:
            src_container = self._ip_to_container(conn.src_ip)
            dst_container = self._ip_to_container(conn.dst_ip)

            if not src_container and not dst_container:
                unmatched.append(conn)
                continue

            if src_container and src_container.container_id in container_traffic:
                ct = container_traffic[src_container.container_id]
                ct.total_packets_sent += conn.packets
                ct.total_bytes_sent += conn.bytes
                ct.total_retransmits += conn.retransmits
                ct.connections.append(conn)

            if dst_container and dst_container.container_id in container_traffic:
                ct = container_traffic[dst_container.container_id]
                ct.total_packets_recv += conn.packets
                ct.total_bytes_recv += conn.bytes
                ct.total_retransmits += conn.retransmits
                ct.connections.append(conn)

            link_key = (conn.src_ip, conn.dst_ip)
            if link_key not in container_links:
                container_links[link_key] = ContainerLink(
                    src_container=src_container,
                    dst_container=dst_container,
                    src_ip=conn.src_ip,
                    dst_ip=conn.dst_ip,
                )

            link = container_links[link_key]
            link.total_packets += conn.packets
            link.total_bytes += conn.bytes
            link.total_retransmits += conn.retransmits
            link.last_seen = max(link.last_seen, conn.last_seen)
            link.connections.append(conn)

            if conn.min_latency_us > 0:
                if link.min_latency_us == 0 or conn.min_latency_us < link.min_latency_us:
                    link.min_latency_us = conn.min_latency_us
            if conn.max_latency_us > link.max_latency_us:
                link.max_latency_us = conn.max_latency_us

        for ct in container_traffic.values():
            if ct.connections:
                total_latency = sum(c.avg_latency_us * c.packets for c in ct.connections)
                total_pkts = sum(c.packets for c in ct.connections)
                if total_pkts > 0:
                    ct.avg_latency_us = total_latency / total_pkts

        for link in container_links.values():
            if link.connections:
                total_latency = sum(c.avg_latency_us * c.packets for c in link.connections)
                total_pkts = sum(c.packets for c in link.connections)
                if total_pkts > 0:
                    link.avg_latency_us = total_latency / total_pkts

        self._container_traffic = container_traffic
        self._container_links = container_links
        self._unmatched_connections = unmatched
        self._last_analysis = now

        if self._archive and (now - self._last_archive_time) >= self._archive_interval:
            self._archive_containers()
            self._archive_links()
            self._last_archive_time = now

    def get_container_traffic(self, container_id: str) -> Optional[ContainerTraffic]:
        self.analyze()
        return self._container_traffic.get(container_id)

    def get_all_container_traffic(self) -> List[ContainerTraffic]:
        self.analyze()
        return [ct for ct in self._container_traffic.values() if ct.total_packets_sent + ct.total_packets_recv > 0]

    def get_container_links(self) -> List[ContainerLink]:
        self.analyze()
        return list(self._container_links.values())

    def get_links_between(self, container_id_1: str, container_id_2: str) -> List[ContainerLink]:
        self.analyze()
        links = []
        for link in self._container_links.values():
            if (link.src_container and link.src_container.container_id == container_id_1 and
                link.dst_container and link.dst_container.container_id == container_id_2):
                links.append(link)
            elif (link.src_container and link.src_container.container_id == container_id_2 and
                  link.dst_container and link.dst_container.container_id == container_id_1):
                links.append(link)
        return links

    def get_unmatched_connections(self) -> List[ConnectionStats]:
        self.analyze()
        return self._unmatched_connections

    def get_top_problems(self, limit: int = 10) -> List[ContainerLink]:
        self.analyze()
        links = list(self._container_links.values())
        links.sort(key=lambda x: x.loss_rate, reverse=True)
        return links[:limit]

    def get_slowest_connections(self, limit: int = 10) -> List[ContainerLink]:
        self.analyze()
        links = list(self._container_links.values())
        links.sort(key=lambda x: x.avg_latency_us, reverse=True)
        return links[:limit]

    def get_all_containers(self) -> List[ContainerInfo]:
        return self.docker_discovery.get_all_containers()

    def get_archive_stats(self) -> Optional[Dict]:
        if self._archive:
            return self._archive.get_stats()
        return None

    def clear_stats(self) -> None:
        self.probe_manager.clear_stats()
        self._container_traffic.clear()
        self._container_links.clear()
        self._unmatched_connections.clear()

    def is_running(self) -> bool:
        return self.probe_manager.is_running()

    def is_archiving(self) -> bool:
        return self._archive is not None and self._archive.is_running()
