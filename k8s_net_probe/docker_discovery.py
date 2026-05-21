import os
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional
import docker
import logging

logger = logging.getLogger(__name__)


@dataclass
class ContainerInfo:
    container_id: str
    name: str
    pid: int
    netns: int
    ip_addresses: List[str] = field(default_factory=list)
    labels: Dict[str, str] = field(default_factory=dict)
    created_at: float = field(default_factory=time.time)

    @property
    def short_id(self) -> str:
        return self.container_id[:12]

    @property
    def short_name(self) -> str:
        return self.name.lstrip("/")[:20]


class DockerDiscovery:
    def __init__(self):
        self._client: Optional[docker.DockerClient] = None
        self._containers: Dict[str, ContainerInfo] = {}
        self._ip_to_container: Dict[str, ContainerInfo] = {}
        self._last_update: float = 0
        self._update_interval: float = 5.0

    def connect(self) -> bool:
        try:
            self._client = docker.from_env()
            self._client.ping()
            logger.info("Connected to Docker daemon successfully")
            return True
        except Exception as e:
            logger.error(f"Failed to connect to Docker daemon: {e}")
            self._client = None
            return False

    def is_connected(self) -> bool:
        return self._client is not None

    def _get_container_netns(self, container) -> Optional[int]:
        try:
            pid = container.attrs["State"]["Pid"]
            if pid == 0:
                return None
            ns_path = f"/proc/{pid}/ns/net"
            if os.path.exists(ns_path):
                stat = os.stat(ns_path)
                return stat.st_ino
        except Exception as e:
            logger.debug(f"Failed to get netns for container {container.id}: {e}")
        return None

    def _get_container_ips(self, container) -> List[str]:
        ips = []
        try:
            networks = container.attrs.get("NetworkSettings", {}).get("Networks", {})
            for net_name, net_info in networks.items():
                ip = net_info.get("IPAddress")
                if ip and ip != "":
                    ips.append(ip)
        except Exception as e:
            logger.debug(f"Failed to get IPs for container {container.id}: {e}")
        return ips

    def update_containers(self, force: bool = False) -> None:
        now = time.time()
        if not force and (now - self._last_update) < self._update_interval:
            return

        if not self._client:
            if not self.connect():
                return

        try:
            containers = self._client.containers.list(filters={"status": "running"})
            new_containers: Dict[str, ContainerInfo] = {}
            new_ip_map: Dict[str, ContainerInfo] = {}

            for container in containers:
                try:
                    pid = container.attrs["State"]["Pid"]
                    netns = self._get_container_netns(container)
                    if netns is None:
                        continue

                    ips = self._get_container_ips(container)
                    labels = container.labels or {}

                    info = ContainerInfo(
                        container_id=container.id,
                        name=container.name,
                        pid=pid,
                        netns=netns,
                        ip_addresses=ips,
                        labels=labels,
                    )

                    new_containers[container.id] = info
                    for ip in ips:
                        new_ip_map[ip] = info

                except Exception as e:
                    logger.debug(f"Error processing container {container.id}: {e}")
                    continue

            self._containers = new_containers
            self._ip_to_container = new_ip_map
            self._last_update = now

        except Exception as e:
            logger.error(f"Failed to update container list: {e}")

    def get_container_by_ip(self, ip: str) -> Optional[ContainerInfo]:
        self.update_containers()
        return self._ip_to_container.get(ip)

    def get_container_by_id(self, container_id: str) -> Optional[ContainerInfo]:
        self.update_containers()
        return self._containers.get(container_id)

    def get_all_containers(self) -> List[ContainerInfo]:
        self.update_containers()
        return list(self._containers.values())

    def get_containers_by_netns(self, netns: int) -> List[ContainerInfo]:
        self.update_containers()
        return [c for c in self._containers.values() if c.netns == netns]

    def close(self) -> None:
        if self._client:
            try:
                self._client.close()
            except:
                pass
            self._client = None
        self._containers.clear()
        self._ip_to_container.clear()
