import os
import json
import queue
import threading
import time
import gzip
from dataclasses import dataclass, asdict, field
from typing import Dict, List, Optional, Any, Callable
from enum import Enum
import logging

logger = logging.getLogger(__name__)


class ArchiveType(Enum):
    PACKET_EVENT = "packet_event"
    CONNECTION_STATS = "connection_stats"
    CONTAINER_INFO = "container_info"
    CONTAINER_LINK = "container_link"
    META = "meta"


@dataclass
class ArchiveRecord:
    type: str
    timestamp: float
    data: Dict[str, Any]

    def to_json(self) -> str:
        return json.dumps({
            "type": self.type,
            "ts": self.timestamp,
            "data": self.data
        }, ensure_ascii=False)

    @classmethod
    def from_json(cls, line: str) -> "ArchiveRecord":
        obj = json.loads(line.strip())
        return cls(
            type=obj["type"],
            timestamp=obj["ts"],
            data=obj["data"]
        )


class TrafficArchive:
    def __init__(self, output_dir: str, max_queue_size: int = 100000,
                 flush_interval: float = 0.1, compress: bool = False):
        self.output_dir = output_dir
        self.max_queue_size = max_queue_size
        self.flush_interval = flush_interval
        self.compress = compress

        self._queue: "queue.Queue[ArchiveRecord]" = queue.Queue(maxsize=max_queue_size)
        self._write_thread: Optional[threading.Thread] = None
        self._running = False
        self._file_handles: Dict[str, Any] = {}
        self._start_time: float = 0
        self._records_written = 0
        self._bytes_written = 0
        self._dropped_records = 0
        self._lock = threading.Lock()

        os.makedirs(output_dir, exist_ok=True)

    def _get_file_path(self, record_type: str) -> str:
        ext = ".jsonl.gz" if self.compress else ".jsonl"
        return os.path.join(self.output_dir, f"{record_type}{ext}")

    def _get_file_handle(self, record_type: str):
        if record_type not in self._file_handles:
            file_path = self._get_file_path(record_type)
            if self.compress:
                self._file_handles[record_type] = gzip.open(file_path, "at", encoding="utf-8")
            else:
                self._file_handles[record_type] = open(file_path, "a", encoding="utf-8")
            logger.info(f"Opened archive file: {file_path}")
        return self._file_handles[record_type]

    def start(self) -> None:
        if self._running:
            return

        self._running = True
        self._start_time = time.time()
        self._records_written = 0
        self._bytes_written = 0
        self._dropped_records = 0

        self._write_meta()

        self._write_thread = threading.Thread(target=self._write_loop, daemon=True)
        self._write_thread.start()
        logger.info(f"Traffic archive started, output dir: {self.output_dir}")

    def _write_meta(self) -> None:
        meta_record = ArchiveRecord(
            type=ArchiveType.META.value,
            timestamp=time.time(),
            data={
                "start_time": self._start_time,
                "output_dir": self.output_dir,
                "compress": self.compress,
                "max_queue_size": self.max_queue_size,
                "version": "1.0"
            }
        )
        self._write_record_sync(meta_record)

    def stop(self) -> None:
        if not self._running:
            return

        self._running = False

        if self._write_thread:
            self._write_thread.join(timeout=5.0)
            self._write_thread = None

        self._flush_queue()

        for fh in self._file_handles.values():
            try:
                fh.flush()
                fh.close()
            except:
                pass
        self._file_handles.clear()

        duration = time.time() - self._start_time
        logger.info(
            f"Traffic archive stopped. "
            f"Written {self._records_written} records "
            f"({self._bytes_written / 1024 / 1024:.2f} MB) "
            f"in {duration:.1f}s. "
            f"Dropped: {self._dropped_records}"
        )

    def _write_loop(self) -> None:
        while self._running or not self._queue.empty():
            try:
                record = self._queue.get(timeout=self.flush_interval)
                self._write_record_sync(record)
                self._queue.task_done()
            except queue.Empty:
                continue
            except Exception as e:
                logger.error(f"Error writing archive record: {e}")

    def _write_record_sync(self, record: ArchiveRecord) -> None:
        try:
            fh = self._get_file_handle(record.type)
            line = record.to_json() + "\n"
            fh.write(line)
            self._records_written += 1
            self._bytes_written += len(line)

            if self._records_written % 1000 == 0:
                fh.flush()
        except Exception as e:
            logger.error(f"Failed to write record: {e}")

    def _flush_queue(self) -> None:
        while not self._queue.empty():
            try:
                record = self._queue.get_nowait()
                self._write_record_sync(record)
                self._queue.task_done()
            except queue.Empty:
                break
            except Exception as e:
                logger.error(f"Error flushing record: {e}")

    def archive(self, record: ArchiveRecord) -> None:
        if not self._running:
            return

        try:
            self._queue.put_nowait(record)
        except queue.Full:
            self._dropped_records += 1
            if self._dropped_records % 1000 == 0:
                logger.warning(
                    f"Archive queue full, dropped {self._dropped_records} records"
                )

    def archive_packet_event(self, event: Any) -> None:
        self.archive(ArchiveRecord(
            type=ArchiveType.PACKET_EVENT.value,
            timestamp=event.timestamp,
            data={
                "src_ip": event.src_ip,
                "dst_ip": event.dst_ip,
                "src_port": event.src_port,
                "dst_port": event.dst_port,
                "netns": event.netns,
                "latency_us": event.latency_us,
                "bytes": event.bytes,
                "is_retransmit": event.is_retransmit,
            }
        ))

    def archive_connection_stats(self, conn: Any) -> None:
        self.archive(ArchiveRecord(
            type=ArchiveType.CONNECTION_STATS.value,
            timestamp=time.time(),
            data={
                "src_ip": conn.src_ip,
                "dst_ip": conn.dst_ip,
                "src_port": conn.src_port,
                "dst_port": conn.dst_port,
                "netns": conn.netns,
                "packets": conn.packets,
                "bytes": conn.bytes,
                "retransmits": conn.retransmits,
                "avg_latency_us": conn.avg_latency_us,
                "min_latency_us": conn.min_latency_us,
                "max_latency_us": conn.max_latency_us,
                "state": conn.state,
                "first_seen": conn.first_seen,
                "last_seen": conn.last_seen,
            }
        ))

    def archive_container_info(self, container: Any) -> None:
        self.archive(ArchiveRecord(
            type=ArchiveType.CONTAINER_INFO.value,
            timestamp=time.time(),
            data={
                "container_id": container.container_id,
                "name": container.name,
                "short_id": container.short_id,
                "short_name": container.short_name,
                "pid": container.pid,
                "netns": container.netns,
                "ip_addresses": container.ip_addresses,
                "labels": container.labels,
            }
        ))

    def archive_container_link(self, link: Any) -> None:
        src_container = None
        if link.src_container:
            src_container = {
                "id": link.src_container.container_id,
                "name": link.src_container.name,
                "short_id": link.src_container.short_id,
            }

        dst_container = None
        if link.dst_container:
            dst_container = {
                "id": link.dst_container.container_id,
                "name": link.dst_container.name,
                "short_id": link.dst_container.short_id,
            }

        self.archive(ArchiveRecord(
            type=ArchiveType.CONTAINER_LINK.value,
            timestamp=time.time(),
            data={
                "src_container": src_container,
                "dst_container": dst_container,
                "src_ip": link.src_ip,
                "dst_ip": link.dst_ip,
                "total_packets": link.total_packets,
                "total_bytes": link.total_bytes,
                "total_retransmits": link.total_retransmits,
                "avg_latency_us": link.avg_latency_us,
                "min_latency_us": link.min_latency_us,
                "max_latency_us": link.max_latency_us,
                "loss_rate": link.loss_rate,
                "last_seen": link.last_seen,
            }
        ))

    def get_stats(self) -> Dict[str, Any]:
        return {
            "running": self._running,
            "start_time": self._start_time,
            "records_written": self._records_written,
            "bytes_written": self._bytes_written,
            "dropped_records": self._dropped_records,
            "queue_size": self._queue.qsize(),
            "output_dir": self.output_dir,
        }

    def is_running(self) -> bool:
        return self._running


class ArchiveReplay:
    def __init__(self, input_dir: str):
        self.input_dir = input_dir
        self._files: Dict[str, str] = {}
        self._scan_files()

    def _scan_files(self) -> None:
        if not os.path.exists(self.input_dir):
            raise FileNotFoundError(f"Archive directory not found: {self.input_dir}")

        for filename in os.listdir(self.input_dir):
            if filename.endswith(".jsonl") or filename.endswith(".jsonl.gz"):
                record_type = filename.replace(".jsonl", "").replace(".gz", "")
                self._files[record_type] = os.path.join(self.input_dir, filename)

        if not self._files:
            raise ValueError(f"No archive files found in: {self.input_dir}")

        logger.info(f"Found {len(self._files)} archive files in {self.input_dir}")

    def replay(self, callback: Callable[[ArchiveRecord], None],
               speed: float = 1.0,
               record_types: Optional[List[str]] = None) -> None:
        records = self._load_all_records(record_types)
        records.sort(key=lambda r: r.timestamp)

        if not records:
            logger.warning("No records to replay")
            return

        start_ts = records[0].timestamp
        start_time = time.time()

        logger.info(
            f"Replaying {len(records)} records at {speed}x speed, "
            f"duration: {records[-1].timestamp - start_ts:.1f}s"
        )

        for record in records:
            target_offset = (record.timestamp - start_ts) / speed
            current_offset = time.time() - start_time

            if target_offset > current_offset:
                time.sleep(target_offset - current_offset)

            callback(record)

        logger.info("Replay complete")

    def _load_all_records(self, record_types: Optional[List[str]] = None) -> List[ArchiveRecord]:
        records: List[ArchiveRecord] = []

        for rtype, filepath in self._files.items():
            if record_types and rtype not in record_types:
                continue

            try:
                if filepath.endswith(".gz"):
                    fh = gzip.open(filepath, "rt", encoding="utf-8")
                else:
                    fh = open(filepath, "r", encoding="utf-8")

                with fh:
                    for line_num, line in enumerate(fh, 1):
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            records.append(ArchiveRecord.from_json(line))
                        except json.JSONDecodeError as e:
                            logger.warning(f"Invalid JSON at {filepath}:{line_num}: {e}")

            except Exception as e:
                logger.error(f"Error reading {filepath}: {e}")

        return records

    def get_summary(self) -> Dict[str, Any]:
        summary = {
            "input_dir": self.input_dir,
            "files": self._files,
            "record_counts": {},
            "time_range": None,
        }

        min_ts = float("inf")
        max_ts = 0

        for rtype, filepath in self._files.items():
            count = 0
            try:
                if filepath.endswith(".gz"):
                    fh = gzip.open(filepath, "rt", encoding="utf-8")
                else:
                    fh = open(filepath, "r", encoding="utf-8")

                with fh:
                    for line in fh:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            record = ArchiveRecord.from_json(line)
                            count += 1
                            min_ts = min(min_ts, record.timestamp)
                            max_ts = max(max_ts, record.timestamp)
                        except:
                            pass

            except Exception as e:
                logger.error(f"Error reading {filepath}: {e}")

            summary["record_counts"][rtype] = count

        if min_ts != float("inf"):
            summary["time_range"] = {
                "start": min_ts,
                "end": max_ts,
                "duration": max_ts - min_ts,
            }

        return summary
