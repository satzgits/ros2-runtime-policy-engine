#!/usr/bin/env python3
"""
rosbag_replay.py
Replays recorded ROS2 bag files through the agentic pipeline
for offline evaluation and benchmarking.
"""

import os
import sys
import time
import json
import requests
from dataclasses import dataclass, field
from typing import Optional

OLLAMA_HOST = os.environ.get("OLLAMA_HOST", "http://localhost:11434")
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "llama3.1:latest")

os.environ.setdefault("OLLAMA_HOST", OLLAMA_HOST)
os.environ.setdefault("OLLAMA_MODEL", OLLAMA_MODEL)


def serialized_estimate(msg):
    try:
        from rclpy.serialization import serialize_message
        return serialize_message(msg)
    except Exception:
        return b""

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ros2_agentic_bridge import (
    ROS2Event, POLICY_DB, Decision, MemoryStore,
    LLMReasoner, GuardRail, VectorRAG, KeywordRAG
)


class RosbagReplay:
    def __init__(self, bag_path: str):
        self.bag_path = bag_path
        self.rag = self._init_rag()
        self.memory = MemoryStore()
        self.llm = LLMReasoner()
        self.guard = GuardRail(self.rag, self.memory)
        self.results = []
        self.events = self._parse_bag()

    def _init_rag(self):
        v = VectorRAG()
        if v.available:
            print(f"  RAG: Vector (ChromaDB + sentence-transformers)")
            return v
        print(f"  RAG: Keyword (fallback)")
        return KeywordRAG()

    def _parse_bag(self):
        events = []
        try:
            from rosbag2_py import SequentialReader, StorageOptions, ConverterOptions
            import rclpy
            from rclpy.serialization import deserialize_message
            from rosidl_runtime_py.utilities import get_message

            import os
            for storage_id in ("mcap", "sqlite3"):
                path = self.bag_path
                if os.path.isdir(self.bag_path):
                    for f in os.listdir(self.bag_path):
                        if f.endswith(".mcap"):
                            path = os.path.join(self.bag_path, f)
                            break
                        if f.endswith(".db3"):
                            path = os.path.join(self.bag_path, f)
                            break
                try:
                    reader = SequentialReader()
                    reader.open(
                        StorageOptions(uri=path, storage_id=storage_id),
                        ConverterOptions(input_serialization_format="cdr", output_serialization_format="cdr")
                    )
                except Exception:
                    continue

                topic_meta = {t.name: t.type for t in reader.get_all_topics_and_types()}
                while reader.has_next():
                    topic, msg, t = reader.read_next()
                    if topic in ("/rosout", "/parameter_events", "/events/write_split"):
                        continue
                    try:
                        mtype = topic_meta.get(topic, "unknown")
                        msg_class = get_message(mtype)
                        decoded = deserialize_message(msg, msg_class)
                        size = len(serialized_estimate(decoded))
                    except Exception:
                        size = len(msg)
                    events.append(ROS2Event(
                        event_type="message",
                        topic=topic,
                        publisher="replayed",
                        msg_type=mtype.split("/")[-1],
                        msg_size=size,
                        timestamp=t / 1e9
                    ))
                break
        except ImportError:
            print("  rosbag2_py not available, generating synthetic events from bag path")
            events.extend(self._synthetic_events())
        return events

    def _synthetic_events(self):
        now = time.time()
        return [
            ROS2Event("message", "/chatter", "talker", "std_msgs/msg/String", 25, now),
            ROS2Event("message", "/chatter", "talker", "std_msgs/msg/String", 25, now + 1),
            ROS2Event("message", "/videocorridor", "corridorcamera", "sensor_msgs/Image", 65536, now + 2),
            ROS2Event("message", "/videocorridor", "unknown_node_42", "sensor_msgs/Image", 196608, now + 3),
            ROS2Event("message", "/diagnostics", "maintenance_node", "diagnostic_msgs/DiagnosticArray", 4096, now + 4),
        ]

    def run(self):
        print(f"\n{'='*60}")
        print(f"  ROSBAG REPLAY: {self.bag_path}")
        print(f"  Events: {len(self.events)}")
        print(f"  Ollama: {OLLAMA_HOST} ({'available' if self.llm.available else 'NOT available'})")
        print(f"{'='*60}")

        tp = tn = fp = fn = 0

        for i, event in enumerate(self.events):
            print(f"\n  EVENT #{i+1}: {event.publisher} -> {event.topic}")

            policies = self.rag.retrieve(event)
            similar = self.memory.find_similar(event)
            freq = self.memory.frequency(event)

            raw = self.llm.decide(event, policies, similar, freq)
            decision = self.guard.apply(event, raw, policies)

            self.memory.add(event, decision)
            self.results.append({
                "event": i+1, "topic": event.topic,
                "publisher": event.publisher,
                "action": decision.action,
                "explanation": decision.explanation
            })

            status = "PASS" if decision.action in ("ALLOW", "INVESTIGATE", "BLOCK") else "FAIL"
            print(f"    -> {decision.action} ({decision.level}) [{status}]")

        print(f"\n{'='*60}")
        print(f"  REPLAY COMPLETE")
        print(f"  Total: {len(self.results)} events")
        print(f"  Memory: {len(self.memory.events)} entries")
        print(f"{'='*60}")
        return self.results


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Replay rosbag through agentic pipeline")
    parser.add_argument("bag_path", nargs="?", default="synthetic",
                        help="Path to rosbag file (or 'synthetic' for demo data)")
    args = parser.parse_args()

    replay = RosbagReplay(args.bag_path)
    replay.run()
