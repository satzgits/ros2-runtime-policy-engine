#!/usr/bin/env python3
"""
ROS2 Agentic Bridge
Subscribes to real ROS2 topics and runs the agentic pipeline
(RAG -> Memory -> LLM) using Ollama on the host.
"""

import os
import sys
import time
import json
import requests
from dataclasses import dataclass, field
from typing import Optional

try:
    import rclpy
    from rclpy.node import Node
    from rclpy.serialization import deserialize_message
    from rosidl_runtime_py import message_to_yaml
    from rosidl_runtime_py.utilities import get_message
    _HAS_ROS = True
except ImportError:
    _HAS_ROS = False
import yaml

# Ollama is on the Windows host, reachable from Docker via host.docker.internal
OLLAMA_HOST = os.environ.get("OLLAMA_HOST", "http://host.docker.internal:11434")
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "llama3.1:latest")
TOPIC_BLACKLIST = {"/rosout", "/parameter_events"}


@dataclass
class ROS2Event:
    event_type: str
    topic: str
    publisher: str
    msg_type: str
    msg_size: int
    timestamp: float
    level: str = "__DEFAULT__"


@dataclass
class Policy:
    rule_id: str
    condition: str
    description: str
    severity: str
    keywords: list = field(default_factory=list)


@dataclass
class Decision:
    action: str
    level: str
    explanation: str
    confidence: float


POLICY_DB = [
    Policy("POL001",
        'topicmatches("/videocorridor") && !publishers("corridorcamera")',
        "Only corridorcamera may publish on /videocorridor",
        "critical", ["videocorridor", "camera", "publisher"]),
    Policy("POL002",
        'nodecount(1, 5) && CurrLevel == __DEFAULT__',
        "System should have between 1 and 5 active nodes",
        "medium", ["nodes", "count", "graph"]),
    Policy("POL003",
        'msgsubtype("sensor_msgs", "Image") && msg_size > 100000',
        "Image messages should not exceed 100KB under normal operation",
        "medium", ["image", "size", "large"]),
    Policy("POL004",
        'publishers("maintenance_node") && hour in [9,17]',
        "Maintenance activity is allowed during working hours",
        "low", ["maintenance", "hours", "diagnostics"]),
    Policy("POL005",
        'topicmatches("/diagnostics") && publishercount(0, 1)',
        "Only one publisher should be active on /diagnostics at a time",
        "low", ["diagnostics", "publisher", "single"]),
]


try:
    import chromadb
    from sentence_transformers import SentenceTransformer
    _HAS_VECTOR_RAG = True
except ImportError:
    _HAS_VECTOR_RAG = False


class VectorRAG:
    """Vector-based RAG using ChromaDB + sentence-transformers."""

    def __init__(self):
        self.available = _HAS_VECTOR_RAG
        if not self.available:
            return
        self.encoder = SentenceTransformer("all-MiniLM-L6-v2")
        self.client = chromadb.Client()
        self.collection = self.client.get_or_create_collection(
            name="rips_policies",
            metadata={"hnsw:space": "cosine"}
        )
        self._index_policies()

    def _index_policies(self):
        existing = self.collection.count()
        if existing == len(POLICY_DB):
            return
        self.collection.delete(where={"rule_id": {"$ne": ""}})
        texts = [f"{p.description} {p.severity} {' '.join(p.keywords)}" for p in POLICY_DB]
        ids = [p.rule_id for p in POLICY_DB]
        metas = [{"rule_id": p.rule_id, "severity": p.severity, "description": p.description} for p in POLICY_DB]
        embeddings = self.encoder.encode(texts, show_progress_bar=False).tolist()
        self.collection.add(embeddings=embeddings, ids=ids, metadatas=metas)

    def retrieve(self, event: ROS2Event, top_k: int = 3):
        if not self.available:
            return []
        query_text = f"{event.topic} {event.publisher} {event.msg_type} {event.msg_size}"
        query_embedding = self.encoder.encode([query_text], show_progress_bar=False).tolist()
        results = self.collection.query(
            query_embeddings=query_embedding,
            n_results=min(top_k, len(POLICY_DB))
        )
        policies = []
        for rid, dist in zip(results["ids"][0], results["distances"][0]):
            if dist > 1.0:
                continue
            match = next((p for p in POLICY_DB if p.rule_id == rid), None)
            if match:
                policies.append(match)
        return policies


class KeywordRAG:
    """Fallback keyword-based RAG when ChromaDB is unavailable."""

    @staticmethod
    def retrieve(event: ROS2Event, top_k: int = 3):
        query = f"{event.topic} {event.publisher} {event.msg_type}".lower()
        query_words = set(query.replace("/", " ").split())
        scored = []
        for policy in POLICY_DB:
            kw = set(policy.keywords)
            if not kw:
                continue
            intersection = query_words & kw
            score = len(intersection) / max(len(kw), 1)
            if score > 0:
                scored.append((score, policy))
        scored.sort(key=lambda x: -x[0])
        return [p for _, p in scored[:top_k]]


class MemoryStore:
    def __init__(self):
        self.events = []

    def add(self, event: ROS2Event, decision: Decision):
        self.events.append({
            "topic": event.topic,
            "publisher": event.publisher,
            "action": decision.action,
            "explanation": decision.explanation,
            "timestamp": event.timestamp
        })

    def find_similar(self, event: ROS2Event, window_minutes: int = 60):
        cutoff = event.timestamp - (window_minutes * 60)
        return [e for e in self.events
                if e["timestamp"] >= cutoff
                and (e["topic"] == event.topic or e["publisher"] == event.publisher)]

    def frequency(self, event: ROS2Event, window_minutes: int = 10):
        cutoff = event.timestamp - (window_minutes * 60)
        return sum(1 for e in self.events
                   if e["topic"] == event.topic and e["timestamp"] >= cutoff)

    def last_action_for(self, topic: str, publisher: str):
        for e in reversed(self.events):
            if e["topic"] == topic and e["publisher"] == publisher:
                return e["action"]
        return None


class GuardRail:
    MIN_CONFIDENCE = 0.5
    CRITICAL_POLICIES = {"POL001"}

    def __init__(self, rag, memory):
        self.rag = rag
        self.memory = memory

    def apply(self, event: ROS2Event, raw_decision: Decision, policies: list) -> Decision:
        original = raw_decision

        # 1. OUTPUT GUARD: validate action is one of the three allowed values
        action = raw_decision.action.upper()
        if action not in ("ALLOW", "INVESTIGATE", "BLOCK"):
            return self._fallback(event, policies, f"GuardRail: invalid output '{raw_decision.action}'")

        # 2. SEVERITY OVERRIDE GUARD: critical policy violation always BLOCKs
        critical_violated = any(
            p.rule_id in self.CRITICAL_POLICIES
            for p in policies
            if self._is_violated(p, event)
        )
        if critical_violated and action != "BLOCK":
            return Decision("BLOCK", "HALT",
                f"GuardRail override: critical policy violated, escalated from LLM '{action}' to BLOCK",
                1.0)

        # 3. LOW CONFIDENCE GUARD: confidence too low → escalate
        if raw_decision.confidence < self.MIN_CONFIDENCE:
            return Decision("INVESTIGATE", "ALERT",
                f"GuardRail: low confidence ({raw_decision.confidence:.0%}), escalated to INVESTIGATE",
                0.7)

        # 4. DECISION FLIP GUARD: prevent rapid ALLOW↔BLOCK flips for same publisher
        last = self.memory.last_action_for(event.topic, event.publisher)
        if last and last != action:
            if action == "BLOCK" and last == "ALLOW":
                return Decision("INVESTIGATE", "ALERT",
                    f"GuardRail: sudden BLOCK after ALLOW for same publisher — requires investigation",
                    0.8)

        # 5. RECENCY GUARD: if 3+ BLOCKs in last 60s from same publisher, cap to INVESTIGATE
        recent = self.memory.find_similar(event, window_minutes=1)
        recent_blocks = sum(1 for e in recent if e["publisher"] == event.publisher and e["action"] == "BLOCK")
        if recent_blocks >= 3:
            return Decision("INVESTIGATE", "ALERT",
                f"GuardRail: {recent_blocks} recent BLOCKs from {event.publisher} — rate limit applied",
                0.8)

        return raw_decision

    def _is_violated(self, policy: Policy, event: ROS2Event) -> bool:
        if policy.rule_id == "POL001" and event.topic == "/videocorridor" and event.publisher not in ["corridorcamera"]:
            return True
        if policy.rule_id == "POL003" and event.msg_size > 102400:
            return True
        return False

    def _fallback(self, event, policies, reason):
        violations = [p for p in policies if self._is_violated(p, event)]
        if violations:
            rule_ids = ", ".join(p.rule_id for p in violations)
            return Decision("INVESTIGATE", "ALERT",
                f"{reason}. Fallback: violations on {rule_ids}", 0.6)
        return Decision("ALLOW", "__DEFAULT__",
            f"{reason}. Fallback: no violations detected", 0.5)


class LLMReasoner:
    def __init__(self):
        self.ollama_host = OLLAMA_HOST
        self.ollama_model = OLLAMA_MODEL
        self.available = self._check()

    def _check(self):
        try:
            r = requests.get(f"{self.ollama_host}/api/tags", timeout=3)
            return r.status_code == 200
        except:
            return False

    def _build_prompt(self, event, policies, memory, frequency):
        violations = []
        for p in policies:
            if p.rule_id == "POL003" and event.msg_size > 102400:
                violations.append(f"VIOLATION: {p.description} (size {event.msg_size//1024}KB exceeds 100KB limit)")
            if p.rule_id == "POL001" and event.topic == "/videocorridor":
                allowed = ["corridorcamera"]
                if event.publisher not in allowed:
                    violations.append(f"VIOLATION: {p.description} (publisher '{event.publisher}' not allowed)")
            if p.rule_id == "POL005":
                same_topic_publishers = set()
                for m in memory:
                    if m['topic'] == event.topic:
                        same_topic_publishers.add(m.get('action', ''))
                if len(same_topic_publishers) > 1:
                    violations.append(f"VIOLATION: {p.description} ({len(same_topic_publishers)} different publishers on '{event.topic}')")
        hour = int(time.strftime('%H', time.localtime(event.timestamp)))
        if hour < 6 or hour >= 22 and event.msg_size > 102400:
            violations.append(f"VIOLATION: {event.msg_size//1024}KB message at off-hours ({hour}:00)")
        if frequency >= 2:
            recent = [m for m in memory[-3:] if m['topic'] == event.topic and m.get('action') == event.publisher]
            if len(recent) >= 2:
                violations.append(f"VIOLATION: {event.publisher} published on '{event.topic}' {frequency}x in 10 min - possible multi-step pattern")
        if len(memory) >= 2:
            recent_topics = list(dict.fromkeys([m['topic'] for m in memory[-3:]]))
            if len(recent_topics) >= 2 and event.topic in recent_topics and recent_topics[-1] != event.topic:
                violations.append(f"VIOLATION: '{event.topic}' re-accessed after activity on {recent_topics[-1]} - possible data funnel")

        prompt = f"""=== ROS STATE ===
Topic: {event.topic}
Publisher: {event.publisher}
Message Size: {event.msg_size} bytes ({event.msg_size//1024}KB)
Timestamp: {time.strftime('%H:%M', time.localtime(event.timestamp))}

=== VIOLATIONS FOUND ===
"""
        if violations:
            prompt += "\n".join(f"  - {v}" for v in violations)
        else:
            prompt += "  None - all policies satisfied"

        prompt += "\n\n=== ACTIVE POLICIES ==="
        for p in policies:
            prompt += f"\n  RULE: {p.description} (severity: {p.severity})"

        prompt += "\n\n=== RECENT SESSION ==="
        if memory:
            for m in memory[-3:]:
                prompt += f"\n  - {m['topic']}: {m['explanation']}"
        else:
            prompt += "\n  No recent events."
        prompt += f"\n  Frequency on this topic: {frequency}x in 10 min."

        prompt += """
=== DECISION ===
Follow the VIOLATIONS FOUND section above:
- No violations -> ALLOW
- Violations present -> INVESTIGATE
- Unauthorized publisher -> BLOCK

Reply:
ALLOW|INVESTIGATE|BLOCK
One sentence explanation.
"""
        return prompt

    def decide(self, event, policies, memory, frequency):
        if not self.available:
            return Decision("ALLOW", "__DEFAULT__", "Ollama not reachable - allowing by default", 0.0)
        prompt = self._build_prompt(event, policies, memory, frequency)
        try:
            resp = requests.post(f"{self.ollama_host}/api/chat", json={
                "model": self.ollama_model,
                "messages": [
                    {"role": "system", "content": "You are a strict ROS2 safety monitor. Look at the VIOLATIONS section. If there are any violations, you must choose INVESTIGATE or BLOCK. ALLOW only if there are zero violations."},
                    {"role": "user", "content": prompt}
                ],
                "stream": False,
                "options": {"temperature": 0.0, "num_predict": 200}
            }, timeout=30)
            text = resp.json().get("message", {}).get("content", "").strip()
            action = "ALLOW"
            if "BLOCK" in text.upper():
                action = "BLOCK"
            elif "INVESTIGATE" in text.upper():
                action = "INVESTIGATE"
            explanation = text
            for word in ["ALLOW", "INVESTIGATE", "BLOCK"]:
                if word in text.upper():
                    idx = text.upper().index(word) + len(word)
                    explanation = text[idx:].strip().lstrip(".,:; ")
                    if not explanation:
                        explanation = text
                    break
            level_map = {
                "ALLOW": "__DEFAULT__",
                "INVESTIGATE": "ALERT",
                "BLOCK": "HALT"
            }
            return Decision(action, level_map[action], explanation, 0.8)
        except Exception as e:
            return Decision("ALLOW", "__DEFAULT__", f"LLM error: {e}", 0.0)


if _HAS_ROS:

    class AgenticBridgeNode(Node):
        """ROS2 node that subscribes to topics and runs agentic decisions."""

        def __init__(self):
            super().__init__("agentic_bridge")
            self.rag = self._init_rag()
            self.memory = MemoryStore()
            self.llm = LLMReasoner()
            self.guard = GuardRail(self.rag, self.memory)
            self.event_count = 0

            self.get_logger().info(f"Agentic Bridge started")
            self.get_logger().info(f"  Ollama: {self.llm.ollama_host} (available={self.llm.available})")
            self.get_logger().info(f"  Model: {self.llm.ollama_model}")
            self.get_logger().info(f"  RAG: {'Vector (ChromaDB+sbert)' if self.rag.available else 'Keyword (fallback)'}")

            self._agentic_subs = {}
            self._subscribe_to_all()
            self.create_timer(5.0, self._discover_new_topics)

        def _init_rag(self):
            v = VectorRAG()
            if v.available:
                return v
            class Wrapper:
                available = False
                @staticmethod
                def retrieve(*a, **kw): return KeywordRAG.retrieve(*a, **kw)
            return Wrapper()

        def _subscribe_to_all(self):
            """Discover and subscribe to all current topics."""
            tnt = self.get_topic_names_and_types()
            if isinstance(tnt, dict):
                tnt = list(tnt.items())
            for topic_name, types in tnt:
                if topic_name in TOPIC_BLACKLIST:
                    continue
                if topic_name in self._agentic_subs:
                    continue
                msg_type_str = types[0]
                try:
                    msg_type = get_message(msg_type_str)
                    sub = self.create_subscription(
                        msg_type,
                        topic_name,
                        lambda msg, t=topic_name, m=msg_type_str: self._callback(msg, t, m),
                        10
                    )
                    self._agentic_subs[topic_name] = sub
                    self.get_logger().info(f"  Subscribed to {topic_name} ({msg_type_str})")
                except Exception as e:
                    self.get_logger().warn(f"  Cannot subscribe to {topic_name} ({msg_type_str}): {e}")

        def _discover_new_topics(self):
            """Periodically scan and subscribe to new topics."""
            self._subscribe_to_all()

        def _callback(self, msg, topic, msg_type_str):
            """Handle incoming ROS2 messages."""
            self.event_count += 1
            pub_info = self._get_publisher_info(topic)
            pub_name = pub_info or "unknown"
            msg_size = self._estimate_size(msg)
            now = time.time()

            event = ROS2Event(
                event_type="message",
                topic=topic,
                publisher=pub_name,
                msg_type=msg_type_str,
                msg_size=msg_size,
                timestamp=now
            )

            self.get_logger().info(f"\n{'='*50}")
            self.get_logger().info(f"  EVENT #{self.event_count}: {pub_name} -> {topic}")
            self.get_logger().info(f"  Type: {msg_type_str} | Size: {msg_size} bytes")
            self.get_logger().info(f"{'-'*50}")

            self.get_logger().info(f"  [1/4] RAG RETRIEVAL")
            policies = self.rag.retrieve(event)
            for p in policies:
                self.get_logger().info(f"    + {p.rule_id}: {p.description}")

            self.get_logger().info(f"  [2/4] MEMORY CHECK")
            similar = self.memory.find_similar(event)
            freq = self.memory.frequency(event)
            self.get_logger().info(f"    + Similar: {len(similar)} | Freq: {freq}x/10min")

            self.get_logger().info(f"  [3/4] LLM REASONING")
            raw_decision = self.llm.decide(event, policies, similar, freq)
            self.get_logger().info(f"    + Raw: {raw_decision.action} | {raw_decision.explanation[:60]}")

            self.get_logger().info(f"  [3b/4] GUARD RAILS")
            decision = self.guard.apply(event, raw_decision, policies)
            overridden = (decision.action != raw_decision.action)
            if overridden:
                self.get_logger().info(f"    + OVERRIDE: {raw_decision.action} -> {decision.action}")
            else:
                self.get_logger().info(f"    + Passed")
            self.get_logger().info(f"    + Action: {decision.action} ({decision.level})")
            self.get_logger().info(f"    + Reason: {decision.explanation}")

            self.get_logger().info(f"  [4/4] STORING TO MEMORY")
            self.memory.add(event, decision)
            self.get_logger().info(f"    + Memory: {len(self.memory.events)} entries")
            self.get_logger().info(f"{'='*50}")

        def _get_publisher_info(self, topic):
            """Try to get publisher node name for a topic."""
            try:
                pub_info = self.get_publishers_info_by_topic(topic)
                if pub_info:
                    return pub_info[0].node_name
            except:
                pass
            return None

        def _estimate_size(self, msg):
            """Estimate message size from serialized form."""
            try:
                yaml_str = message_to_yaml(msg)
                return len(yaml_str.encode('utf-8'))
            except:
                return 0


    def main(args=None):
        rclpy.init(args=args)
        node = AgenticBridgeNode()
        try:
            rclpy.spin(node)
        except KeyboardInterrupt:
            node.get_logger().info("Shutting down")
        finally:
            node.destroy_node()
            rclpy.shutdown()


if __name__ == "__main__":
    if _HAS_ROS:
        main()
    else:
        print("ROS2 not available — importing this module on Windows is fine,")
        print("but the live bridge must run inside the ROS2 container.")
        print("Use rosbag_replay.py for the offline (vector RAG) demo.")
