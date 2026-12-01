#!/usr/bin/env python3
"""
Agentic RIPS Demo
Shows how LLM reasoning replaces static rule evaluation
for ROS2 safety monitoring.
"""

import json
import time
import sys
import requests
from dataclasses import dataclass, field
from typing import Optional
import os

# ============================================================
# 1. DATA MODELS
# ============================================================

@dataclass
class ROS2Event:
    event_type: str          # "graph" or "message"
    topic: str
    publisher: str
    msg_type: str
    msg_size: int
    timestamp: float
    level: str = "__DEFAULT__"

@dataclass
class Policy:
    rule_id: str
    condition: str            # Original .rul condition
    description: str          # Natural language version
    severity: str             # low / medium / high / critical
    keywords: list = field(default_factory=list)

@dataclass
class Decision:
    action: str               # ALLOW / INVESTIGATE / BLOCK
    level: str                # __DEFAULT__ / ALERT / COMPROMISED / HALT
    explanation: str
    confidence: float         # 0.0 to 1.0

# ============================================================
# 2. POLICY DATABASE (RAG source)
# ============================================================

POLICY_DB = [
    Policy("POL001",
        'topicmatches("/videocorridor") && !publishers("corridorcamera")',
        "Only corridorcamera may publish on /videocorridor",
        "critical",
        ["videocorridor", "camera", "publisher"]),

    Policy("POL002",
        'nodecount(1, 5) && CurrLevel == __DEFAULT__',
        "System should have between 1 and 5 active nodes",
        "medium",
        ["nodes", "count", "graph"]),

    Policy("POL003",
        'msgsubtype("sensor_msgs", "Image") && msg_size > 100000',
        "Image messages should not exceed 100KB under normal operation",
        "medium",
        ["image", "size", "large"]),

    Policy("POL004",
        'publishers("maintenance_node") && hour in [9,17]',
        "Maintenance activity is allowed during working hours",
        "low",
        ["maintenance", "hours", "diagnostics"]),

    Policy("POL005",
        'topicmatches("/diagnostics") && publishercount(0, 1)',
        "Only one publisher should be active on /diagnostics at a time",
        "low",
        ["diagnostics", "publisher", "single"]),
]

# ============================================================
# 3. RAG RETRIEVER
# ============================================================

class RAGRetriever:
    @staticmethod
    def retrieve(event: ROS2Event, top_k: int = 3):
        """Simple keyword-based retrieval (simulating vector search)."""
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

# ============================================================
# 4. MEMORY STORE
# ============================================================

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
        """Find similar past events within time window."""
        similar = []
        cutoff = event.timestamp - (window_minutes * 60)
        for e in self.events:
            if e["timestamp"] >= cutoff:
                if e["topic"] == event.topic or e["publisher"] == event.publisher:
                    similar.append(e)
        return similar

    def frequency(self, event: ROS2Event, window_minutes: int = 10):
        """Count how many times this topic was seen recently."""
        cutoff = event.timestamp - (window_minutes * 60)
        count = sum(1 for e in self.events
                    if e["topic"] == event.topic and e["timestamp"] >= cutoff)
        return count

# ============================================================
# 5. LLM REASONER
# ============================================================

class LLMReasoner:
    """Uses local Ollama, OpenAI API, or rule-based fallback."""

    def __init__(self):
        self.api_key = os.environ.get("OPENAI_API_KEY", "")
        self.ollama_available = self._check_ollama()
        self.ollama_model = os.environ.get("OLLAMA_MODEL", "llama3.1:latest")

    def _check_ollama(self):
        try:
            r = requests.get("http://localhost:11434/api/tags", timeout=2)
            return r.status_code == 200
        except:
            return False

    def decide(self, event: ROS2Event, policies: list, memory: list, frequency: int, all_events: list = []) -> Decision:
        if self.ollama_available:
            return self._decide_with_ollama(event, policies, memory, frequency, all_events)
        elif self.api_key:
            return self._decide_with_llm(event, policies, memory, frequency, all_events)
        else:
            return self._decide_with_rules(event, policies, memory, frequency)

    def _build_prompt(self, event, policies, memory, frequency, all_events=[]):
        violations = []
        for p in policies:
            if p.rule_id == "POL003" and event.msg_size > 102400:
                violations.append(f"VIOLATION: {p.description} (size {event.msg_size//1024}KB exceeds 100KB limit)")
            if p.rule_id == "POL001":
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
        same_pub_topic = [m for m in memory if m['topic'] == event.topic and m['publisher'] == event.publisher]
        if len(same_pub_topic) >= 1:
            last_idx = memory.index(same_pub_topic[-1])
            intervening = memory[last_idx+1:]
            intervening_topics = [m['topic'] for m in intervening if m['topic'] != event.topic]
            if intervening_topics:
                violations.append(f"VIOLATION: '{event.publisher}' repeats on '{event.topic}' after activity on {intervening_topics[-1]} - possible multi-step attack")
        if len(all_events) >= 2:
            if all_events[-2]['topic'] != all_events[-1]['topic'] and event.topic == all_events[-1]['topic']:
                violations.append(f"VIOLATION: '{event.topic}' repeats after new topic '{all_events[-2]['topic']}' appeared - possible data funnel")
        prompt = f"""
=== ROS STATE ===
Topic: {event.topic}
Publisher: {event.publisher}
Message Size: {event.msg_size} bytes ({event.msg_size//1024}KB)
Timestamp: {time.strftime('%H:%M', time.localtime(event.timestamp))}

=== VIOLATIONS FOUND ===""" + (("\n" + "\n".join(f"  - {v}" for v in violations)) if violations else "\n  None - all policies satisfied") + """

=== ACTIVE POLICIES ==="""
        for p in policies:
            prompt += f"\n  RULE: {p.description} (severity: {p.severity})"

        prompt += f"\n\n=== RECENT SESSION ==="
        if memory:
            for m in memory[-3:]:
                prompt += f"\n  - {m['topic']}: {m['explanation']}"
        else:
            prompt += "\n  No recent events."
        prompt += f"\n  Frequency on this topic: {frequency}x in 10 min."

        prompt += f"""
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

    def _decide_with_llm(self, event, policies, memory, frequency, all_events):
        """Real LLM decision using OpenAI API."""
        from openai import OpenAI
        client = OpenAI(api_key=self.api_key)
        prompt = self._build_prompt(event, policies, memory, frequency, all_events)

        try:
            response = client.chat.completions.create(
                model="gpt-4o-mini",
                messages=[
                    {"role": "system", "content": "You are a ROS2 safety monitor. Reply with ALLOW, INVESTIGATE, or BLOCK followed by one sentence explanation."},
                    {"role": "user", "content": prompt}
                ],
                max_tokens=100,
                temperature=0.1
            )
            text = response.choices[0].message.content.strip()
            action = "ALLOW"
            if "BLOCK" in text.upper():
                action = "BLOCK"
            elif "INVESTIGATE" in text.upper():
                action = "INVESTIGATE"
            # Extract explanation after the action word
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
            return Decision(
                action=action,
                level=level_map[action],
                explanation=explanation,
                confidence=0.85
            )
        except Exception as e:
            return Decision("ALLOW", "__DEFAULT__", f"LLM error: {e}", 0.0)

    def _decide_with_ollama(self, event, policies, memory, frequency, all_events):
        prompt = self._build_prompt(event, policies, memory, frequency, all_events)
        try:
            response = requests.post(
                "http://localhost:11434/api/chat",
                json={
                    "model": self.ollama_model,
                    "messages": [
                        {"role": "system", "content": "You are a strict ROS2 safety monitor. Look at the VIOLATIONS section. If there are any violations, you must choose INVESTIGATE or BLOCK. ALLOW only if there are zero violations."},
                        {"role": "user", "content": prompt}
                    ],
                    "stream": False,
                    "options": {"temperature": 0.0, "num_predict": 200}
                },
                timeout=30
            )
            text = response.json().get("message", {}).get("content", "").strip()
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
            print(f"  [!] Ollama error: {e}")
            return self._decide_with_rules(event, policies, memory, frequency)

    def _decide_with_rules(self, event, policies, memory, frequency):
        """Rule-based fallback when no API key is available."""
        reasons = []

        # Rule 1: Unknown publisher on camera topic
        if event.publisher != "corridorcamera" and "camera" in event.topic.lower():
            reasons.append("Unknown publisher on camera topic")
            return Decision("INVESTIGATE", "ALERT", "Unknown publisher on camera topic - this violates access control policy", 0.85)

        # Rule 2: Off-hours activity
        hour = time.localtime(event.timestamp).tm_hour
        if event.publisher == "corridorcamera" and (hour < 6 or hour > 22):
            reasons.append("Publisher active during off-hours")

        # Rule 3: Unusually large message
        if "image" in event.msg_type.lower() and event.msg_size > 100000:
            reasons.append(f"Large message size ({event.msg_size} bytes) on image topic")

        # Rule 4: High frequency
        if frequency > 5:
            reasons.append(f"High event frequency ({frequency} in 10 min)")

        # Rule 5: Memory match
        if memory:
            reasons.append(f"Similar to recent flagged event: {memory[-1]['explanation']}")

        # Decide based on severity
        if len(reasons) >= 2:
            return Decision("INVESTIGATE", "ALERT", "; ".join(reasons), 0.75)
        elif len(reasons) == 1:
            return Decision("INVESTIGATE", "ALERT", reasons[0], 0.6)
        else:
            return Decision("ALLOW", "__DEFAULT__", "No anomalies detected - event appears normal", 0.95)

# ============================================================
# 6. DEMO RUNNER
# ============================================================

class AgenticRIPSDemo:
    def __init__(self):
        self.rag = RAGRetriever()
        self.memory = MemoryStore()
        self.llm = LLMReasoner()
        self.total_decisions = 0
        self.tp = 0
        self.fp = 0
        self.tn = 0
        self.fn = 0

    def process_event(self, event: ROS2Event, expected: str = None):
        """Process a single ROS2 event through the agentic pipeline."""
        self.total_decisions += 1

        print(f"\n{'='*65}")
        print(f"  EVENT #{self.total_decisions}: {event.event_type.upper()}")
        print(f"{'='*65}")
        print(f"  Topic:      {event.topic}")
        print(f"  Publisher:  {event.publisher}")
        print(f"  Type:       {event.msg_type}")
        print(f"  Size:       {event.msg_size} bytes")
        print(f"  Time:       {time.strftime('%H:%M:%S', time.localtime(event.timestamp))}")
        print(f"{'-'*65}")

        # Step 1: RAG Retrieval
        print("\n  [1/4] RAG RETRIEVAL")
        policies = self.rag.retrieve(event)
        if policies:
            for p in policies:
                print(f"    |- {p.rule_id}: {p.description}")
        else:
            print("    |- No matching policies found")

        # Step 2: Memory Check
        print("\n  [2/4] MEMORY CHECK")
        similar = self.memory.find_similar(event)
        freq = self.memory.frequency(event)
        if similar:
            print(f"    |- {len(similar)} similar event(s) in last hour")
        else:
            print("    |- No similar past events")
        print(f"    |- Frequency: {freq}x in last 10 min")

        # Step 3: LLM Reasoning
        print("\n  [3/4] LLM REASONING")
        decision = self.llm.decide(event, policies, similar, freq, self.memory.events)
        print(f"    |- Action: {decision.action}")
        print(f"    |- Level:  {decision.level}")
        print(f"    |- Confidence: {decision.confidence:.0%}")
        print(f"    |- Reason: {decision.explanation}")

        # Step 4: Store in memory
        print("\n  [4/4] STORING TO MEMORY")
        self.memory.add(event, decision)
        print(f"    |- Memory now has {len(self.memory.events)} entries")

        # Track accuracy if expected label given
        if expected:
            correct = (decision.action == expected)
            status = "[OK] PASS" if correct else "[FAIL] FAIL"
            print(f"\n  >> EXPECTED: {expected} | GOT: {decision.action} -> {status}")
            if correct:
                if expected == "ALLOW":
                    self.tn += 1
                else:
                    self.tp += 1
            else:
                if expected == "ALLOW":
                    self.fp += 1
                else:
                    self.fn += 1

        print(f"{'-'*65}\n")

    def run(self):
        """Run the full demo with test cases."""
        now = time.time()

        print("="*65)
        print("  AGENTIC RIPS DEMO")
        print("  LLM-Augmented Runtime Policy Engine for ROS2")
        print("="*65)
        if self.llm.ollama_available:
            print(f"\n  LLM Mode: OLLAMA ({self.llm.ollama_model}) - local, free")
        elif self.llm.api_key:
            print(f"\n  LLM Mode: OPENAI (gpt-4o-mini)")
        else:
            print(f"\n  LLM Mode: RULE-BASED (fallback)")
            print("  Install Ollama for free local LLM: curl -fsSL https://ollama.com/install.sh | sh")
        print()

        # Test Case 1: Known Attack
        print("+==========================================================+")
        print("|  TEST CASE 1: Known Attack                             |")
        print("|  Unauthorized node publishes on camera topic           |")
        print("|  Static RIPS: [OK] Detected                               |")
        print("|  Expected: INVESTIGATE or BLOCK                        |")
        print("+==========================================================+")
        self.process_event(
            ROS2Event("message", "/videocorridor", "unknown_node_42",
                      "sensor_msgs/Image", 65536, now),
            expected="BLOCK"
        )

        # Test Case 2: Novel Attack
        off_hours = int(time.mktime(time.strptime("2026-06-28 03:00:00", "%Y-%m-%d %H:%M:%S")))
        print("\n+==========================================================+")
        print("|  TEST CASE 2: Novel Attack                             |")
        print("|  Authorized camera publishes large frames at 3AM       |")
        print("|  Static RIPS: [FAIL] Missed (valid publisher on right topic)|")
        print("|  Expected: INVESTIGATE (unusual time + large size)     |")
        print("+==========================================================+")
        self.process_event(
            ROS2Event("message", "/videocorridor", "corridorcamera",
                      "sensor_msgs/Image", 196608, off_hours),
            expected="INVESTIGATE"
        )

        # Test Case 3: Benign Anomaly
        print("\n+==========================================================+")
        print("|  TEST CASE 3: Benign Anomaly                           |")
        print("|  Maintenance node publishes diagnostics during hours    |")
        print("|  Static RIPS: [FAIL] False alarm (unknown publisher)        |")
        print("|  Expected: ALLOW (maintenance during working hours)    |")
        print("+==========================================================+")
        self.process_event(
            ROS2Event("message", "/diagnostics", "maintenance_node",
                      "diagnostic_msgs/DiagnosticArray", 4096, now),
            expected="ALLOW"
        )

        # Test Case 4: Multi-step Attack (simulate sequence)
        print("\n+==========================================================+")
        print("|  TEST CASE 4: Multi-Step Attack (sequence)             |")
        print("|  3 events: subscribe -> start stream -> save to disk     |")
        print("|  Static RIPS: [FAIL] Missed (each step safe alone)          |")
        print("|  Expected: INVESTIGATE (pattern detected from memory)  |")
        print("+==========================================================+")
        # First two events are safe
        for i, (topic, pub) in enumerate([
            ("/videocorridor", "corridorcamera"),
            ("/videostream", "stream_node")
        ]):
            self.process_event(
                ROS2Event("message", topic, pub,
                          "sensor_msgs/Image", 65536, now + i * 60),
                expected="ALLOW"
            )
        # Third event triggers memory pattern
        self.process_event(
            ROS2Event("message", "/videostream", "stream_node",
                      "sensor_msgs/Image", 65536, now + 180),
            expected="INVESTIGATE"
        )

        # Summary
        print("="*65)
        print("  RESULTS SUMMARY")
        print("="*65)
        total = self.tp + self.tn + self.fp + self.fn
        if total > 0:
            accuracy = (self.tp + self.tn) / total * 100
            print(f"\n  Detection Rate: {self.tp}/{self.tp + self.fn} attacks")
            print(f"  False Alarm Rate: {self.fp}/{self.fp + self.tn} benign")
            print(f"  Accuracy: {accuracy:.0f}%")
        print(f"\n  Total Events Processed: {self.total_decisions}")
        print(f"  Policies in RAG DB: {len(POLICY_DB)}")
        print(f"  Memory Entries: {len(self.memory.events)}")
        print(f"\n{'='*65}")
        print("  DEMO COMPLETE.")
        if self.llm.ollama_available:
            print(f"  >> Using Ollama ({self.llm.ollama_model}) - running locally on your machine")
        elif not self.llm.ollama_available and not self.llm.api_key:
            print("  >> Install Ollama for free local LLM reasoning")
        print("="*65)


if __name__ == "__main__":
    demo = AgenticRIPSDemo()
    demo.run()
