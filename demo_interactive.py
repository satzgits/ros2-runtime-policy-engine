import sys, os, time, json, requests
from dataclasses import dataclass, field

os.environ["OPENAI_API_KEY"] = ""

@dataclass
class ROS2Event:
    event_type: str; topic: str; publisher: str
    msg_type: str; msg_size: int; timestamp: float
    level: str = "__DEFAULT__"

@dataclass
class Policy:
    rule_id: str; condition: str; description: str
    severity: str; keywords: list = field(default_factory=list)

@dataclass
class Decision:
    action: str; level: str; explanation: str; confidence: float

POLICY_DB = [
    Policy("POL001","Only corridorcamera may publish","Only corridorcamera may publish on /videocorridor","critical",["videocorridor","camera","publisher"]),
    Policy("POL003","Image size <= 100KB","Image messages should not exceed 100KB under normal operation","medium",["image","size","large"]),
    Policy("POL004","Maintenance during hours","Maintenance activity is allowed during working hours","low",["maintenance","hours","diagnostics"]),
    Policy("POL005","One publisher on /diagnostics","Only one publisher should be active on /diagnostics at a time","low",["diagnostics","publisher","single"]),
]

class RAGRetriever:
    @staticmethod
    def retrieve(event, top_k=3):
        query = f"{event.topic} {event.publisher} {event.msg_type}".lower()
        qw = set(query.replace("/"," ").split())
        scored = []
        for p in POLICY_DB:
            kw = set(p.keywords)
            if not kw: continue
            score = len(qw & kw) / max(len(kw),1)
            if score > 0: scored.append((score,p))
        scored.sort(key=lambda x:-x[0])
        return [p for _,p in scored[:top_k]]

class MemoryStore:
    def __init__(self): self.events = []
    def add(self, event, decision):
        self.events.append({"topic":event.topic,"publisher":event.publisher,"action":decision.action,"explanation":decision.explanation,"timestamp":event.timestamp})
    def find_similar(self, event, window=60):
        cutoff = event.timestamp - window*60
        return [e for e in self.events if e["timestamp"]>=cutoff and (e["topic"]==event.topic or e["publisher"]==event.publisher)]
    def frequency(self, event, window=10):
        cutoff = event.timestamp - window*60
        return sum(1 for e in self.events if e["topic"]==event.topic and e["timestamp"]>=cutoff)

class LLMReasoner:
    def __init__(self):
        self.ollama_available = self._check_ollama()
        self.ollama_model = os.environ.get("OLLAMA_MODEL","llama3.1:latest")
    def _check_ollama(self):
        try: return requests.get("http://localhost:11434/api/tags",timeout=2).status_code==200
        except: return False
    def _build_prompt(self, event, policies, memory, frequency, all_events=None):
        if all_events is None: all_events = []
        violations = []
        for p in policies:
            if p.rule_id=="POL003" and event.msg_size>102400:
                violations.append(f"VIOLATION: {p.description} (size {event.msg_size//1024}KB exceeds 100KB limit)")
            if p.rule_id=="POL001":
                if event.publisher not in ["corridorcamera"]:
                    violations.append(f"VIOLATION: {p.description} (publisher '{event.publisher}' not allowed)")
            if p.rule_id=="POL005":
                pubs = set(m['action'] for m in memory if m['topic']==event.topic)
                if len(pubs)>1: violations.append(f"VIOLATION: {p.description} ({len(pubs)} publishers on '{event.topic}')")
        hour = int(time.strftime('%H',time.localtime(event.timestamp)))
        if hour<6 or hour>=22 and event.msg_size>102400:
            violations.append(f"VIOLATION: {event.msg_size//1024}KB at off-hours ({hour}:00)")
        if frequency>=2:
            same = [m for m in memory[-3:] if m['topic']==event.topic and m.get('action')==event.publisher]
            if len(same)>=2: violations.append(f"VIOLATION: '{event.publisher}' on '{event.topic}' {frequency}x/10min - possible multi-step")
        if len(memory)>=2:
            if memory[-2]['topic']!=memory[-1]['topic'] and event.topic==memory[-1]['topic']:
                violations.append(f"VIOLATION: '{event.topic}' repeats after new '{memory[-2]['topic']}' - possible data funnel")
        if len(all_events) >= 2:
            if all_events[-2]['topic'] != all_events[-1]['topic'] and event.topic == all_events[-1]['topic']:
                violations.append(f"VIOLATION: '{event.topic}' repeats after new topic '{all_events[-2]['topic']}' appeared - possible data funnel")
        prompt = f"""
=== ROS STATE ===
Topic: {event.topic}
Publisher: {event.publisher}
Message Size: {event.msg_size} bytes ({event.msg_size//1024}KB)
Timestamp: {time.strftime('%H:%M',time.localtime(event.timestamp))}

=== VIOLATIONS FOUND ===
"""
        if violations: prompt += "\n".join(f"  - {v}" for v in violations)
        else: prompt += "  None - all policies satisfied"

        prompt += "\n\n=== ACTIVE POLICIES ==="
        for p in policies: prompt += f"\n  RULE: {p.description} (severity: {p.severity})"

        prompt += "\n\n=== RECENT SESSION ==="
        if memory:
            for m in memory[-3:]: prompt += f"\n  - {m['topic']}: {m['explanation']}"
        else: prompt += "\n  No recent events."
        prompt += f"\n  Frequency on this topic: {frequency}x in 10 min."

        prompt += "\n\n=== DECISION ===\n"
        prompt += "Follow VIOLATIONS section: no violations -> ALLOW, violations -> INVESTIGATE, unauthorized publisher -> BLOCK\n"
        prompt += "Reply:\nALLOW|INVESTIGATE|BLOCK\nOne sentence explanation.\n"
        return prompt

    def decide(self, event, policies, memory, frequency, all_events=None):
        if not self.ollama_available:
            return Decision("ALLOW","__DEFAULT__","Ollama not running - no decision possible",0.0)
        if all_events is None: all_events = []
        prompt = self._build_prompt(event, policies, memory, frequency, all_events)
        print("\n--- SENDING TO OLLAMA ---")
        try:
            resp = requests.post("http://localhost:11434/api/chat", json={
                "model": self.ollama_model,
                "messages": [
                    {"role":"system","content":"You are a strict ROS2 safety monitor. Look at VIOLATIONS section. If violations exist, choose INVESTIGATE or BLOCK. ALLOW only if zero violations."},
                    {"role":"user","content":prompt}
                ],
                "stream":False,
                "options":{"temperature":0.0,"num_predict":200}
            }, timeout=30)
            text = resp.json().get("message",{}).get("content","").strip()
            action = "ALLOW"
            if "BLOCK" in text.upper(): action = "BLOCK"
            elif "INVESTIGATE" in text.upper(): action = "INVESTIGATE"
            explanation = text
            for word in ["ALLOW","INVESTIGATE","BLOCK"]:
                if word in text.upper():
                    idx = text.upper().index(word)+len(word)
                    explanation = text[idx:].strip().lstrip(".,:; ")
                    if not explanation: explanation = text
                    break
            return Decision(action, {"ALLOW":"__DEFAULT__","INVESTIGATE":"ALERT","BLOCK":"HALT"}[action], explanation, 0.8)
        except Exception as e:
            return Decision("ALLOW","__DEFAULT__",f"Ollama error: {e}",0.0)

SCENARIOS = {
    "1": ("Known Attack", "unknown_node_42", "/videocorridor", "sensor_msgs/Image", 65536, "13:42"),
    "2": ("Novel Attack (3AM + 192KB)", "corridorcamera", "/videocorridor", "sensor_msgs/Image", 196608, "03:00"),
    "3": ("Benign (maintenance hours)", "maintenance_node", "/diagnostics", "diagnostic_msgs/DiagnosticArray", 4096, "14:00"),
    "4": ("Multi-step start (camera)", "corridorcamera", "/videocorridor", "sensor_msgs/Image", 65536, "14:00"),
    "5": ("Multi-step mid (stream)", "stream_node", "/videostream", "sensor_msgs/Image", 65536, "14:01"),
    "6": ("Multi-step repeat (stream)", "stream_node", "/videostream", "sensor_msgs/Image", 65536, "14:03"),
}

def parse_time(ts):
    parts = ts.split(":")
    h,m = int(parts[0]), int(parts[1])
    now = time.time()
    today = time.localtime(now)
    return time.mktime((today.tm_year,today.tm_mon,today.tm_mday,h,m,0,today.tm_wday,today.tm_yday,today.tm_isdst))

def main():
    rag = RAGRetriever()
    memory = MemoryStore()
    llm = LLMReasoner()

    if not llm.ollama_available:
        print("ERROR: Ollama not running. Start it with: ollama serve")
        return

    print("="*60)
    print("  AGENTIC RIPS - INTERACTIVE DEMO")
    print("  LLM-Augmented ROS2 Safety Monitor")
    print(f"  Model: {llm.ollama_model}")
    print("="*60)

    while True:
        print("\n" + "-"*60)
        print("OPTIONS:")
        print("  [1-6]  Load test scenario")
        print("  [c]    Custom event")
        print("  [m]    Show memory")
        print("  [p]    Show policies")
        print("  [q]    Quit")
        choice = input("> ").strip().lower()

        if choice == "q": break

        if choice == "p":
            print("\nPOLICIES:")
            for p in POLICY_DB:
                print(f"  {p.rule_id}: {p.description} [{p.severity}]")
            continue

        if choice == "m":
            print(f"\nMEMORY ({len(memory.events)} events):")
            for e in memory.events[-5:]:
                print(f"  {e['topic']} <- {e['publisher']} -> {e['action']}: {e['explanation'][:60]}")
            continue

        if choice == "c":
            topic = input("  Topic (e.g. /videocorridor): ").strip()
            pub = input("  Publisher: ").strip()
            msg_type = input("  Msg type (e.g. sensor_msgs/Image): ").strip() or "sensor_msgs/Image"
            size_str = input("  Size in bytes: ").strip()
            size = int(size_str) if size_str.isdigit() else 65536
            time_str = input("  Time (HH:MM, e.g. 03:00): ").strip() or time.strftime("%H:%M")
            ts = parse_time(time_str)
            event = ROS2Event("message", topic, pub, msg_type, size, ts)
        elif choice in SCENARIOS:
            name, pub, topic, mtype, size, ts_str = SCENARIOS[choice]
            print(f"\n  Loading: {name}")
            ts = parse_time(ts_str)
            event = ROS2Event("message", topic, pub, mtype, size, ts)
        else:
            print("  Unknown option")
            continue

        print(f"\n{'='*60}")
        print(f"  EVENT: {event.publisher} -> {event.topic}  ({event.msg_size//1024}KB)")
        print(f"{'='*60}")

        print("\n[1/4] RAG RETRIEVAL")
        policies = rag.retrieve(event)
        for p in policies:
            print(f"  + {p.rule_id}: {p.description}")

        print("\n[2/4] MEMORY CHECK")
        similar = memory.find_similar(event)
        freq = memory.frequency(event)
        if similar: print(f"  + {len(similar)} similar events in last hour")
        else: print(f"  + No similar past events")
        print(f"  + Frequency: {freq}x in last 10 min")

        print("\n[3/4] LLM REASONING")
        decision = llm.decide(event, policies, similar, freq, memory.events)
        print(f"  + Action: {decision.action}")
        print(f"  + Level:  {decision.level}")
        print(f"  + Confidence: {decision.confidence:.0%}")
        print(f"  + Reason: {decision.explanation}")

        print("\n[4/4] STORING TO MEMORY")
        memory.add(event, decision)
        print(f"  + Memory now has {len(memory.events)} entries")
        print(f"{'='*60}")

if __name__ == "__main__":
    main()
