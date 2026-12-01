# ROS 2 Runtime Policy Engine

An **LLM agent that makes runtime security decisions** on live robot middleware traffic.

Every ROS 2 event (a new publisher, a topic message, a size anomaly) is turned into a
decision — `ALLOW` / `INVESTIGATE` / `BLOCK` — by a pipeline that retrieves the governing
policy, consults what it has already seen, asks a local LLM to reason, and then runs the
model's answer through five deterministic guard rails before anything is acted on.

The design question it answers: **how do you put a probabilistic model in a safety path
without letting it do something stupid?**

---

## Architecture

```mermaid
flowchart LR
    EV["ROS 2 Event<br/>topic · publisher · msg_type · size"]

    subgraph CTX["Context assembly"]
        RAG["VectorRAG<br/>ChromaDB · MiniLM 384-d<br/>HNSW cosine · top-3"]
        KW["KeywordRAG<br/>(fallback)"]
        MEM["MemoryStore<br/>similar · frequency · last_action"]
    end

    LLM["LLMReasoner<br/>Llama 3.1 via Ollama<br/>temperature 0.0"]
    GR["GuardRail<br/>5 deterministic validators"]
    OUT["Decision<br/>action · level · explanation · confidence"]

    EV --> RAG
    EV --> MEM
    RAG -.->|"index unavailable"| KW
    RAG --> LLM
    KW --> LLM
    MEM --> LLM
    LLM -->|"raw decision"| GR
    GR --> OUT
    OUT -->|"written back"| MEM
```

### The pipeline, stage by stage

| Stage | Class | What it does |
|---|---|---|
| **1. Retrieve** | `VectorRAG` | Embeds the event, pulls the top-3 most relevant security policies out of ChromaDB (384-dim MiniLM embeddings, HNSW cosine index). Falls back to `KeywordRAG` if the vector index is unavailable, so the pipeline never hard-fails on a missing dependency. |
| **2. Remember** | `MemoryStore` | Answers three questions about history: *have I seen something like this?* (`find_similar`), *how often, lately?* (`frequency`), *what did I decide last time for this publisher?* (`last_action_for`). This is what lets a slow multi-step attack look different from one odd message. |
| **3. Reason** | `LLMReasoner` | Builds a prompt containing the event, the retrieved policies and the memory summary; asks Llama 3.1 (local, via Ollama, `temperature=0.0`) for a structured decision with a confidence score. Degrades to a deterministic rule path if no model is reachable. |
| **4. Constrain** | `GuardRail` | The model's answer is a *proposal*, not the outcome. Five guards can override it. |
| **5. Record** | `MemoryStore` | The final decision is written back, so it becomes context for the next event. |

---

## The five guard rails

These are the point of the project. The LLM is never trusted directly.

| # | Guard | Rule |
|---|---|---|
| 1 | **Output validation** | The action must be exactly `ALLOW`, `INVESTIGATE` or `BLOCK`. Anything else → discard the model's answer and take the deterministic fallback. |
| 2 | **Severity override** | If a critical policy is violated, the decision is forced to `BLOCK` — even if the model said `ALLOW`. Policy beats model. |
| 3 | **Low confidence** | Confidence below `0.5` → escalate to `INVESTIGATE` rather than acting on a guess. |
| 4 | **Decision flip** | A sudden `BLOCK` right after an `ALLOW` for the same publisher is downgraded to `INVESTIGATE`. Stops the engine oscillating on a borderline publisher. |
| 5 | **Recency / rate limit** | 3+ `BLOCK`s from one publisher inside 60 s caps further decisions at `INVESTIGATE`, so one noisy node can't trigger an escalation storm. |

**Fail-closed:** when a guard rejects the model's output, `_fallback()` re-checks the
retrieved policies directly. Violations present → `INVESTIGATE`. None → `ALLOW` at reduced
confidence. There is no code path where a malformed LLM response becomes a silent `ALLOW`
on a violating event.

---

## Results

Measured on a ROS 2 camera/corridor scenario set:

| Metric | Value |
|---|---|
| Policy retrieval latency | **7.8 ms** (top-3, warm index) |
| Full pipeline latency | **~3.9 s** end to end (dominated by local LLM inference) |
| Live scenarios | **4** |
| Adversarial scenarios | **4** (incl. persistent / multi-step) |
| Recorded-traffic replay | **1,172 events** via `rosbag_replay.py` |
| Deployment | 3-container Docker Compose |

> Scenario counts are small and stated as raw counts on purpose — these are
> hand-constructed cases, not a statistical benchmark. The replay harness is the closest
> thing here to a realistic workload.

---

## Running it

### Demo mode — no ROS 2, no GPU

```bash
pip install -r requirements.txt
python demo_agentic_rips.py        # scripted scenario walkthrough
python demo_interactive.py         # type your own events
```

With Ollama running locally you get real LLM reasoning:

```bash
ollama pull llama3.1
export OLLAMA_HOST=http://localhost:11434
export OLLAMA_MODEL=llama3.1:latest
python demo_agentic_rips.py
```

Without Ollama it falls back to the deterministic rule path, so the demo always runs.

### Live mode — against a real ROS 2 graph

```bash
python ros2_agentic_bridge.py
```

Requires `rclpy` from your ROS 2 distro (apt / ros2, **not** pip). The bridge subscribes to
every topic except `/rosout` and `/parameter_events` and runs each event through the pipeline.

### Replay mode — recorded traffic

```bash
python rosbag_replay.py <path-to-bag>
```

Bag files aren't committed (see `.gitignore`); record your own with `ros2 bag record -a`.

### Adversarial tests

```bash
python tests/test_adversarial.py
python tests/test_attack_persistent.py
```

---

## Configuration

Everything is environment-driven. **No keys are committed anywhere.**

| Variable | Default | Purpose |
|---|---|---|
| `OLLAMA_HOST` | `http://host.docker.internal:11434` | Ollama endpoint (the default assumes the bridge is containerised and Ollama is on the host) |
| `OLLAMA_MODEL` | `llama3.1:latest` | Model tag |
| `OPENAI_API_KEY` | unset | Optional hosted-LLM backend instead of Ollama |

---

## Layout

```
ros2_agentic_bridge.py    Live ROS 2 bridge — VectorRAG, MemoryStore, LLMReasoner, GuardRail
demo_agentic_rips.py      Standalone scripted demo (no ROS 2 required)
demo_interactive.py       Interactive event entry
rosbag_replay.py          Replay recorded traffic through the pipeline
policies/                 Security policy rules
benchmark/                ROS-specific benchmark cases
tests/                    Adversarial and attack-pattern tests
docs/                     Sample run output
```

---

## Credits and scope

- Built as an AI reasoning layer **on top of** [DMARCE RIPS](https://github.com/DMARCE-PROJECT/rips)
  and [ripspy](https://github.com/DMARCE-PROJECT/ripspy). Those upstream projects are **not**
  vendored here — install them separately. The code in this repository is the agentic
  extension only.
- Joint work with a collaborator. The accompanying write-up is unpublished and is not
  included in this repository.

## License

No license granted. All rights reserved — published for review purposes.
