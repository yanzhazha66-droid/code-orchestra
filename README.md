# CodeOrchestra 🎻

> Multi-Agent AI Code Analysis Platform — 4 specialized agents + meta-synthesizer working in parallel via real-time event streaming.

![Version](https://img.shields.io/badge/version-1.0.0-blue)
![Python](https://img.shields.io/badge/python-3.10%2B-brightgreen)
![Framework](https://img.shields.io/badge/framework-FastAPI+-black)

---

## Architecture

```
                    ┌─────────────────────────┐
                    │   User Submits Code     │
                    └──────────┬──────────────┘
                               │
                    ┌──────────▼──────────────┐
                    │     Orchestrator        │
                    │  (Async Task Scheduler) │
                    └──────────┬──────────────┘
                               │
          ┌────────────────────┼────────────────────┐
          ▼                    ▼                    ▼
┌─────────────────┐  ┌─────────────────┐  ┌─────────────────┐
│ 🛡️ Security     │  │ ⚡ Performance   │  │ 📋 Quality      │
│ Sentinel        │  │ Optimizer       │  │ Guardian        │
│ (OWASP Scanner) │  │ (Bottleneck     │  │ (PEP 8 & Best   │
│                 │  │  Detection)     │  │  Practices)     │
└────────┬────────┘  └────────┬────────┘  └────────┬────────┘
         │                    │                     │
         └────────────────────┼────────────────────┘
                              │
                    ┌─────────▼──────────┐
                    │ 🏗️ Architecture    │
                    │ Analyst            │
                    │ (Design Patterns)  │
                    └─────────┬──────────┘
                              │
                    ┌─────────▼──────────┐
                    │ 🧠 Synthesizer     │
                    │ (Meta-Agent)       │
                    │ Aggregates →       │
                    │ Prioritizes →      │
                    │ Reports            │
                    └─────────┬──────────┘
                              │
                    ┌─────────▼──────────┐
                    │  Beautiful         │
                    │  Dashboard         │
                    │  (Real-time SSE)   │
                    └────────────────────┘
```

### Agent Pipeline

| Agent | Role | Analysis Type | Techniques |
|-------|------|---------------|------------|
| 🛡️ Security Sentinel | Security | OWASP Top 10, injection, secret leak | Pattern matching, taint analysis |
| ⚡ Performance Optimizer | Performance | O(n²) patterns, bottlenecks | Complexity analysis, memory profiling |
| 📋 Quality Guardian | Code Quality | PEP 8, conventions, maintainability | Style checks, metric computation |
| 🏗️ Architecture Analyst | Architecture | Design patterns, coupling, structure | Dependency graph, cohesion metrics |
| 🧠 Synthesizer | Meta-Agent | Aggregation, prioritization | Multi-source fusion, risk scoring |

### Key Features

- **🤖 True Multi-Agent Architecture** — 4 specialized agents analyze code in parallel via `asyncio`
- **⚡ Real-time Streaming** — Server-Sent Events push agent thoughts/findings to the dashboard live
- **🧠 Long-chain Reasoning** — Each agent follows: `init → think → analyze → find → report`; Synthesizer performs cross-agent fusion
- **📊 Token Analytics** — Tracks estimated token consumption per agent, per analysis
- **🎨 Beautiful Dashboard** — Dark theme with real-time agent status cards, live thought streaming, metrics visualization
- **🔌 Extensible** — Add new agents by subclassing `BaseAgent` and implementing `_run_analysis()`

---

## Quick Start

```bash
# Clone & install
git clone https://github.com/YOUR_USERNAME/code-orchestra.git
cd code-orchestra
pip install -r requirements.txt

# Run
uvicorn main:app --reload --port 8000

# Open http://localhost:8000
```

---

## Demo

1. Open the dashboard at `http://localhost:8000`
2. Click a sample code (e.g., "E-Commerce API" which has intentional vulnerabilities)
3. Click **Run Multi-Agent Analysis**
4. Watch all 4 agents analyze in real-time via SSE streaming
5. View the Synthesizer's final report with prioritized recommendations

### Sample Analysis Flow (Long-chain Reasoning)

```
1. User submits e-commerce API code
2. Orchestrator spawns 4 agents in parallel
3. Security Sentinel detects:
   → eval() → [CRITICAL] RCE vulnerability
   → pickle.load() → [HIGH] Unsafe deserialization
   → SQL f-string → [CRITICAL] SQL injection
   → Hardcoded API key → [WARNING] Secret leak
4. Performance Optimizer detects:
   → range(len()) → [WARNING] Inefficient loop
   → Large file → [INFO] Consider splitting
5. Quality Guardian detects:
   → Class 'product' → [WARNING] Should be PascalCase
   → Bare except → [WARNING] Catching too broadly
   → pass statement → [INFO] Unimplemented block
6. Architecture Analyst detects:
   → Missing docstring → [INFO]
   → 12+ functions → [SUGGESTION] Consider modularization
7. Synthesizer fuses all findings:
   → Aggregates by severity
   → Calculates Code Health Index
   → Generates prioritized action plan
   → Reports total token consumption
```

---

## Technical Highlights

- **Concurrency**: `asyncio.Queue` + `asyncio.gather()` for parallel agent execution
- **Streaming**: FastAPI `StreamingResponse` with SSE protocol
- **Modularity**: Clean OOP with `BaseAgent` abstract class
- **Token Tracking**: Per-agent token estimation with aggregated reporting
- **Security**: All user input is HTML-escaped before rendering; no code execution on server

---

## Project Structure

```
code-orchestra/
├── main.py              # FastAPI app — routes & SSE streaming
├── agents.py            # Multi-agent system — 5 agents + orchestrator
├── static/style.css     # Dashboard styling (dark theme)
├── templates/index.html # Main dashboard UI
├── examples/            # Sample code for demo
├── requirements.txt
└── README.md
```

---

## License

MIT
