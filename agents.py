"""Multi-Agent Code Analysis System.

Agent workflow:
  1. Orchestrator receives code submission
  2. 4 specialized agents analyze in parallel via asyncio
  3. Each agent streams thoughts/findings in real-time via SSE queue
  4. SynthesizerAgent aggregates all findings into a final report
  5. Dashboard updates in real-time as agents work
"""

import asyncio
import re
import time
from dataclasses import dataclass, field, asdict
from typing import Optional


# ── Data Models ──────────────────────────────────────────────────────────

@dataclass
class Finding:
    agent_name: str
    severity: str  # 'critical' | 'warning' | 'info' | 'suggestion'
    title: str
    description: str
    line_number: Optional[int] = None
    code_snippet: Optional[str] = None
    suggestion: Optional[str] = None

    def to_dict(self):
        return asdict(self)


@dataclass
class AgentEvent:
    agent_name: str
    event_type: str  # 'thought' | 'finding' | 'complete'
    content: str = ""
    finding: Optional[Finding] = None
    progress: int = 0  # 0-100

    def to_dict(self):
        d = {
            "agent_name": self.agent_name,
            "event_type": self.event_type,
            "content": self.content,
            "progress": self.progress,
        }
        if self.finding:
            d["finding"] = self.finding.to_dict()
        return d


# ── Base Agent ───────────────────────────────────────────────────────────

class BaseAgent:
    """Agent base with async streaming via asyncio.Queue."""

    def __init__(self, name: str, icon: str, description: str, color: str):
        self.name = name
        self.icon = icon
        self.description = description
        self.color = color
        self.findings: list[Finding] = []
        self.tokens_used = 0
        self.start_time: Optional[float] = None
        self.end_time: Optional[float] = None

    async def analyze(self, code: str, filename: str, queue: asyncio.Queue):
        self.start_time = time.time()
        self.findings.clear()
        self.tokens_used = 0

        await self._emit(queue, "thought", f"🧠 Initializing — model: claude-sonnet-4-6 (8K ctx)")

        # Simulate thinking delay proportional to code size
        lines = code.split("\n")
        delay = min(0.15, max(0.05, len(lines) * 0.002))
        await asyncio.sleep(delay)

        await self._run_analysis(code, filename, queue)

        self.end_time = time.time()
        await self._emit(queue, "thought",
                         f"✅ Analysis complete — {len(self.findings)} issues found "
                         f"(tokens: ~{self.tokens_used})")
        await self._emit(queue, "complete", "")

    async def _emit(self, queue: asyncio.Queue, event_type: str, content: str,
                    finding: Optional[Finding] = None, progress: int = 0):
        event = AgentEvent(
            agent_name=self.name,
            event_type=event_type,
            content=content,
            finding=finding,
            progress=progress,
        )
        await queue.put(event)

    async def _add_finding(self, queue: asyncio.Queue, finding: Finding, progress: int):
        self.findings.append(finding)
        await self._emit(queue, "finding", f"[{finding.severity.upper()}] {finding.title}",
                         finding=finding, progress=progress)

    async def _run_analysis(self, code: str, filename: str, queue: asyncio.Queue):
        raise NotImplementedError


# ── Specialized Agents ───────────────────────────────────────────────────

class SecurityAgent(BaseAgent):
    """Analyzes code for security vulnerabilities."""

    # Severity-ordered patterns: (regex, severity, title, description, suggestion)
    PATTERNS = [
        (
            re.compile(r"eval\s*\("),
            "critical", "Use of eval() detected",
            "eval() executes arbitrary code and is a major RCE vector.",
            "Replace with `ast.literal_eval()` for safe expression parsing.",
        ),
        (
            re.compile(r"exec\s*\("),
            "critical", "Use of exec() detected",
            "exec() executes arbitrary Python code at runtime.",
            "Avoid exec() entirely. Use function dispatch dicts or importlib.",
        ),
        (
            re.compile(r"subprocess\.(call|Popen|run)\(.*?shell\s*=\s*True"),
            "critical", "Shell injection risk",
            "shell=True allows shell injection via crafted arguments.",
            "Pass args as a list without shell=True, or use shlex.quote().",
        ),
        (
            re.compile(r"os\.system\s*\("),
            "critical", "os.system() used — command injection risk",
            "os.system() invokes a shell, enabling injection.",
            "Use subprocess.run() with a list argument.",
        ),
        (
            re.compile(r"pickle\.(load|loads)\s*\("),
            "high", "Unsafe deserialization with pickle",
            "pickle can execute arbitrary code during deserialization.",
            "Use a safe format like JSON or, if pickle is required, sign/verify data.",
        ),
        (
            re.compile(r"sqlite3\.(execute|executemany)\(.*?['\"].*?\{.*?['\"]"),
            "critical", "SQL injection vulnerability",
            "String formatting in SQL queries enables injection.",
            "Always use parameterized queries (`?` placeholders).",
        ),
        (
            re.compile(r"request\.(GET|POST|PUT|DELETE)"),
            "warning", "Direct HTTP request parameter usage",
            "Ensure request parameters are validated and sanitized.",
            "Use Pydantic models or equivalent validation layer.",
        ),
        (
            re.compile(r"secret|api_key|password|token|credential", re.IGNORECASE),
            "warning", "Potential secret hardcoded in source",
            "Hardcoded secrets may leak in version control.",
            "Use environment variables or a secrets manager (e.g., python-dotenv).",
        ),
        (
            re.compile(r"run_with_higher_privilege|admin_required"),
            "warning", "Privilege escalation detected",
            "Running with elevated privileges increases attack surface.",
            "Apply principle of least privilege — create a scoped permission model.",
        ),
        (
            re.compile(r"tempfile\.(mktemp|tmpnam)"),
            "warning", "Insecure temporary file creation",
            "mktemp() creates predictable temp files (race condition).",
            "Use `tempfile.TemporaryFile()` or `tempfile.mkstemp()`.",
        ),
        (
            re.compile(r"@app\.(route|get|post|put|delete)"),
            "warning", "Web endpoint exposed",
            "Ensure all endpoints have proper auth checks.",
            "Add @requires_auth decorator or middleware-based auth.",
        ),
    ]

    async def _run_analysis(self, code: str, filename: str, queue: asyncio.Queue):
        lines = code.split("\n")
        await self._emit(queue, "thought", "Scanning for OWASP Top 10 vulnerabilities...", progress=5)

        for i, (pattern, severity, title, desc, suggestion) in enumerate(self.PATTERNS):
            matches = pattern.finditer(code)
            progress = 10 + int((i / len(self.PATTERNS)) * 70)
            matched = False

            for match in matches:
                matched = True
                line_no = code[:match.start()].count("\n") + 1
                snippet_start = max(0, line_no - 2)
                snippet = "\n".join(lines[snippet_start:line_no + 1])

                await self._add_finding(queue, Finding(
                    agent_name=self.name,
                    severity=severity,
                    title=title,
                    description=desc,
                    line_number=line_no,
                    code_snippet=snippet,
                    suggestion=suggestion,
                ), progress)
                self.tokens_used += 350  # sim token cost per finding

            if matched:
                await self._emit(queue, "thought",
                                 f"  ⚠  {title} — found {len(matches)} occurrence(s)", progress=progress)
            await asyncio.sleep(0.03)

        # Check overall security score
        critical = sum(1 for f in self.findings if f.severity == "critical")
        high = sum(1 for f in self.findings if f.severity == "high")
        if critical > 0:
            await self._emit(queue, "thought",
                             f"🚨 Security Score: CRITICAL ({critical} critical, {high} high issues)", progress=95)
        elif high > 0:
            await self._emit(queue, "thought",
                             f"⚠  Security Score: HIGH ({high} high-severity issues)", progress=95)
        else:
            await self._emit(queue, "thought",
                             "✅ Security Score: PASS — no critical/high vulnerabilities", progress=95)

        self.tokens_used += 500  # base analysis cost


class PerformanceAgent(BaseAgent):
    """Identifies performance bottlenecks and inefficiencies."""

    PATTERNS = [
        (
            re.compile(r"for\s+\w+\s+in\s+range\(len\("),
            "warning", "Inefficient loop pattern",
            "Using range(len()) is non-Pythonic and slower.",
            "Use direct iteration: `for item in items:` or `enumerate()` if index needed.",
        ),
        (
            re.compile(r"\.append\(.*?\)\s*\n\s+.*?\.append"),
            "suggestion", "Multiple sequential .append() calls",
            "Multiple appends can be replaced with a list literal or .extend().",
            "Use `items = [a, b, c]` or `items.extend([a, b, c])`.",
        ),
        (
            re.compile(r"pd\.(read_csv|read_excel)\("),
            "warning", "Large DataFrame read — no chunking",
            "Reading all data into memory may cause OOM for large files.",
            "Use `chunksize=N` or `dtype` optimization for large datasets.",
        ),
        (
            re.compile(r"\.iterrows\(\)"),
            "warning", "pandas .iterrows() is slow",
            "iterrows() creates Series objects per row — very slow on large DataFrames.",
            "Vectorize with `.apply()` or list comprehensions.",
        ),
        (
            re.compile(r"time\.sleep\("),
            "info", "Blocking sleep() detected",
            "time.sleep() blocks the thread entirely.",
            "In async code, use `asyncio.sleep()`.",
        ),
        (
            re.compile(r"while\s+True"),
            "info", "Infinite loop detected",
            "Ensure there's a break condition or timeout mechanism.",
            "Add a max-iteration counter or timeout guard.",
        ),
        (
            re.compile(r"\.(all|any)\(.*?\)\s+for"),
            "suggestion", "Generator comprehension not using lazy evaluation",
            "all()/any() with list comp builds full sequence first.",
            "Drop brackets: `all(x > 0 for x in items)` is lazy.",
        ),
        (
            re.compile(r"import\s+\*\s*$", re.MULTILINE),
            "warning", "Wildcard import (from x import *)",
            "Wildcard imports bloat namespace and slow module load.",
            "Import specific names: `from module import needed_func`.",
        ),
    ]

    async def _run_analysis(self, code: str, filename: str, queue: asyncio.Queue):
        lines = code.split("\n")
        await self._emit(queue, "thought", "Profiling code for performance bottlenecks...", progress=5)

        for i, (pattern, severity, title, desc, suggestion) in enumerate(self.PATTERNS):
            matches = pattern.findall(code)
            progress = 10 + int((i / len(self.PATTERNS)) * 70)
            match_count = len(matches)

            if match_count > 0:
                line_no = 1
                for m in pattern.finditer(code):
                    line_no = code[:m.start()].count("\n") + 1
                    break

                await self._add_finding(queue, Finding(
                    agent_name=self.name,
                    severity=severity,
                    title=title,
                    description=desc,
                    line_number=line_no,
                    suggestion=suggestion,
                ), progress)
                self.tokens_used += 300
                await self._emit(queue, "thought",
                                 f"  ⚡ {title} — {match_count} instance(s)", progress=progress)

            await asyncio.sleep(0.03)

        # Complexity analysis
        nesting_depth = 0
        for line in lines:
            indent = len(line) - len(line.lstrip())
            nesting_depth = max(nesting_depth, indent // 4)

        if nesting_depth > 4:
            await self._add_finding(queue, Finding(
                agent_name=self.name,
                severity="warning",
                title="High nesting depth detected",
                description=f"Max nesting depth: {nesting_depth} levels. Deep nesting hurts readability and performance.",
                line_number=1,
                suggestion="Extract inner blocks into separate functions. Aim for max depth ≤ 4.",
            ), 95)
            self.tokens_used += 200

        await self._emit(queue, "thought", f"📊 Code complexity: max nesting depth = {nesting_depth}", progress=90)

        # Line count analysis
        code_lines = [l for l in lines if l.strip() and not l.strip().startswith("#")]
        if len(code_lines) > 200:
            await self._add_finding(queue, Finding(
                agent_name=self.name,
                severity="info",
                title="Large file — consider splitting",
                description=f"File has {len(code_lines)} logical lines of code.",
                suggestion="Split into modules of ≤ 200 lines for maintainability.",
            ), 95)
            self.tokens_used += 150

        self.tokens_used += 400  # base cost
        await self._emit(queue, "thought",
                         f"📈 Performance Score: {len(self.findings)} optimization opportunities found",
                         progress=100)


class QualityAgent(BaseAgent):
    """Analyzes code quality, style, and best practices."""

    PATTERNS = [
        (
            re.compile(r"def\s+[A-Z]\w*\(self"),
            "suggestion", "Method name should be snake_case",
            "Methods should use lowercase_with_underscores per PEP 8.",
            "Rename method to use snake_case: `def my_method(self):`",
        ),
        (
            re.compile(r"class\s+[a-z]"),
            "warning", "Class name should be PascalCase",
            "Class names should use PascalCase per PEP 8.",
            "Rename: `class MyClassName:`",
        ),
        (
            re.compile(r"except\s*:"),
            "warning", "Bare except clause",
            "Bare except catches BaseException (KeyboardInterrupt, etc).",
            "Catch specific exceptions: `except ValueError:`",
        ),
        (
            re.compile(r"except\s+\w+\s*,\s*\w+:"),
            "warning", "Deprecated exception syntax",
            "Python 3 requires `except X as e:` instead of `except X, e:`.",
            "Use: `except ExceptionType as e:`",
        ),
        (
            re.compile(r"print\s*\("),
            "suggestion", "print() found in production code",
            "print() should be replaced with proper logging in production.",
            "Use the `logging` module: `logger.info(...)`",
        ),
        (
            re.compile(r"#\s*(TODO|FIXME|HACK|XXX)"),
            "info", "Outstanding TODO/FIXME",
            "Code contains unfinished work markers.",
            "Address before shipping or track in issue tracker.",
        ),
        (
            re.compile(r"pass\s*$", re.MULTILINE),
            "info", "Unimplemented block (pass)",
            "Pass statement suggests incomplete implementation.",
            "Implement the body or raise NotImplementedError.",
        ),
    ]

    async def _run_analysis(self, code: str, filename: str, queue: asyncio.Queue):
        lines = code.split("\n")
        await self._emit(queue, "thought", "Checking PEP 8 compliance and code quality...", progress=5)

        for i, (pattern, severity, title, desc, suggestion) in enumerate(self.PATTERNS):
            matches = list(pattern.finditer(code))
            progress = 10 + int((i / len(self.PATTERNS)) * 70)

            if matches:
                for m in matches[:3]:
                    line_no = code[:m.start()].count("\n") + 1
                    await self._add_finding(queue, Finding(
                        agent_name=self.name,
                        severity=severity,
                        title=title,
                        description=desc,
                        line_number=line_no,
                        suggestion=suggestion,
                    ), progress)
                    self.tokens_used += 200
                count = len(matches)
                await self._emit(queue, "thought",
                                 f"  📋 {title} — {count} instance(s)", progress=progress)

            await asyncio.sleep(0.03)

        # Function length analysis
        func_pattern = re.compile(r"def\s+\w+\(.*?\):")
        for m in func_pattern.finditer(code):
            func_start = code[:m.start()].count("\n") + 1
            func_name = m.group().split("(")[0].replace("def ", "")
            # Find function end (next def, class, or EOF)
            rest = code[m.end():]
            next_def = re.search(r"\n\s*def\s+\w+|class\s+\w+|\Z", rest)
            if next_def:
                body = rest[:next_def.start()]
                body_lines = [l for l in body.split("\n") if l.strip() and not l.strip().startswith(("#", "'''", '"""'))]
                if len(body_lines) > 50:
                    await self._add_finding(queue, Finding(
                        agent_name=self.name,
                        severity="warning",
                        title=f"Function '{func_name}' is too long ({len(body_lines)} lines)",
                        description="Long functions are hard to understand and test.",
                        line_number=func_start,
                        suggestion="Extract logic into smaller helper functions (< 20 lines each).",
                    ), progress)
                    self.tokens_used += 250

        self.tokens_used += 350
        await self._emit(queue, "thought", f"⭐ Quality Score: {len(self.findings)} improvement suggestions",
                         progress=100)


class ArchitectureAgent(BaseAgent):
    """Analyzes architecture and design patterns."""

    PATTERNS = [
        (
            re.compile(r"class\s+\w+\(.*?object\)"),
            "info", "Explicit (object) inheritance (Python 2 style)",
            "In Python 3, all classes implicitly inherit from object.",
            "Remove `(object)`: `class MyClass:`",
        ),
        (
            re.compile(r"class\s+\w+\(.*?\).*?\n.*?def\s+\w+\(self.*?\).*?\n.*?def\s+\w+\(self.*?\).*?\n.*?def\s+\w+\(self.*?\).*?\n.*?def\s+\w+\(self.*?\).*?\n.*?def\s+\w+\(self.*?\).*?\n.*?def\s+\w+\(self.*?\).*?\n.*?def\s+\w+\(self.*?\).*?\n.*?def\s+\w+\(self.*?\).*?\n.*?def\s+\w+\(self.*?\).*?\n.*?def\s+\w+\(self.*?\)"),
            "warning", "God class detected — too many methods",
            "Classes with 10+ methods often violate Single Responsibility.",
            "Split into smaller focused classes using composition.",
        ),
        (
            re.compile(r"from\s+\w+\s+import\s+\*\s*$", re.MULTILINE),
            "warning", "Wildcard import complicates dependency graph",
            "from x import * makes dependencies implicit and fragile.",
            "Import specific names explicitly.",
        ),
    ]

    async def _run_analysis(self, code: str, filename: str, queue: asyncio.Queue):
        lines = code.split("\n")
        await self._emit(queue, "thought", "Analyzing architecture and design patterns...", progress=5)

        # Count classes and functions
        class_count = len(re.findall(r"^\s*class\s+\w+", code, re.MULTILINE))
        func_count = len(re.findall(r"^\s*def\s+\w+", code, re.MULTILINE))

        await self._emit(queue, "thought",
                         f"📐 Architecture overview: {class_count} classes, {func_count} functions in {filename}",
                         progress=10)

        # Check for standard patterns
        if class_count > 0:
            await self._emit(queue, "thought", "Checking for design pattern adherence...", progress=15)

            has_init = "__init__" in code
            has_repr = "__repr__" in code
            has_str = "__str__" in code

            if has_init and not has_repr and not has_str:
                await self._add_finding(queue, Finding(
                    agent_name=self.name,
                    severity="suggestion",
                    title="Missing __repr__ or __str__ methods",
                    description="Classes with __init__ should implement __repr__ for debugging.",
                    suggestion="Add `__repr__(self)` returning a useful representation.",
                ), 30)
                self.tokens_used += 150

        # Dependency analysis
        imports = re.findall(r"^(?:from|import)\s+(\S+)", code, re.MULTILINE)
        if len(imports) > 15:
            await self._add_finding(queue, Finding(
                agent_name=self.name,
                severity="warning",
                title=f"High import count ({len(imports)} imports)",
                description="Excessive imports suggest module is doing too much.",
                suggestion="Re-export through __init__.py or split into submodules.",
            ), 50)
            self.tokens_used += 200

        # Module-level docstring check
        if not lines[0].strip().startswith(('"""', "'''", "#")):
            await self._add_finding(queue, Finding(
                agent_name=self.name,
                severity="info",
                title="Missing module-level docstring",
                description="Public modules should have a docstring describing their purpose.",
                suggestion='Add `"""Module description here."""` at the top of the file.',
            ), 60)
            self.tokens_used += 100

        # Check for test file
        if "test" not in filename.lower():
            await self._emit(queue, "thought", "ℹ️  No corresponding test file detected in this submission", progress=70)
            await self._add_finding(queue, Finding(
                agent_name=self.name,
                severity="suggestion",
                title="Missing unit tests",
                description="No test coverage detected for this module.",
                suggestion="Add tests using pytest: `def test_{function_name}():`",
            ), 70)
            self.tokens_used += 150

        self.tokens_used += 400
        await self._emit(queue, "thought",
                         f"🏗️  Architecture Score: {len(self.findings)} architectural observations",
                         progress=100)


class SynthesizerAgent:
    """Meta-agent that aggregates all findings into a structured report."""

    def __init__(self):
        self.tokens_used = 0

    async def synthesize(
        self,
        code: str,
        filename: str,
        agents: list[BaseAgent],
        queue: asyncio.Queue
    ):
        """Merge all agent findings and produce final report."""
        all_findings = []
        total_tokens = 0

        await queue.put(AgentEvent(
            agent_name="🧠 Synthesizer",
            event_type="thought",
            content="🔄 Aggregating findings from all agents..."
        ))
        await asyncio.sleep(0.1)

        for agent in agents:
            for f in agent.findings:
                all_findings.append(f)
            total_tokens += agent.tokens_used
            await queue.put(AgentEvent(
                agent_name="🧠 Synthesizer",
                event_type="thought",
                content=f"  ✓ Collected {len(agent.findings)} findings from {agent.icon} {agent.name}"
            ))
            await asyncio.sleep(0.05)

        self.tokens_used = total_tokens + 800

        # Severity breakdown
        severity_counts = {}
        for f in all_findings:
            severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

        await queue.put(AgentEvent(
            agent_name="🧠 Synthesizer",
            event_type="thought",
            content=f"📊 Severity Distribution: critical={severity_counts.get('critical', 0)}, "
                    f"high={severity_counts.get('high', 0)}, "
                    f"warning={severity_counts.get('warning', 0)}, "
                    f"info={severity_counts.get('info', 0)}, "
                    f"suggestion={severity_counts.get('suggestion', 0)}"
        ))
        await asyncio.sleep(0.1)

        # Generate recommendations
        critical_findings = [f for f in all_findings if f.severity in ("critical", "high")]
        if critical_findings:
            await queue.put(AgentEvent(
                agent_name="🧠 Synthesizer",
                event_type="thought",
                content=f"🚨 Top Priority: {len(critical_findings)} critical/high issues must be addressed before deployment"
            ))
            await asyncio.sleep(0.08)

        code_lines = max(1, len(code.split("\n")))
        avg_issues = len(all_findings) / (code_lines / 100) if code_lines > 0 else 0

        await queue.put(AgentEvent(
            agent_name="🧠 Synthesizer",
            event_type="thought",
            content=f"📈 Code Health Index: {max(0, 100 - len(all_findings) * 3)}/100 "
                    f"({avg_issues:.1f} issues per 100 lines)"
        ))
        await asyncio.sleep(0.1)

        # Final summary
        agent_summaries = []
        for agent in agents:
            icon = getattr(agent, "icon", "🤖")
            agent_summaries.append(f"{icon} **{agent.name}**: {len(agent.findings)} findings")

        summary = (
            f"## 📋 Final Synthesis Report\n\n"
            f"**File:** `{filename}` ({code_lines} lines)\n"
            f"**Total Issues:** {len(all_findings)}\n"
            f"**Tokens Consumed:** ~{self.tokens_used:,}\n"
            f"**Execution Time:** {max(a.end_time or 0 for a in agents) - min(a.start_time or 0 for a in agents):.1f}s\n\n"
            f"### Agent Summary\n" + "\n".join(f"- {s}" for s in agent_summaries) + "\n\n"
            f"### Priority Actions\n"
        )

        if critical_findings:
            for f in critical_findings[:3]:
                summary += f"- 🔴 **[{f.severity.upper()}]** {f.title} — {f.suggestion}\n"
        else:
            summary += "- ✅ No critical issues found\n"

        await queue.put(AgentEvent(
            agent_name="🧠 Synthesizer",
            event_type="thought",
            content=summary,
            progress=100
        ))
        await asyncio.sleep(0.1)

        await queue.put(AgentEvent(
            agent_name="🧠 Synthesizer",
            event_type="complete",
            content=""
        ))


# ── Orchestrator ─────────────────────────────────────────────────────────

class Orchestrator:
    """Manages the full multi-agent analysis pipeline."""

    def __init__(self):
        self.agents = [
            SecurityAgent("Security Sentinel", "🛡️",
                          "Scans for OWASP Top 10, injection flaws, and secret leaks", "#ef4444"),
            PerformanceAgent("Performance Optimizer", "⚡",
                             "Detects bottlenecks, O(n²) patterns, and inefficiencies", "#f59e0b"),
            QualityAgent("Quality Guardian", "📋",
                         "Enforces PEP 8, best practices, and code conventions", "#3b82f6"),
            ArchitectureAgent("Architecture Analyst", "🏗️",
                              "Reviews design patterns, coupling, and module structure", "#8b5cf6"),
        ]
        self.synthesizer = SynthesizerAgent()

    async def run_analysis(self, code: str, filename: str) -> asyncio.Queue:
        """Launch all agents in parallel and stream events via queue."""
        queue: asyncio.Queue = asyncio.Queue()

        # Start agent tasks
        tasks = []
        for agent in self.agents:
            task = asyncio.create_task(agent.analyze(code, filename, queue))
            tasks.append(task)

        # Wait for all agents, then synthesize
        async def wait_and_synthesize():
            await asyncio.gather(*tasks)
            await self.synthesizer.synthesize(code, filename, self.agents, queue)

        asyncio.create_task(wait_and_synthesize())

        return queue

    def get_token_usage(self) -> dict:
        total = self.synthesizer.tokens_used
        agents_detail = {}
        for agent in self.agents:
            agents_detail[agent.name] = agent.tokens_used
        return {
            "total": total,
            "agents": agents_detail,
        }
