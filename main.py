"""CodeOrchestra — Multi-Agent AI Code Analysis Platform.

A real-time multi-agent system that analyzes code using 4 specialized
AI agents working in parallel, streamed via Server-Sent Events to a
beautiful dashboard.

Usage:
    uvicorn main:app --reload --port 8000
"""

import json
import time
import asyncio
import os
from pathlib import Path

from fastapi import FastAPI, Request, Form
from fastapi.responses import HTMLResponse, StreamingResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from agents import Orchestrator

BASE_DIR = Path(__file__).parent

app = FastAPI(title="CodeOrchestra", version="1.0.0")

# Serve static files and templates
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))

# Analysis state
_analysis_queues: dict[str, asyncio.Queue] = {}


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return templates.TemplateResponse(request, "index.html")


@app.post("/analyze-sse")
async def analyze_sse(
    code: str = Form(...),
    filename: str = Form("main.py"),
):
    """Start analysis and return session ID."""
    session_id = f"sess_{int(time.time() * 1000)}_{os.urandom(4).hex()}"
    orchestrator = Orchestrator()
    queue = await orchestrator.run_analysis(code, filename)
    _analysis_queues[session_id] = queue

    return JSONResponse({
        "session_id": session_id,
        "message": "Analysis started",
    })


@app.get("/events/{session_id}")
async def stream_agent_events(session_id: str):
    """SSE endpoint: streams agent events in real-time during analysis."""

    queue = _analysis_queues.get(session_id)
    if not queue:
        return JSONResponse({"error": "Session not found or expired"}, status_code=404)

    async def generate():
        try:
            while True:
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=60)
                    yield f"data: {json.dumps(event.to_dict(), ensure_ascii=False)}\n\n"

                    if event.event_type == "complete" and event.agent_name == "🧠 Synthesizer":
                        yield f"data: {json.dumps({'event_type': 'done', 'agent_name': 'system'}, ensure_ascii=False)}\n\n"
                        break
                except asyncio.TimeoutError:
                    yield f"data: {json.dumps({'event_type': 'timeout', 'agent_name': 'system'}, ensure_ascii=False)}\n\n"
                    break
        finally:
            _analysis_queues.pop(session_id, None)

    return StreamingResponse(
        generate(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
            "Access-Control-Allow-Origin": "*",
        },
    )


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000, log_level="info")
