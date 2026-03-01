import os
from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from routes.scans import router as scans_router
from routes.reports import router as reports_router
from routes.sessions import router as sessions_router

load_dotenv(os.path.join(os.path.dirname(__file__), '..', '.env'))

app = FastAPI(title="Parallel API", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Pentesting routes (existing)
app.include_router(scans_router, prefix="/scans", tags=["scans"])
app.include_router(reports_router, prefix="/reports", tags=["reports"])

# Research swarm routes (new)
app.include_router(sessions_router, prefix="/sessions", tags=["sessions"])


@app.get("/health")
async def health():
    return {"status": "ok", "service": "parallel"}
