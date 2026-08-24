from datetime import datetime
import ipaddress

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from sqlalchemy import insert, select, func, func

from database import engine
from log_parser import parse_log
from schema import logs, threat_alerts
from threat_detector import detect_threat
from blacklist_store import (
    get_blacklist as store_get_blacklist,
    add_ip as store_add_ip,
    remove_ip as store_remove_ip
)


app = FastAPI(
    title="Threat Intelligence Dashboard API",
    version="1.0.0"
)


app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)



class LogRequest(BaseModel):
    raw_message: str


class ConnectionManager:

    def __init__(self):
        self.active_connections = []


    async def connect(self, websocket: WebSocket):

        await websocket.accept()

        self.active_connections.append(
            websocket
        )


    def disconnect(self, websocket: WebSocket):

        if websocket in self.active_connections:

            self.active_connections.remove(
                websocket
            )


    async def broadcast(self, message):

        disconnected = []

        for connection in self.active_connections:

            try:

                await connection.send_json(
                    message
                )

            except Exception:

                disconnected.append(
                    connection
                )


        for connection in disconnected:

            self.disconnect(
                connection
            )


manager = ConnectionManager()


@app.get("/")
def root():

    return {
        "message": "Threat Intelligence Dashboard API is running"
    }


@app.get("/api/health")
def health():

    return {
        "status": "ok"
    }


@app.websocket("/ws/logs")
async def websocket_logs(websocket: WebSocket):

    await manager.connect(
        websocket
    )

    try:

        await websocket.send_json(
            {
                "event": "connected",
                "message": "WebSocket connection established"
            }
        )


        while True:

            await websocket.receive_text()


    except WebSocketDisconnect:

        manager.disconnect(
            websocket
        )


@app.post("/api/ingest/log")
async def ingest_log(log: LogRequest):

    parsed_log = parse_log(
        log.raw_message
    )


    timestamp_value = datetime.fromisoformat(
        parsed_log["timestamp"]
    )


    with engine.begin() as connection:

        result = connection.execute(
            insert(logs)
            .values(
                timestamp=timestamp_value,
                source_ip=parsed_log["source_ip"],
                destination_ip=parsed_log["destination_ip"],
                event_type=parsed_log["event_type"],
                severity=parsed_log["severity"],
                raw_message=parsed_log["raw_message"],
                parsed_data=parsed_log["parsed_data"]
            )
            .returning(
                logs.c.id,
                logs.c.timestamp,
                logs.c.source_ip,
                logs.c.destination_ip,
                logs.c.event_type,
                logs.c.severity,
                logs.c.raw_message,
                logs.c.parsed_data,
                logs.c.created_at
            )
        )

        saved_log = result.fetchone()


    log_data = {
        "id": saved_log.id,
        "timestamp": saved_log.timestamp.isoformat(),
        "source_ip": saved_log.source_ip,
        "destination_ip": saved_log.destination_ip,
        "event_type": saved_log.event_type,
        "severity": saved_log.severity,
        "raw_message": saved_log.raw_message,
        "parsed_data": saved_log.parsed_data,
        "created_at": saved_log.created_at.isoformat()
    }


    await manager.broadcast(
        {
            "event": "new_log",
            "data": log_data
        }
    )


    threat = detect_threat(
        parsed_log
    )


    saved_threat = None


    if threat.get("matched"):

        with engine.begin() as connection:

            result = connection.execute(
                insert(threat_alerts)
                .values(
                    log_id=saved_log.id,
                    threat_type=threat["threat_type"],
                    threat_score=threat["threat_score"],
                    description=threat["description"],
                    is_resolved=False
                )
                .returning(
                    threat_alerts.c.id,
                    threat_alerts.c.log_id,
                    threat_alerts.c.threat_type,
                    threat_alerts.c.threat_score,
                    threat_alerts.c.description,
                    threat_alerts.c.is_resolved,
                    threat_alerts.c.created_at
                )
            )

            row = result.fetchone()


        saved_threat = {
            "id": row.id,
            "log_id": row.log_id,
            "threat_type": row.threat_type,
            "threat_score": row.threat_score,
            "severity": threat["severity"],
            "description": row.description,
            "is_resolved": row.is_resolved,
            "created_at": row.created_at.isoformat()
        }


        await manager.broadcast(
            {
                "event": "threat_alert",
                "data": saved_threat
            }
        )


    return {
        "success": True,
        "message": "Log stored successfully",
        "data": log_data,
        "threat_alert": saved_threat
    }


@app.get("/api/logs/recent")
def get_recent_logs():

    with engine.connect() as connection:

        result = connection.execute(
            select(logs)
            .order_by(logs.c.id.desc())
            .limit(50)
        )

        rows = result.fetchall()


    data = []


    for row in rows:

        data.append(
            {
                "id": row.id,
                "timestamp": row.timestamp,
                "source_ip": row.source_ip,
                "destination_ip": row.destination_ip,
                "event_type": row.event_type,
                "severity": row.severity,
                "raw_message": row.raw_message,
                "parsed_data": row.parsed_data,
                "created_at": row.created_at
            }
        )


    return {
        "success": True,
        "count": len(data),
        "data": data
    }


@app.get("/api/threats")
def get_threats():

    with engine.connect() as connection:

        result = connection.execute(
            select(threat_alerts)
            .order_by(threat_alerts.c.id.desc())
        )

        rows = result.fetchall()


    data = []


    for row in rows:

        data.append(
            {
                "id": row.id,
                "log_id": row.log_id,
                "threat_type": row.threat_type,
                "threat_score": row.threat_score,
                "description": row.description,
                "is_resolved": row.is_resolved,
                "created_at": row.created_at
            }
        )


    return {
        "success": True,
        "count": len(data),
        "data": data
    }


@app.get("/api/threats/stats")
def get_threat_stats():

    with engine.connect() as connection:

        total = connection.execute(
            select(func.count(threat_alerts.c.id))
        ).scalar() or 0


        unresolved = connection.execute(
            select(func.count(threat_alerts.c.id))
            .where(threat_alerts.c.is_resolved == False)
        ).scalar() or 0


        by_type_result = connection.execute(
            select(
                threat_alerts.c.threat_type,
                func.count(threat_alerts.c.id).label("count")
            )
            .group_by(threat_alerts.c.threat_type)
            .order_by(func.count(threat_alerts.c.id).desc())
        )

        by_type = [
            {
                "threat_type": row.threat_type,
                "count": row.count
            }
            for row in by_type_result.fetchall()
        ]


    return {
        "success": True,
        "data": {
            "total_threats": total,
            "unresolved_threats": unresolved,
            "by_type": by_type
        }
    }



@app.get("/api/analytics/timeline")
def get_timeline():

    with engine.connect() as connection:

        result = connection.execute(
            select(
                func.date(logs.c.timestamp).label("date"),
                func.count(logs.c.id).label("event_count")
            )
            .group_by(func.date(logs.c.timestamp))
            .order_by(func.date(logs.c.timestamp))
        )

        rows = result.fetchall()


    data = [
        {
            "date": str(row.date),
            "event_count": row.event_count
        }
        for row in rows
    ]


    return {
        "success": True,
        "data": data
    }


@app.get("/api/threats/stats")
def get_threat_stats():

    with engine.connect() as connection:

        total = connection.execute(
            select(func.count(threat_alerts.c.id))
        ).scalar() or 0

        unresolved = connection.execute(
            select(func.count(threat_alerts.c.id))
            .where(threat_alerts.c.is_resolved == False)
        ).scalar() or 0

        by_type_result = connection.execute(
            select(
                threat_alerts.c.threat_type,
                func.count(threat_alerts.c.id).label("count")
            )
            .group_by(threat_alerts.c.threat_type)
            .order_by(func.count(threat_alerts.c.id).desc())
        )

        by_type = [
            {
                "threat_type": row.threat_type,
                "count": row.count
            }
            for row in by_type_result.fetchall()
        ]

    return {
        "success": True,
        "data": {
            "total_threats": total,
            "unresolved_threats": unresolved,
            "by_type": by_type
        }
    }


@app.get("/api/analytics/timeline")
def get_timeline():

    with engine.connect() as connection:

        result = connection.execute(
            select(
                func.date(logs.c.timestamp).label("date"),
                func.count(logs.c.id).label("event_count")
            )
            .group_by(func.date(logs.c.timestamp))
            .order_by(func.date(logs.c.timestamp))
        )

        rows = result.fetchall()

    data = [
        {
            "date": str(row.date),
            "event_count": row.event_count
        }
        for row in rows
    ]

    return {
        "success": True,
        "data": data
    }


@app.get("/api/threats/{threat_id}")
def get_threat_by_id(threat_id: int):

    with engine.connect() as connection:

        result = connection.execute(
            select(threat_alerts)
            .where(threat_alerts.c.id == threat_id)
        )

        row = result.fetchone()


    if not row:

        return {
            "success": False,
            "message": "Threat not found"
        }


    return {
        "success": True,
        "data": {
            "id": row.id,
            "log_id": row.log_id,
            "threat_type": row.threat_type,
            "threat_score": row.threat_score,
            "description": row.description,
            "is_resolved": row.is_resolved,
            "created_at": row.created_at
        }
    }



@app.post("/api/threats/{threat_id}/resolve")
def resolve_threat(threat_id: int):

    from sqlalchemy import update


    with engine.begin() as connection:

        existing = connection.execute(
            select(threat_alerts)
            .where(threat_alerts.c.id == threat_id)
        ).fetchone()


        if not existing:

            return {
                "success": False,
                "message": "Threat not found"
            }


        result = connection.execute(
            update(threat_alerts)
            .where(threat_alerts.c.id == threat_id)
            .values(
                is_resolved=True
            )
            .returning(
                threat_alerts.c.id,
                threat_alerts.c.log_id,
                threat_alerts.c.threat_type,
                threat_alerts.c.threat_score,
                threat_alerts.c.description,
                threat_alerts.c.is_resolved,
                threat_alerts.c.created_at
            )
        )


        row = result.fetchone()


    return {
        "success": True,
        "message": "Threat resolved successfully",
        "data": {
            "id": row.id,
            "log_id": row.log_id,
            "threat_type": row.threat_type,
            "threat_score": row.threat_score,
            "description": row.description,
            "is_resolved": row.is_resolved,
            "created_at": row.created_at
        }
    }


@app.get("/api/analytics/top-sources")
def get_top_sources():

    with engine.connect() as connection:

        result = connection.execute(
            select(
                logs.c.source_ip,
                func.count(logs.c.id).label("event_count")
            )
            .where(logs.c.source_ip.is_not(None))
            .group_by(logs.c.source_ip)
            .order_by(func.count(logs.c.id).desc())
            .limit(10)
        )

        rows = result.fetchall()


    data = [
        {
            "source_ip": row.source_ip,
            "event_count": row.event_count
        }
        for row in rows
    ]


    return {
        "success": True,
        "data": data
    }


class BlacklistRequest(BaseModel):
    ip: str





@app.get("/api/ips/blacklist")
def get_blacklist():

    combined = sorted(
        store_get_blacklist()
    )

    return {
        "success": True,
        "count": len(combined),
        "data": combined
    }


@app.post("/api/ips/blacklist")
def add_to_blacklist(payload: BlacklistRequest):

    ip = payload.ip.strip()

    if not ip:
        return {
            "success": False,
            "message": "IP is required"
        }

    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return {
            "success": False,
            "message": "Invalid IP address"
        }

    store_add_ip(ip)

    return {
        "success": True,
        "message": "IP added to blacklist",
        "data": {
            "ip": ip
        }
    }


@app.delete("/api/ips/blacklist/{ip}")
def remove_from_blacklist(ip: str):

    if ip not in store_get_blacklist():

        return {
            "success": False,
            "message": "IP not found in blacklist"
        }

    store_remove_ip(ip)

    return {
        "success": True,
        "message": "IP removed from blacklist",
        "data": {
            "ip": ip
        }
    }
