# Threat Intelligence Dashboard

Full-stack security monitoring dashboard built with FastAPI, PostgreSQL and React.

## Features

- Real-time log ingestion
- Log parsing
- Threat detection
- Threat scoring
- Severity classification
- Failed login detection
- Firewall block detection
- Port scan detection
- IP blacklist
- PostgreSQL persistent blacklist
- Threat resolve workflow
- WebSocket live updates
- Search and filters
- Security analytics
- Threat type analytics
- Severity distribution
- Top source IPs
- React dashboard
- Swagger documentation

## Backend Stack

- Python
- FastAPI
- PostgreSQL
- SQLAlchemy Core
- Alembic
- Pydantic
- WebSocket
- Uvicorn

Backend:

http://127.0.0.1:8000

Swagger:

http://127.0.0.1:8000/docs

## Frontend Stack

- React
- Vite
- Axios
- React Router
- Recharts

Frontend:

http://localhost:5173

## Run Backend

cd ~/Desktop/threat-intelligence-dashboard
source venv/bin/activate
uvicorn main:app --reload

## Run Frontend

cd ~/Desktop/threat-intelligence-dashboard/frontend
npm install
npm run dev

## Main Pages

- Dashboard
- Live Logs
- Threats
- Analytics
- IP Blacklist

## Main API Endpoints

GET /api/health

POST /api/ingest/log

GET /api/logs/recent

GET /api/threats

GET /api/threats/{threat_id}

GET /api/threats/stats

POST /api/threats/{threat_id}/resolve

GET /api/analytics/timeline

GET /api/analytics/top-sources

GET /api/ips/blacklist

POST /api/ips/blacklist

DELETE /api/ips/blacklist/{ip}

WebSocket:

/ws/logs
# threat-intelligence-dashboard
