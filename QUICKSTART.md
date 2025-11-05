# 🚀 ThreatIntel Hub - Quick Start Guide

## Prerequisites

- Docker Desktop (with WSL2 backend on Windows)
- Python 3.11+
- Node.js 20+
- 16GB RAM minimum
- 50GB free disk space

## 🏁 Get Started in 5 Minutes

### 1. Clone & Configure

```bash
# Clone repository
git clone https://github.com/yourusername/threatintel-hub.git
cd threatintel-hub

# Copy environment file
cp .env.example .env

# Edit .env and add your API keys:
# - OTX_API_KEY (get from https://otx.alienvault.com)
# - Optional: VIRUSTOTAL_API_KEY, SHODAN_API_KEY
```

### 2. Start All Services

```bash
# Start Docker services (this may take 5-10 minutes on first run)
docker-compose up -d

# Wait for all services to be healthy
docker-compose ps

# Initialize databases
python scripts/deployment/init_databases.py
```

### 3. Access the Platform

| Service | URL | Credentials |
|---------|-----|-------------|
| **Frontend Dashboard** | http://localhost:3000 | - |
| **GraphQL API** | http://localhost:8000/graphql | - |
| **API Docs** | http://localhost:8000/docs | - |
| **OpenCTI** | http://localhost:8080 | admin@threatintel.local / ChangeMe123! |
| **Neo4j Browser** | http://localhost:7474 | neo4j / threatintel123 |
| **n8n Workflows** | http://localhost:5678 | admin / admin123 |

## 🧪 Verify Installation

### Test Backend API

```bash
# Check health endpoint
curl http://localhost:8000/health

# Should return: {"status":"healthy",...}
```

### Test GraphQL API

Open http://localhost:8000/graphql and run:

```graphql
query {
  indicators(limit: 5) {
    id
    type
    value
    threatLevel
  }
}
```

### Test Frontend

Visit http://localhost:3000 - you should see the ThreatIntel Hub dashboard.

## 📊 First Steps

### 1. Import Sample Data

```bash
# Fetch threat intelligence from AlienVault OTX
cd backend
python -m integrations.otx.connector

# Or use the GraphQL API
```

### 2. Enable Automated Ingestion

1. Access n8n at http://localhost:5678
2. Import workflow: `config/n8n-workflows/otx-ingestion.json`
3. Configure OTX API key
4. Activate workflow

### 3. Explore the Data

- **Dashboard**: Overview of threat intelligence
- **Indicators**: Search and filter IoCs
- **Threat Actors**: APT groups and their TTPs
- **MITRE ATT&CK**: Technique mappings
- **Threat Map**: Visual network graph

## 🛠️ Development Mode

### Backend Development

```bash
cd backend
python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate
pip install -r requirements.txt
uvicorn api.main:app --reload
```

### Frontend Development

```bash
cd frontend
npm install
npm run dev
```

## 📈 Ingest Your First Threat Data

### Via GraphQL Mutation

```graphql
mutation {
  createIndicator(
    type: "ipv4-addr"
    value: "192.168.1.100"
    confidence: 85
    threatLevel: "high"
    tags: ["malware", "c2", "apt28"]
  ) {
    id
    value
    threatLevel
  }
}
```

### Via Python Script

```python
from integrations.otx.connector import OTXConnector

otx = OTXConnector(api_key="YOUR_API_KEY")
pulses = otx.get_subscribed_pulses(limit=10)
indicators = otx.get_latest_indicators(hours=24)
```

### Via STIX Bundle

```graphql
mutation {
  ingestStixBundle(bundle: "{...STIX JSON...}")
}
```

## 🔍 Query Examples

### Search for Malicious IPs

```graphql
query {
  searchIndicators(
    type: "ipv4-addr"
    threatLevel: "critical"
    tags: ["malware"]
    limit: 20
  ) {
    value
    confidence
    firstSeen
    source
  }
}
```

### Find Threat Actors

```graphql
query {
  threatActors(limit: 10) {
    name
    aliases
    country
    threatLevel
    indicators {
      type
      value
    }
  }
}
```

### Get MITRE ATT&CK Techniques

```graphql
query {
  attackPatterns(tactic: "initial-access") {
    mitreId
    name
    description
    platforms
  }
}
```

## 🎯 Common Use Cases

### 1. Monitor Your Network

```bash
# Search for your IP range
query {
  searchIndicators(query: "10.0.0") {
    value
    threatLevel
    tags
  }
}
```

### 2. Track APT Groups

```bash
# Get intelligence on specific threat actor
query {
  threatActor(id: "threat-actor--apt28") {
    name
    sophistication
    indicators {
      type
      value
    }
  }
}
```

### 3. Correlate Threats

```bash
# Find related indicators
query {
  threatGraph(entityId: "indicator--123", depth: 2) {
    nodes {
      type
      label
    }
    edges {
      source
      target
      type
    }
  }
}
```

## 🐛 Troubleshooting

### Services Won't Start

```bash
# Check Docker resources
docker system df

# Increase Docker memory to 8GB+
# Docker Desktop → Settings → Resources

# Check service logs
docker-compose logs elasticsearch
docker-compose logs neo4j
```

### ElasticSearch Issues

```bash
# Increase vm.max_map_count (Linux/WSL2)
wsl -d docker-desktop
sysctl -w vm.max_map_count=262144
```

### Port Conflicts

```bash
# Check ports in use
netstat -ano | findstr "3000 8000 8080 9200"

# Or change ports in docker-compose.yml
```

### Database Connection Errors

```bash
# Restart services
docker-compose restart

# Reinitialize databases
python scripts/deployment/init_databases.py
```

## 📚 Next Steps

1. **Read the docs**: Check `/docs/DEVELOPMENT.md` for detailed guides
2. **Configure workflows**: Set up automated threat feed ingestion
3. **Customize**: Modify GraphQL schema and add new data sources
4. **Deploy**: Follow production deployment guide
5. **Contribute**: Submit issues or PRs on GitHub

## 🆘 Need Help?

- **Documentation**: `/docs/` folder
- **GitHub Issues**: Report bugs or request features
- **Community**: Join discussions
- **Email**: support@threatintelhub.org

## ⚡ Performance Tips

- Allocate at least 16GB RAM for optimal performance
- Use SSD storage for databases
- Enable Docker BuildKit for faster builds
- Configure ElasticSearch heap size based on RAM

## 🔐 Security Reminders

- Change default passwords in `.env`
- Never commit API keys
- Enable firewall rules
- Use HTTPS in production
- Regular backups recommended

## 🎉 You're All Set!

Visit the dashboard at http://localhost:3000 and start exploring threat intelligence!

For detailed development guide, see `docs/DEVELOPMENT.md`.
