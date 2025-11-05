# 🛡️ ThreatIntel Hub

**Open Source Threat Intelligence Platform with STIX/TAXII Support**

A centralized platform for managing cyber threat intelligence, enabling collection, correlation, and sharing of Indicators of Compromise (IoCs) from 300+ threat intelligence sources.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![React 18](https://img.shields.io/badge/react-18.0+-61DAFB.svg)](https://reactjs.org/)

## 🌟 Features

- **STIX 2.1 Compliance**: Full support for Structured Threat Information Expression
- **TAXII 2.1 Integration**: Automated threat feed ingestion
- **Multiple Data Sources**: AlienVault OTX, MITRE ATT&CK, and 300+ feeds
- **Graph-Based Analysis**: Neo4j for relationship mapping and threat correlation
- **Real-time Search**: ElasticSearch for fast IoC queries
- **Interactive Visualizations**: D3.js-powered threat maps and network graphs
- **Automated Workflows**: n8n integration for threat enrichment pipelines
- **GraphQL API**: Modern, efficient data querying
- **MITRE ATT&CK Mapping**: TTP (Tactics, Techniques, Procedures) correlation

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     Frontend (React + D3.js)                │
│                     Port: 3000                              │
└─────────────────────┬───────────────────────────────────────┘
                      │
┌─────────────────────▼───────────────────────────────────────┐
│                FastAPI + Strawberry GraphQL                 │
│                     Port: 8000                              │
├─────────────────────────────────────────────────────────────┤
│  STIX Parser │ TAXII Client │ OTX │ MITRE ATT&CK Connector │
└───┬──────────┬──────────────┬────────────┬─────────────────┘
    │          │              │            │
┌───▼──────┐ ┌─▼────────┐ ┌──▼────────┐ ┌─▼──────────┐
│OpenCTI   │ │ElasticSearch│ │Neo4j     │ │Redis      │
│Port:8080 │ │Port:9200    │ │Port:7687 │ │Port:6379  │
└──────────┘ └─────────────┘ └──────────┘ └───────────┘
                                              │
                                         ┌────▼────┐
                                         │  n8n    │
                                         │Port:5678│
                                         └─────────┘
```

## 📋 Prerequisites

- Docker & Docker Compose
- 16GB RAM minimum (32GB recommended)
- 50GB free disk space
- Python 3.11+ (for local development)
- Node.js 20+ (for frontend development)

## 🚀 Quick Start

### 1. Clone the Repository

```bash
git clone https://github.com/yourusername/threatintel-hub.git
cd threatintel-hub
```

### 2. Configure Environment

```bash
cp .env.example .env
# Edit .env with your API keys and credentials
```

**Required API Keys:**
- AlienVault OTX API Key (free at https://otx.alienvault.com)
- Optional: VirusTotal, Shodan, AbuseIPDB keys

### 3. Start Services

```bash
# Start all services with Docker Compose
docker-compose up -d

# Initialize databases
python scripts/deployment/init_databases.py

# Check service status
docker-compose ps
```

### 4. Access Services

| Service | URL | Credentials |
|---------|-----|-------------|
| Frontend Dashboard | http://localhost:3000 | - |
| GraphQL API | http://localhost:8000/graphql | - |
| OpenCTI Platform | http://localhost:8080 | admin@threatintel.local / ChangeMe123! |
| Neo4j Browser | http://localhost:7474 | neo4j / threatintel123 |
| n8n Workflows | http://localhost:5678 | admin / admin123 |
| RabbitMQ Management | http://localhost:15672 | guest / guest |

## 📚 Usage

### Ingesting STIX Bundles

```python
from integrations.stix.parser import STIXParser

parser = STIXParser()
with open('threat_bundle.json', 'r') as f:
    bundle_data = f.read()
    parsed = parser.parse_bundle(bundle_data)
```

### Querying Threat Intelligence (GraphQL)

```graphql
query {
  indicators(limit: 10) {
    id
    type
    value
    confidence
    threat_level
    tags
  }
  
  threat_actors(limit: 5) {
    name
    aliases
    threat_level
    country
  }
  
  attack_patterns(tactic: "initial-access") {
    mitre_id
    name
    tactics
    techniques
  }
}
```

### Fetching from AlienVault OTX

```python
from integrations.otx.connector import OTXConnector

otx = OTXConnector(api_key="YOUR_API_KEY")
pulses = otx.get_subscribed_pulses(limit=20)
indicators = otx.get_latest_indicators(hours=24)
```

### Neo4j Graph Queries

```cypher
// Find threat actors using specific technique
MATCH (t:ThreatActor)-[:USES]->(a:AttackPattern {mitre_id: 'T1566'})
RETURN t.name, t.threat_level

// Get threat intelligence graph
MATCH path = (i:Indicator)-[*1..3]-(connected)
WHERE i.value = '192.168.1.100'
RETURN path
```

## 🔧 Development

### Backend Development

```bash
cd backend
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
pip install -r requirements.txt
uvicorn api.main:app --reload
```

### Frontend Development

```bash
cd frontend
npm install
npm run dev
```

### Running Tests

```bash
# Backend tests
cd backend
pytest

# Frontend tests
cd frontend
npm test
```

## 🔐 Security Best Practices

1. **Change Default Credentials**: Update all passwords in `.env`
2. **API Key Management**: Never commit API keys to version control
3. **Network Security**: Use VPN/firewall for production deployments
4. **TLS/SSL**: Enable HTTPS for all external endpoints
5. **Rate Limiting**: Configured by default (60 req/min)
6. **Database Encryption**: Enable at-rest encryption for sensitive data

## 📊 MITRE ATT&CK Integration

The platform automatically maps threat intelligence to MITRE ATT&CK framework:

- **14 Tactics**: Initial Access, Execution, Persistence, etc.
- **193 Techniques**: T1566 (Phishing), T1059 (Command Execution), etc.
- **Auto-correlation**: Threats linked to relevant TTPs
- **Visualization**: Interactive attack pattern graphs

## 🔄 Automated Workflows (n8n)

Pre-configured workflows include:

1. **IoC Collection**: Hourly pull from threat feeds
2. **Threat Enrichment**: Correlate IoCs with external sources
3. **Alert Generation**: Slack/Email notifications for high-priority threats
4. **STIX Export**: Automated threat report generation

Access workflows at: http://localhost:5678

## 📈 Monitoring

```bash
# View logs
docker-compose logs -f backend-api
docker-compose logs -f elasticsearch

# Database statistics
curl http://localhost:8000/health
```

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit changes (`git commit -m 'Add amazing feature'`)
4. Push to branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## 📝 API Documentation

Full GraphQL API documentation available at:
- Interactive GraphiQL: http://localhost:8000/graphql
- Swagger UI: http://localhost:8000/docs
- ReDoc: http://localhost:8000/redoc

## 🐛 Troubleshooting

### ElasticSearch won't start
```bash
# Increase vm.max_map_count
sudo sysctl -w vm.max_map_count=262144
```

### Neo4j memory issues
```bash
# Adjust heap size in docker-compose.yml
NEO4J_dbms_memory_heap_max__size=4G
```

### Port conflicts
```bash
# Check and kill processes using required ports
lsof -i :3000,8000,8080,9200,7687
```

## 📜 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🌐 Data Sources

- AlienVault OTX
- MITRE ATT&CK
- OpenCTI Community Feeds
- TAXII 2.1 Servers
- Custom STIX 2.1 Bundles

## 📧 Support

- Issues: https://github.com/yourusername/threatintel-hub/issues
- Discussions: https://github.com/yourusername/threatintel-hub/discussions
- Email: support@threatintelhub.org

## 🙏 Acknowledgments

- OpenCTI Team
- MITRE Corporation (ATT&CK Framework)
- AlienVault OTX Community
- OASIS STIX/TAXII Technical Committees

---

**⚠️ Disclaimer**: This platform is for cybersecurity research and defense purposes. Users are responsible for compliance with applicable laws and regulations.
