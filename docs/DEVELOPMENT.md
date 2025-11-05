# ThreatIntel Hub - Development Guide

## 📁 Project Structure

```
threatintel-hub/
├── backend/
│   ├── api/
│   │   ├── main.py              # FastAPI application entry point
│   │   ├── schema.py            # Strawberry GraphQL schema
│   │   └── config.py            # Configuration settings
│   ├── models/
│   │   ├── __init__.py
│   │   └── stix_models.py       # Pydantic models for STIX 2.1
│   ├── services/
│   │   ├── indicator_service.py # ElasticSearch indicator operations
│   │   └── threat_actor_service.py # Neo4j threat actor operations
│   ├── database/
│   │   ├── elasticsearch/
│   │   │   └── mappings.py      # ES index schemas
│   │   └── neo4j/
│   │       └── schema.py        # Neo4j graph schema
│   ├── integrations/
│   │   ├── stix/
│   │   │   └── parser.py        # STIX 2.1 parser
│   │   ├── taxii/
│   │   │   └── client.py        # TAXII 2.1 client
│   │   ├── otx/
│   │   │   └── connector.py     # AlienVault OTX
│   │   └── mitre/
│   │       └── connector.py     # MITRE ATT&CK
│   ├── tests/
│   │   ├── conftest.py
│   │   └── test_*.py
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── api/
│   │   │   ├── apolloClient.js  # Apollo GraphQL client
│   │   │   └── queries.js       # GraphQL queries/mutations
│   │   ├── components/
│   │   │   ├── Dashboard.jsx
│   │   │   ├── IndicatorList.jsx
│   │   │   ├── ThreatActors.jsx
│   │   │   ├── MitreAttack.jsx
│   │   │   └── AdvancedSearch.jsx
│   │   ├── visualizations/
│   │   │   └── ThreatMap.jsx    # D3.js visualizations
│   │   ├── App.jsx
│   │   └── main.jsx
│   ├── package.json
│   └── vite.config.js
├── scripts/
│   └── deployment/
│       └── init_databases.py
├── docker-compose.yml
└── .env.example
```

## 🛠️ Development Setup

### Backend Development

1. **Create virtual environment:**
```bash
cd backend
python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate
```

2. **Install dependencies:**
```bash
pip install -r requirements.txt
```

3. **Configure environment:**
```bash
cp ../.env.example ../.env
# Edit .env with your API keys and credentials
```

4. **Run development server:**
```bash
uvicorn api.main:app --reload --host 0.0.0.0 --port 8000
```

5. **Access API:**
- GraphQL Playground: http://localhost:8000/graphql
- Swagger UI: http://localhost:8000/docs
- ReDoc: http://localhost:8000/redoc

### Frontend Development

1. **Install dependencies:**
```bash
cd frontend
npm install
```

2. **Create environment file:**
```bash
# Create .env.local
VITE_GRAPHQL_URL=http://localhost:8000/graphql
```

3. **Run development server:**
```bash
npm run dev
```

4. **Access application:**
- Frontend: http://localhost:3000

## 🧪 Testing

### Backend Tests

```bash
cd backend

# Run all tests
pytest

# Run with coverage
pytest --cov=. --cov-report=html

# Run specific test file
pytest tests/test_indicator_service.py

# Run with verbose output
pytest -v

# Run async tests only
pytest -k "asyncio"
```

### Frontend Tests

```bash
cd frontend

# Run tests
npm test

# Run tests in watch mode
npm test -- --watch

# Generate coverage report
npm test -- --coverage
```

## 📊 Code Quality

### Backend

```bash
# Format code
black .

# Lint code
flake8

# Type checking
mypy .

# Sort imports
isort .

# Run all checks
black . && flake8 && mypy . && isort .
```

### Frontend

```bash
# Lint
npm run lint

# Format
npm run format

# Fix lint issues
npm run lint -- --fix
```

## 🗄️ Database Management

### ElasticSearch

```bash
# Check cluster health
curl http://localhost:9200/_cluster/health

# List indices
curl http://localhost:9200/_cat/indices?v

# View index mapping
curl http://localhost:9200/threatintel_indicators/_mapping

# Delete index (careful!)
curl -X DELETE http://localhost:9200/threatintel_indicators
```

### Neo4j

```bash
# Open Neo4j Browser
# Navigate to http://localhost:7474

# Connect with credentials
# Username: neo4j
# Password: threatintel123

# Useful Cypher queries:

# Count all nodes
MATCH (n) RETURN count(n)

# Get threat actors
MATCH (t:ThreatActor) RETURN t LIMIT 10

# Get threat graph
MATCH path = (t:ThreatActor {name: 'APT28'})-[*1..2]-(connected)
RETURN path LIMIT 50

# Clear all data (careful!)
MATCH (n) DETACH DELETE n
```

## 🐳 Docker Development

```bash
# Start all services
docker-compose up -d

# Start specific services
docker-compose up -d elasticsearch neo4j redis

# View logs
docker-compose logs -f backend-api
docker-compose logs -f frontend

# Rebuild containers
docker-compose up -d --build

# Stop all services
docker-compose down

# Stop and remove volumes
docker-compose down -v
```

## 🔧 Common Development Tasks

### Adding a New Indicator Type

1. **Update model:**
```python
# backend/models/stix_models.py
class IndicatorType(str, Enum):
    NEW_TYPE = "new-type"
```

2. **Update ElasticSearch mapping:**
```python
# backend/database/elasticsearch/mappings.py
# Add fields for new type
```

3. **Update GraphQL schema:**
```python
# backend/api/schema.py
# Add to Indicator type
```

### Adding a New Threat Feed

1. **Create connector:**
```python
# backend/integrations/newfeed/connector.py
class NewFeedConnector:
    async def fetch_indicators(self):
        # Implementation
        pass
```

2. **Add configuration:**
```python
# backend/api/config.py
NEWFEED_API_KEY: str = ""
```

3. **Create n8n workflow:**
- Access n8n at http://localhost:5678
- Create new workflow for scheduled fetching

## 📝 GraphQL Development

### Testing Queries

```graphql
# Get indicators
query {
  indicators(limit: 10) {
    id
    type
    value
    threatLevel
  }
}

# Search indicators
query {
  searchIndicators(
    query: "192.168"
    threatLevel: "high"
  ) {
    id
    value
    confidence
  }
}

# Create indicator
mutation {
  createIndicator(
    type: "ipv4-addr"
    value: "10.0.0.1"
    confidence: 80
    threatLevel: "medium"
    tags: ["test", "malware"]
  ) {
    id
    value
  }
}
```

## 🐛 Debugging

### Backend Debugging

1. **Add breakpoints in VS Code:**
```json
// .vscode/launch.json
{
  "version": "0.2.0",
  "configurations": [
    {
      "name": "Python: FastAPI",
      "type": "python",
      "request": "launch",
      "module": "uvicorn",
      "args": [
        "api.main:app",
        "--reload",
        "--port",
        "8000"
      ],
      "jinja": true
    }
  ]
}
```

2. **Enable debug logging:**
```python
# backend/api/config.py
LOG_LEVEL: str = "DEBUG"
```

### Frontend Debugging

1. **React DevTools:**
- Install React DevTools browser extension
- Inspect component props and state

2. **Apollo DevTools:**
- Install Apollo DevTools browser extension
- View GraphQL queries and cache

## 🚀 Performance Optimization

### Backend

1. **Database query optimization:**
```python
# Use bulk operations
await indicator_service.bulk_create_indicators(indicators)

# Optimize ES queries
# Add filters early in query
```

2. **Caching with Redis:**
```python
# Cache expensive operations
await redis_client.setex(f"indicator:{id}", 3600, data)
```

### Frontend

1. **Code splitting:**
```javascript
const Component = lazy(() => import('./Component'));
```

2. **Memoization:**
```javascript
const memoizedValue = useMemo(() => computeExpensiveValue(a, b), [a, b]);
```

## 📚 Additional Resources

- [FastAPI Documentation](https://fastapi.tiangolo.com/)
- [Strawberry GraphQL](https://strawberry.rocks/)
- [ElasticSearch Python Client](https://elasticsearch-py.readthedocs.io/)
- [Neo4j Python Driver](https://neo4j.com/docs/api/python-driver/)
- [React Documentation](https://react.dev/)
- [Apollo Client](https://www.apollographql.com/docs/react/)
- [STIX 2.1 Specification](https://docs.oasis-open.org/cti/stix/v2.1/stix-v2.1.html)
- [MITRE ATT&CK](https://attack.mitre.org/)

## 🤝 Contributing Guidelines

1. **Create feature branch:**
```bash
git checkout -b feature/amazing-feature
```

2. **Make changes and test:**
```bash
pytest
npm test
```

3. **Format and lint:**
```bash
black . && flake8
npm run lint
```

4. **Commit with meaningful message:**
```bash
git commit -m "feat: add amazing feature"
```

5. **Push and create PR:**
```bash
git push origin feature/amazing-feature
```

## 🔒 Security Checklist

- [ ] Never commit API keys or credentials
- [ ] Use environment variables for sensitive data
- [ ] Validate all user inputs
- [ ] Sanitize data before database queries
- [ ] Enable HTTPS in production
- [ ] Implement rate limiting
- [ ] Regular dependency updates
- [ ] Security audit with `safety check`

## 📧 Support

For questions or issues:
- GitHub Issues: https://github.com/yourusername/threatintel-hub/issues
- Email: support@threatintelhub.org
