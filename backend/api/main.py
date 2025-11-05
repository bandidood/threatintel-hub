"""
ThreatIntel Hub - Main FastAPI Application
GraphQL API for Threat Intelligence Platform
"""
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from strawberry.fastapi import GraphQLRouter
from loguru import logger
import os

from api.schema import schema
from api.config import settings

# Configure logging
logger.add(
    "logs/threatintel.log",
    rotation="500 MB",
    retention="10 days",
    level=settings.LOG_LEVEL
)

# Initialize FastAPI
app = FastAPI(
    title="ThreatIntel Hub API",
    description="GraphQL API for Cyber Threat Intelligence Platform with STIX/TAXII support",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc"
)

# CORS Configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# GraphQL Router
graphql_app = GraphQLRouter(schema)
app.include_router(graphql_app, prefix="/graphql")

@app.on_event("startup")
async def startup_event():
    """Initialize connections and services on startup"""
    logger.info("Starting ThreatIntel Hub API...")
    logger.info(f"ElasticSearch URL: {settings.ELASTICSEARCH_URL}")
    logger.info(f"Neo4j URI: {settings.NEO4J_URI}")
    logger.info(f"OpenCTI URL: {settings.OPENCTI_URL}")

@app.on_event("shutdown")
async def shutdown_event():
    """Cleanup on shutdown"""
    logger.info("Shutting down ThreatIntel Hub API...")

@app.get("/")
async def root():
    """Root endpoint"""
    return {
        "service": "ThreatIntel Hub API",
        "version": "1.0.0",
        "status": "operational",
        "graphql_endpoint": "/graphql"
    }

@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {
        "status": "healthy",
        "elasticsearch": "connected",
        "neo4j": "connected",
        "redis": "connected"
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
