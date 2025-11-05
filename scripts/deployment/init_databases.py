#!/usr/bin/env python3
"""
Database Initialization Script for ThreatIntel Hub
Initializes ElasticSearch indices and Neo4j schema
"""
import sys
import os
sys.path.append(os.path.join(os.path.dirname(__file__), '../../backend'))

from elasticsearch import Elasticsearch
from neo4j import GraphDatabase
from loguru import logger
from database.elasticsearch.mappings import MAPPINGS, INDICES
from database.neo4j.schema import SCHEMA_QUERIES
from api.config import settings

def init_elasticsearch():
    """Initialize ElasticSearch indices"""
    logger.info("Initializing ElasticSearch indices...")
    
    try:
        es = Elasticsearch([settings.ELASTICSEARCH_URL])
        
        # Check connection
        if not es.ping():
            logger.error("Cannot connect to ElasticSearch")
            return False
        
        # Create indices
        for index_name, mapping in MAPPINGS.items():
            if es.indices.exists(index=index_name):
                logger.info(f"Index {index_name} already exists")
            else:
                es.indices.create(index=index_name, body=mapping)
                logger.info(f"Created index: {index_name}")
        
        logger.info("ElasticSearch initialization complete")
        return True
        
    except Exception as e:
        logger.error(f"Error initializing ElasticSearch: {e}")
        return False

def init_neo4j():
    """Initialize Neo4j schema"""
    logger.info("Initializing Neo4j schema...")
    
    try:
        driver = GraphDatabase.driver(
            settings.NEO4J_URI,
            auth=(settings.NEO4J_USER, settings.NEO4J_PASSWORD)
        )
        
        with driver.session() as session:
            # Execute schema queries
            for query in SCHEMA_QUERIES:
                try:
                    session.run(query)
                    logger.info(f"Executed: {query[:50]}...")
                except Exception as e:
                    logger.warning(f"Query failed (might already exist): {e}")
        
        driver.close()
        logger.info("Neo4j initialization complete")
        return True
        
    except Exception as e:
        logger.error(f"Error initializing Neo4j: {e}")
        return False

def main():
    """Main initialization function"""
    logger.info("Starting database initialization...")
    
    # Initialize ElasticSearch
    es_success = init_elasticsearch()
    
    # Initialize Neo4j
    neo4j_success = init_neo4j()
    
    if es_success and neo4j_success:
        logger.info("✓ All databases initialized successfully!")
        return 0
    else:
        logger.error("✗ Database initialization failed")
        return 1

if __name__ == "__main__":
    sys.exit(main())
