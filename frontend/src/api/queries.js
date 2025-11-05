import { gql } from '@apollo/client';

// ==================== INDICATOR QUERIES ====================

export const GET_INDICATORS = gql`
  query GetIndicators($limit: Int, $offset: Int) {
    indicators(limit: $limit, offset: $offset) {
      id
      type
      value
      confidence
      threatLevel
      firstSeen
      lastSeen
      tags
      source
    }
  }
`;

export const GET_INDICATOR_BY_ID = gql`
  query GetIndicator($id: String!) {
    indicator(id: $id) {
      id
      type
      value
      confidence
      threatLevel
      firstSeen
      lastSeen
      tags
      source
      description
      pattern
      validFrom
      validUntil
      killChainPhases
      labels
    }
  }
`;

export const SEARCH_INDICATORS = gql`
  query SearchIndicators(
    $query: String
    $type: String
    $threatLevel: String
    $tags: [String!]
    $limit: Int
  ) {
    searchIndicators(
      query: $query
      type: $type
      threatLevel: $threatLevel
      tags: $tags
      limit: $limit
    ) {
      id
      type
      value
      confidence
      threatLevel
      firstSeen
      lastSeen
      tags
      source
    }
  }
`;

// ==================== THREAT ACTOR QUERIES ====================

export const GET_THREAT_ACTORS = gql`
  query GetThreatActors($limit: Int) {
    threatActors(limit: $limit) {
      id
      name
      aliases
      description
      threatLevel
      country
      firstSeen
      lastSeen
      indicators {
        id
        type
        value
        threatLevel
      }
    }
  }
`;

export const GET_THREAT_ACTOR_BY_ID = gql`
  query GetThreatActor($id: String!) {
    threatActor(id: $id) {
      id
      name
      aliases
      description
      threatLevel
      sophistication
      resourceLevel
      primaryMotivation
      secondaryMotivations
      country
      firstSeen
      lastSeen
      goals
      labels
      indicators {
        id
        type
        value
        confidence
        threatLevel
      }
    }
  }
`;

// ==================== ATTACK PATTERN QUERIES ====================

export const GET_ATTACK_PATTERNS = gql`
  query GetAttackPatterns($tactic: String) {
    attackPatterns(tactic: $tactic) {
      id
      mitreId
      name
      description
      tactics
      techniques
      killChainPhases
    }
  }
`;

export const GET_ATTACK_PATTERN_BY_ID = gql`
  query GetAttackPattern($id: String!) {
    attackPattern(id: $id) {
      id
      mitreId
      name
      description
      tactics
      techniques
      subTechniques
      killChainPhases
      platforms
      dataSources
      detection
      mitigation
    }
  }
`;

// ==================== THREAT REPORT QUERIES ====================

export const GET_THREAT_REPORTS = gql`
  query GetThreatReports($limit: Int) {
    threatReports(limit: $limit) {
      id
      title
      description
      published
      confidence
      threatLevel
      reportTypes
      labels
      indicators {
        id
        type
        value
      }
      threatActors {
        id
        name
      }
      attackPatterns {
        id
        mitreId
        name
      }
    }
  }
`;

export const GET_THREAT_REPORT_BY_ID = gql`
  query GetThreatReport($id: String!) {
    threatReport(id: $id) {
      id
      title
      description
      published
      modified
      confidence
      threatLevel
      reportTypes
      labels
      externalReferences
      indicators {
        id
        type
        value
        confidence
        threatLevel
      }
      threatActors {
        id
        name
        aliases
        threatLevel
      }
      attackPatterns {
        id
        mitreId
        name
        tactics
      }
    }
  }
`;

// ==================== STATISTICS QUERIES ====================

export const GET_STATISTICS = gql`
  query GetStatistics {
    statistics {
      totalIndicators
      totalThreatActors
      totalAttackPatterns
      indicatorsByType {
        type
        count
      }
      indicatorsByThreatLevel {
        level
        count
      }
      recentActivity {
        date
        count
      }
    }
  }
`;

// ==================== GRAPH QUERIES ====================

export const GET_THREAT_GRAPH = gql`
  query GetThreatGraph($entityId: String!, $depth: Int) {
    threatGraph(entityId: $entityId, depth: $depth) {
      nodes {
        id
        type
        label
        properties
      }
      edges {
        source
        target
        type
        label
      }
    }
  }
`;

// ==================== MUTATIONS ====================

export const CREATE_INDICATOR = gql`
  mutation CreateIndicator(
    $type: String!
    $value: String!
    $confidence: Int!
    $threatLevel: String!
    $tags: [String!]!
  ) {
    createIndicator(
      type: $type
      value: $value
      confidence: $confidence
      threatLevel: $threatLevel
      tags: $tags
    ) {
      id
      type
      value
      confidence
      threatLevel
      firstSeen
      lastSeen
      tags
      source
    }
  }
`;

export const INGEST_STIX_BUNDLE = gql`
  mutation IngestStixBundle($bundle: String!) {
    ingestStixBundle(bundle: $bundle)
  }
`;

export const UPDATE_INDICATOR = gql`
  mutation UpdateIndicator(
    $id: String!
    $confidence: Int
    $threatLevel: String
    $tags: [String!]
  ) {
    updateIndicator(
      id: $id
      confidence: $confidence
      threatLevel: $threatLevel
      tags: $tags
    ) {
      id
      confidence
      threatLevel
      tags
    }
  }
`;

export const DELETE_INDICATOR = gql`
  mutation DeleteIndicator($id: String!) {
    deleteIndicator(id: $id)
  }
`;
