import React, { useEffect, useRef, useState } from 'react';
import * as d3 from 'd3';
import { Card } from 'antd';

const ThreatMap = () => {
  const svgRef = useRef();
  const [dimensions, setDimensions] = useState({ width: 1200, height: 800 });

  useEffect(() => {
    // Sample data - to be replaced with real GraphQL queries
    const nodes = [
      { id: 'apt29', type: 'threat-actor', name: 'APT29', group: 1 },
      { id: 'apt28', type: 'threat-actor', name: 'APT28', group: 1 },
      { id: 'malware1', type: 'malware', name: 'Cobalt Strike', group: 2 },
      { id: 'tech1', type: 'technique', name: 'T1566 Phishing', group: 3 },
      { id: 'tech2', type: 'technique', name: 'T1059 Command Execution', group: 3 },
      { id: 'ioc1', type: 'indicator', name: '192.168.1.100', group: 4 },
      { id: 'ioc2', type: 'indicator', name: 'malicious.com', group: 4 }
    ];

    const links = [
      { source: 'apt29', target: 'malware1', value: 3 },
      { source: 'apt28', target: 'malware1', value: 2 },
      { source: 'malware1', target: 'tech1', value: 2 },
      { source: 'malware1', target: 'tech2', value: 3 },
      { source: 'tech1', target: 'ioc1', value: 1 },
      { source: 'tech2', target: 'ioc2', value: 1 },
      { source: 'apt29', target: 'tech1', value: 2 }
    ];

    // Clear previous content
    d3.select(svgRef.current).selectAll('*').remove();

    const svg = d3.select(svgRef.current)
      .attr('width', dimensions.width)
      .attr('height', dimensions.height);

    // Color scale for node types
    const color = d3.scaleOrdinal()
      .domain(['threat-actor', 'malware', 'technique', 'indicator'])
      .range(['#ff4d4f', '#faad14', '#1890ff', '#52c41a']);

    // Create force simulation
    const simulation = d3.forceSimulation(nodes)
      .force('link', d3.forceLink(links).id(d => d.id).distance(150))
      .force('charge', d3.forceManyBody().strength(-400))
      .force('center', d3.forceCenter(dimensions.width / 2, dimensions.height / 2))
      .force('collision', d3.forceCollide().radius(50));

    // Create links
    const link = svg.append('g')
      .selectAll('line')
      .data(links)
      .enter()
      .append('line')
      .attr('stroke', '#999')
      .attr('stroke-opacity', 0.6)
      .attr('stroke-width', d => Math.sqrt(d.value) * 2);

    // Create node groups
    const node = svg.append('g')
      .selectAll('g')
      .data(nodes)
      .enter()
      .append('g')
      .call(d3.drag()
        .on('start', dragstarted)
        .on('drag', dragged)
        .on('end', dragended));

    // Add circles to nodes
    node.append('circle')
      .attr('r', 30)
      .attr('fill', d => color(d.type))
      .attr('stroke', '#fff')
      .attr('stroke-width', 2);

    // Add labels to nodes
    node.append('text')
      .text(d => d.name)
      .attr('x', 0)
      .attr('y', 45)
      .attr('text-anchor', 'middle')
      .attr('font-size', '12px')
      .attr('fill', '#333');

    // Add tooltips
    node.append('title')
      .text(d => `${d.type}: ${d.name}`);

    // Update positions on simulation tick
    simulation.on('tick', () => {
      link
        .attr('x1', d => d.source.x)
        .attr('y1', d => d.source.y)
        .attr('x2', d => d.target.x)
        .attr('y2', d => d.target.y);

      node
        .attr('transform', d => `translate(${d.x},${d.y})`);
    });

    // Drag functions
    function dragstarted(event, d) {
      if (!event.active) simulation.alphaTarget(0.3).restart();
      d.fx = d.x;
      d.fy = d.y;
    }

    function dragged(event, d) {
      d.fx = event.x;
      d.fy = event.y;
    }

    function dragended(event, d) {
      if (!event.active) simulation.alphaTarget(0);
      d.fx = null;
      d.fy = null;
    }

    // Add zoom behavior
    const zoom = d3.zoom()
      .scaleExtent([0.5, 5])
      .on('zoom', (event) => {
        svg.selectAll('g').attr('transform', event.transform);
      });

    svg.call(zoom);

  }, [dimensions]);

  return (
    <Card title="Threat Intelligence Network Graph" style={{ width: '100%' }}>
      <div style={{ overflow: 'auto' }}>
        <svg ref={svgRef}></svg>
      </div>
      <div style={{ marginTop: 16, display: 'flex', gap: 16 }}>
        <div><span style={{ color: '#ff4d4f' }}>●</span> Threat Actors</div>
        <div><span style={{ color: '#faad14' }}>●</span> Malware</div>
        <div><span style={{ color: '#1890ff' }}>●</span> Techniques</div>
        <div><span style={{ color: '#52c41a' }}>●</span> Indicators</div>
      </div>
    </Card>
  );
};

export default ThreatMap;
