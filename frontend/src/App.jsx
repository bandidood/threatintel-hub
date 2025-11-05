import React from 'react';
import { BrowserRouter as Router, Routes, Route } from 'react-router-dom';
import { Layout } from 'antd';
import './App.css';

// Components (to be created)
import Dashboard from './components/Dashboard';
import ThreatMap from './visualizations/ThreatMap';
import IndicatorList from './components/IndicatorList';
import ThreatActors from './components/ThreatActors';
import MitreAttack from './components/MitreAttack';

const { Header, Content, Footer, Sider } = Layout;

function App() {
  return (
    <Router>
      <Layout style={{ minHeight: '100vh' }}>
        <Header style={{ 
          background: '#001529', 
          padding: '0 24px',
          display: 'flex',
          alignItems: 'center'
        }}>
          <div style={{ color: 'white', fontSize: '20px', fontWeight: 'bold' }}>
            🛡️ ThreatIntel Hub
          </div>
        </Header>
        
        <Layout>
          <Sider width={200} style={{ background: '#fff' }}>
            {/* Navigation menu to be added */}
          </Sider>
          
          <Content style={{ padding: '24px', background: '#f0f2f5' }}>
            <Routes>
              <Route path="/" element={<Dashboard />} />
              <Route path="/threat-map" element={<ThreatMap />} />
              <Route path="/indicators" element={<IndicatorList />} />
              <Route path="/threat-actors" element={<ThreatActors />} />
              <Route path="/mitre-attack" element={<MitreAttack />} />
            </Routes>
          </Content>
        </Layout>
        
        <Footer style={{ textAlign: 'center' }}>
          ThreatIntel Hub ©2024 | Open Source Threat Intelligence Platform
        </Footer>
      </Layout>
    </Router>
  );
}

export default App;
