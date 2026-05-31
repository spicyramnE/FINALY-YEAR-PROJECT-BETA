import { BrowserRouter as Router, Routes, Route, Navigate } from 'react-router-dom';
import DashboardLayout from './layouts/DashboardLayout';
import Dashboard from './pages/Dashboard';
import HoneypotManager from './pages/HoneypotManager';
import ThreatLogs from './pages/ThreatLogs';

function App() {
  return (
    <Router>
      <Routes>
        <Route path="/" element={<DashboardLayout />}>
          <Route index element={<Dashboard />} />
          <Route path="honeypots" element={<HoneypotManager />} />
          <Route path="logs" element={<ThreatLogs />} />
          {/* Fallback for Settings */}
          <Route path="settings" element={<div style={{padding: '24px', color: 'var(--text-muted)'}}>Settings Module Coming Soon</div>} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    </Router>
  );
}

export default App;
