import { useState, useEffect } from 'react';
import { NavLink, Outlet } from 'react-router-dom';
import { Shield, Activity, Server, Settings, Menu, X, Bell, List } from 'lucide-react';
import { socket } from '../services/socket';
import './DashboardLayout.css';

const DashboardLayout = () => {
  const [sidebarOpen, setSidebarOpen] = useState(true);
  const [alerts, setAlerts] = useState(0);

  useEffect(() => {
    const handleNewAttack = (attack) => {
      if (attack.severity === 'high') {
        setAlerts((prev) => prev + 1);
      }
    };
    
    socket.on('new_attack', handleNewAttack);
    return () => socket.off('new_attack', handleNewAttack);
  }, []);

  return (
    <div className="layout-container">
      {/* Sidebar */}
      <aside className={`sidebar glass-panel ${sidebarOpen ? 'open' : 'closed'}`}>
        <div className="sidebar-header">
          <Shield className="logo-icon" size={28} />
          {sidebarOpen && <h2 className="logo-text">HoneyShield<span className="text-accent">IDS</span></h2>}
        </div>
        
        <nav className="sidebar-nav">
          <NavLink to="/" className={({isActive}) => `nav-item ${isActive ? 'active' : ''}`}>
            <Activity size={20} />
            {sidebarOpen && <span>Dashboard</span>}
          </NavLink>
          <NavLink to="/logs" className={({isActive}) => `nav-item ${isActive ? 'active' : ''}`}>
            <List size={20} />
            {sidebarOpen && <span>Threat Logs</span>}
          </NavLink>
          <NavLink to="/honeypots" className={({isActive}) => `nav-item ${isActive ? 'active' : ''}`}>
            <Server size={20} />
            {sidebarOpen && <span>Honeypots</span>}
          </NavLink>
          <NavLink to="/settings" className={({isActive}) => `nav-item ${isActive ? 'active' : ''}`}>
            <Settings size={20} />
            {sidebarOpen && <span>Settings</span>}
          </NavLink>
        </nav>
        
        {sidebarOpen && (
          <div className="sidebar-footer">
            <div className="status-indicator">
              <span className="status-dot"></span>
              <span className="text-xs text-muted">System Active</span>
            </div>
          </div>
        )}
      </aside>

      {/* Main Content */}
      <main className="main-content">
        <header className="header glass-panel">
          <div className="header-left">
            <button className="menu-toggle" onClick={() => setSidebarOpen(!sidebarOpen)}>
              {sidebarOpen ? <X size={24} /> : <Menu size={24} />}
            </button>
            <h1 className="page-title">Command Center</h1>
          </div>
          
          <div className="header-right">
            <div className="alert-badge">
              <Bell size={20} />
              {alerts > 0 && <span className="alert-count animate-fade-in">{alerts > 99 ? '99+' : alerts}</span>}
            </div>
            <div className="user-profile">
              <div className="avatar">AD</div>
              <span className="text-sm font-medium">Admin</span>
            </div>
          </div>
        </header>

        <div className="content-area">
          <Outlet />
        </div>
      </main>
    </div>
  );
};

export default DashboardLayout;
