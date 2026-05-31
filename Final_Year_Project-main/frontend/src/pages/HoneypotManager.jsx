import { useState, useEffect } from 'react';
import { Server, Play, Square, Globe2, Terminal, Database, FolderSymlink } from 'lucide-react';
import { getHoneypots, toggleHoneypot } from '../services/api';
import './HoneypotManager.css';

const HoneypotManager = () => {
  const [services, setServices] = useState([]);
  const [loading, setLoading] = useState(true);

  const fetchServices = async () => {
    try {
      const data = await getHoneypots();
      setServices(data.services);
      setLoading(false);
    } catch (error) {
      console.error('Failed to fetch honeypots:', error);
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchServices();
    // Poll for status every 5 seconds
    const interval = setInterval(fetchServices, 5000);
    return () => clearInterval(interval);
  }, []);

  const handleToggle = async (id, currentStatus) => {
    const action = currentStatus === 'running' ? 'stop' : 'start';
    try {
      await toggleHoneypot(id, action);
      // Optimistic update
      setServices(services.map(s => 
        s.id === id ? { ...s, status: action === 'start' ? 'running' : 'stopped' } : s
      ));
    } catch (error) {
      console.error(`Failed to ${action} honeypot:`, error);
      alert(`Failed to ${action} honeypot. Check backend logs.`);
      fetchServices();
    }
  };

  const getIcon = (type) => {
    switch(type) {
      case 'http': return <Globe2 size={24} />;
      case 'ssh': return <Terminal size={24} />;
      case 'mysql': return <Database size={24} />;
      case 'ftp': return <FolderSymlink size={24} />;
      default: return <Server size={24} />;
    }
  };

  if (loading) {
    return <div className="loading-state">Loading Honeypot Services...</div>;
  }

  return (
    <div className="honeypot-manager animate-fade-in">
      <div className="manager-header">
        <h2>Decoy Services Management</h2>
        <p className="text-muted">Control and monitor active honeypot listeners.</p>
      </div>

      <div className="services-grid">
        {services.map((service) => (
          <div key={service.id} className={`service-card glass-card ${service.status}`}>
            <div className="service-header">
              <div className="service-icon-wrapper">
                {getIcon(service.service_type)}
              </div>
              <div className={`status-badge ${service.status}`}>
                {service.status === 'running' ? 'Online' : 'Offline'}
              </div>
            </div>
            
            <div className="service-info">
              <h3>{service.name}</h3>
              <p className="service-port">Port: <span>{service.port}</span></p>
            </div>
            
            <div className="service-actions">
              <button 
                className={`action-btn ${service.status === 'running' ? 'btn-stop' : 'btn-start'}`}
                onClick={() => handleToggle(service.id, service.status)}
              >
                {service.status === 'running' ? (
                  <><Square size={16} /> Stop Service</>
                ) : (
                  <><Play size={16} /> Start Service</>
                )}
              </button>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};

export default HoneypotManager;
