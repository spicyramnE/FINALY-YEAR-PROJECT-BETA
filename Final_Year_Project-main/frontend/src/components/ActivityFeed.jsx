import { Shield, AlertTriangle, ShieldAlert, Cpu, Network } from 'lucide-react';
import { blockIp } from '../services/api';
import './ActivityFeed.css';

const ActivityFeed = ({ attacks, onBlock }) => {
  const getSeverityIcon = (severity) => {
    switch (severity) {
      case 'high': return <ShieldAlert size={16} />;
      case 'medium': return <AlertTriangle size={16} />;
      case 'low': return <Shield size={16} />;
      default: return <Shield size={16} />;
    }
  };

  const formatTime = (isoString) => {
    const date = new Date(isoString);
    return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  };

  const handleBlock = async (ip) => {
    try {
      await blockIp(ip);
      if (onBlock) onBlock(ip);
    } catch (error) {
      console.error('Failed to block IP:', error);
      alert('Failed to block IP. Ensure you are logged in or using development bypass.');
    }
  };

  return (
    <div className="activity-feed glass-panel">
      <div className="feed-header">
        <h3>Live Threat Feed</h3>
        <div className="feed-header-actions">
          <div className="pulse-indicator">
            <span className="pulse-dot"></span>
            <span className="text-xs text-muted">Monitoring</span>
          </div>
          <button 
            className="export-csv-btn" 
            onClick={() => window.open('http://localhost:8000/api/export/logs', '_blank')}
            title="Export all logs to CSV"
          >
            Export CSV
          </button>
        </div>
      </div>
      
      <div className="feed-list">
        {attacks.length === 0 ? (
          <div className="empty-state">
            <Shield size={48} className="text-muted" opacity={0.5} />
            <p>No recent attacks detected</p>
          </div>
        ) : (
          attacks.map((attack) => (
            <div key={attack.id} className={`feed-item animate-fade-in ${attack.severity}`}>
              <div className="feed-icon">
                {getSeverityIcon(attack.severity)}
              </div>
              
              <div className="feed-content">
                <div className="feed-content-top">
                  <span className="attack-type">{attack.type}</span>
                  <span className="attack-time">{formatTime(attack.timestamp)}</span>
                </div>
                
                <div className="feed-details">
                  <span className="attack-ip">{attack.ip}:{attack.port}</span>
                  
                  {/* ML Scores if available */}
                  {(attack.host_score !== undefined || attack.network_score !== undefined || attack.final_score !== undefined) && (
                    <div className="ml-scores">
                      {attack.final_score !== undefined && (
                        <span className="score-badge highlight" title="Overall Fusion Confidence">
                          <Shield size={12} /> {(attack.final_score * 100).toFixed(0)}%
                        </span>
                      )}
                      {attack.host_score !== undefined && (
                        <span className="score-badge" title="BETH Host Score">
                          <Cpu size={12} /> {(attack.host_score * 100).toFixed(0)}%
                        </span>
                      )}
                      {attack.network_score !== undefined && (
                        <span className="score-badge" title="CICIDS Network Score">
                          <Network size={12} /> {(attack.network_score * 100).toFixed(0)}%
                        </span>
                      )}
                    </div>
                  )}
                  
                  {/* Display Payload if available */}
                  {attack.payload && (
                    <div className="attack-payload mt-2 p-2 rounded" style={{backgroundColor: 'rgba(0,0,0,0.3)', fontFamily: 'monospace', fontSize: '0.8rem', color: '#a78bfa', wordBreak: 'break-all'}}>
                      {attack.payload}
                    </div>
                  )}
                </div>
              </div>
              
              <div className="feed-actions">
                <span className={`badge badge-${attack.severity}`}>{attack.severity}</span>
                {!attack.blocked && attack.severity === 'high' && (
                  <button 
                    className="block-btn" 
                    onClick={() => handleBlock(attack.ip)}
                    title={`Block IP ${attack.ip}`}
                  >
                    Block
                  </button>
                )}
                {attack.blocked && (
                  <span className="badge badge-low">Blocked</span>
                )}
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
};

export default ActivityFeed;
