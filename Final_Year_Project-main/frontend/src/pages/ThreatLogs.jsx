import { useState, useEffect, useCallback } from 'react';
import { Shield, ShieldAlert, AlertTriangle, Search, Filter, ChevronLeft, ChevronRight, Download, RefreshCw, Eye, EyeOff, Cpu, Network } from 'lucide-react';
import { getAttacks, blockIp, submitFeedback } from '../services/api';
import { socket } from '../services/socket';
import './ThreatLogs.css';

const ThreatLogs = () => {
  const [data, setData] = useState({ attacks: [], total: 0, page: 1, pages: 0, attack_types: [] });
  const [loading, setLoading] = useState(true);
  const [filters, setFilters] = useState({ severity: 'all', type: 'all', ip: '', sort: 'desc' });
  const [page, setPage] = useState(1);
  const [expandedRow, setExpandedRow] = useState(null);
  const [liveMode, setLiveMode] = useState(true);
  const [newCount, setNewCount] = useState(0);
  const perPage = 25;

  const fetchData = useCallback(async (pageNum = page) => {
    setLoading(true);
    try {
      const params = { page: pageNum, per_page: perPage };
      if (filters.severity !== 'all') params.severity = filters.severity;
      if (filters.type !== 'all') params.type = filters.type;
      if (filters.ip) params.ip = filters.ip;
      params.sort = filters.sort;

      const result = await getAttacks(params);
      setData(result);
      setNewCount(0);
    } catch (err) {
      console.error('Failed to fetch attacks:', err);
    } finally {
      setLoading(false);
    }
  }, [page, filters]);

  useEffect(() => {
    fetchData(page);
  }, [page, filters]);

  // Live updates via Socket.IO
  useEffect(() => {
    if (!liveMode) return;
    const handleNewAttack = (attack) => {
      if (page === 1 && filters.severity === 'all' && filters.type === 'all' && !filters.ip) {
        // Prepend to the current list for real-time feel
        setData(prev => ({
          ...prev,
          attacks: [attack, ...prev.attacks].slice(0, perPage),
          total: prev.total + 1,
          pages: Math.ceil((prev.total + 1) / perPage)
        }));
      } else {
        setNewCount(prev => prev + 1);
      }
    };
    socket.on('new_attack', handleNewAttack);
    return () => socket.off('new_attack', handleNewAttack);
  }, [liveMode, page, filters]);

  const handleBlock = async (ip) => {
    try {
      await blockIp(ip);
      setData(prev => ({
        ...prev,
        attacks: prev.attacks.map(a => a.ip === ip ? { ...a, blocked: true } : a)
      }));
    } catch (err) {
      alert('Failed to block IP.');
    }
  };

  const getSeverityIcon = (severity) => {
    switch (severity) {
      case 'high': return <ShieldAlert size={16} />;
      case 'medium': return <AlertTriangle size={16} />;
      default: return <Shield size={16} />;
    }
  };

  const formatTimestamp = (iso) => {
    const d = new Date(iso);
    return d.toLocaleString([], {
      month: 'short', day: 'numeric',
      hour: '2-digit', minute: '2-digit', second: '2-digit'
    });
  };

  return (
    <div className="threat-logs animate-fade-in">
      {/* Header Bar */}
      <div className="logs-header glass-panel">
        <div className="logs-header-left">
          <h2>Threat Logs</h2>
          <span className="logs-count">{data.total.toLocaleString()} total events</span>
        </div>
        <div className="logs-header-right">
          <button
            className={`live-toggle ${liveMode ? 'active' : ''}`}
            onClick={() => setLiveMode(!liveMode)}
            title={liveMode ? 'Pause live updates' : 'Resume live updates'}
          >
            {liveMode ? <Eye size={16} /> : <EyeOff size={16} />}
            <span>{liveMode ? 'Live' : 'Paused'}</span>
          </button>
          {newCount > 0 && (
            <button className="new-events-btn" onClick={() => { setPage(1); fetchData(1); }}>
              <RefreshCw size={14} /> {newCount} new
            </button>
          )}
          <button
            className="export-btn"
            onClick={() => window.open('http://localhost:8000/api/export/logs', '_blank')}
          >
            <Download size={16} /> Export CSV
          </button>
        </div>
      </div>

      {/* Filter Bar */}
      <div className="logs-filters glass-panel">
        <div className="filter-group">
          <Filter size={16} className="filter-icon" />

          <select
            value={filters.severity}
            onChange={e => { setFilters(f => ({ ...f, severity: e.target.value })); setPage(1); }}
            className="filter-select"
          >
            <option value="all">All Severity</option>
            <option value="high">🔴 High</option>
            <option value="medium">🟡 Medium</option>
            <option value="low">🟢 Low</option>
          </select>

          <select
            value={filters.type}
            onChange={e => { setFilters(f => ({ ...f, type: e.target.value })); setPage(1); }}
            className="filter-select"
          >
            <option value="all">All Types</option>
            {data.attack_types.map(t => (
              <option key={t} value={t}>{t}</option>
            ))}
          </select>

          <select
            value={filters.sort}
            onChange={e => { setFilters(f => ({ ...f, sort: e.target.value })); setPage(1); }}
            className="filter-select"
          >
            <option value="desc">Newest First</option>
            <option value="asc">Oldest First</option>
          </select>
        </div>

        <div className="search-box">
          <Search size={16} />
          <input
            type="text"
            placeholder="Search by IP address..."
            value={filters.ip}
            onChange={e => { setFilters(f => ({ ...f, ip: e.target.value })); setPage(1); }}
          />
        </div>
      </div>

      {/* Table */}
      <div className="logs-table-wrapper glass-panel">
        {loading ? (
          <div className="table-loading">Loading threat data...</div>
        ) : data.attacks.length === 0 ? (
          <div className="table-empty">
            <Shield size={48} opacity={0.3} />
            <p>No attacks match the current filters</p>
          </div>
        ) : (
          <table className="logs-table">
            <thead>
              <tr>
                <th className="th-severity">Severity</th>
                <th className="th-type">Attack Type</th>
                <th className="th-ip">Source IP</th>
                <th className="th-port">Port</th>
                <th className="th-time">Timestamp</th>
                <th className="th-status">Status</th>
                <th className="th-actions">Actions</th>
              </tr>
            </thead>
            <tbody>
              {data.attacks.map((attack) => (
                <>
                  <tr
                    key={attack.id}
                    className={`log-row ${attack.severity} ${expandedRow === attack.id ? 'expanded' : ''}`}
                    onClick={() => setExpandedRow(expandedRow === attack.id ? null : attack.id)}
                  >
                    <td className="td-severity">
                      <div className={`severity-indicator ${attack.severity}`}>
                        {getSeverityIcon(attack.severity)}
                        <span>{attack.severity.toUpperCase()}</span>
                      </div>
                    </td>
                    <td className="td-type">
                      <span className="type-label">{attack.type}</span>
                    </td>
                    <td className="td-ip">
                      <code>{attack.ip}</code>
                    </td>
                    <td className="td-port">
                      <code>{attack.port}</code>
                    </td>
                    <td className="td-time">{formatTimestamp(attack.timestamp)}</td>
                    <td className="td-status">
                      {attack.blocked ? (
                        <span className="badge badge-high">Blocked</span>
                      ) : (
                        <span className="badge badge-low">Active</span>
                      )}
                    </td>
                    <td className="td-actions">
                      {!attack.blocked && attack.severity === 'high' && (
                        <button
                          className="action-block-btn"
                          onClick={(e) => { e.stopPropagation(); handleBlock(attack.ip); }}
                        >
                          Block IP
                        </button>
                      )}
                    </td>
                  </tr>
                  {expandedRow === attack.id && (
                    <tr key={`${attack.id}-detail`} className="detail-row">
                      <td colSpan="7">
                        <div className="detail-content">
                          <div className="detail-grid">
                            <div className="detail-item">
                              <span className="detail-label">Event ID</span>
                              <span className="detail-value">#{attack.id}</span>
                            </div>
                            <div className="detail-item">
                              <span className="detail-label">Full Timestamp</span>
                              <span className="detail-value">{new Date(attack.timestamp).toLocaleString()}</span>
                            </div>
                            <div className="detail-item">
                              <span className="detail-label">Source Info</span>
                              <span className="detail-value">{attack.ip}:{attack.port}</span>
                            </div>
                            <div className="detail-item">
                              <span className="detail-label">System Classification</span>
                              <span className="detail-value">{attack.type}</span>
                            </div>
                            
                            {/* ML Model Performance Section */}
                            <div className="detail-item full-width ml-insight-panel">
                              <span className="detail-label">AI Analysis Insights</span>
                              <div className="ml-scores-container">
                                <div className="ml-score-box">
                                  <span className="score-name">BETH (Host)</span>
                                  <div className="score-bar-wrapper">
                                    <div className="score-bar" style={{width: `${(attack.host_score || 0) * 100}%`, backgroundColor: (attack.host_score || 0) > 0.7 ? '#ef4444' : (attack.host_score || 0) > 0.3 ? '#f59e0b' : '#10b981'}}></div>
                                  </div>
                                  <span className="score-value">{((attack.host_score || 0) * 100).toFixed(1)}%</span>
                                </div>
                                <div className="ml-score-box">
                                  <span className="score-name">CICIDS (Network)</span>
                                  <div className="score-bar-wrapper">
                                    <div className="score-bar" style={{width: `${(attack.network_score || 0) * 100}%`, backgroundColor: (attack.network_score || 0) > 0.7 ? '#ef4444' : (attack.network_score || 0) > 0.3 ? '#f59e0b' : '#10b981'}}></div>
                                  </div>
                                  <span className="score-value">{((attack.network_score || 0) * 100).toFixed(1)}%</span>
                                </div>
                                <div className="ml-score-box highlight">
                                  <span className="score-name">Fusion Confidence</span>
                                  <div className="score-bar-wrapper">
                                    <div className="score-bar" style={{width: `${(attack.final_score || 0) * 100}%`, backgroundColor: (attack.final_score || 0) > 0.7 ? '#ef4444' : (attack.final_score || 0) > 0.3 ? '#f59e0b' : '#10b981'}}></div>
                                  </div>
                                  <span className="score-value">{((attack.final_score || 0) * 100).toFixed(1)}%</span>
                                </div>
                              </div>
                              <div className="ml-label-info">
                                <strong>Model Predicted:</strong> <code>{attack.model_label || 'None'}</code>
                              </div>
                            </div>

                            {/* Reinforcement Learning Feedback Section */}
                            <div className="detail-item full-width feedback-panel">
                              <span className="detail-label">Active Learning Feedback</span>
                              {attack.feedback_label ? (
                                <div className="feedback-status success">
                                  <span>Corrected to: <strong>{attack.feedback_label}</strong></span>
                                </div>
                              ) : (
                                <div className="feedback-actions">
                                  <span className="feedback-hint">If this classification is wrong, correct it to improve the model:</span>
                                  <div className="feedback-form">
                                    <select className="feedback-select" id={`feedback-select-${attack.id}`}>
                                      <option value="">Select correct label...</option>
                                      <option value="Benign Traffic">Benign Traffic</option>
                                      <option value="DDoS Attack">DDoS Attack</option>
                                      <option value="Port Scanning">Port Scanning</option>
                                      <option value="Brute Force Attempt">Brute Force Attempt</option>
                                      <option value="Web Attack">Web Attack</option>
                                      <option value="SQL Injection">SQL Injection</option>
                                      <option value="XSS Attack">XSS Attack</option>
                                      <option value="Botnet Activity">Botnet Activity</option>
                                    </select>
                                    <button 
                                      className="feedback-btn"
                                      onClick={async (e) => {
                                        const select = document.getElementById(`feedback-select-${attack.id}`);
                                        if (!select.value) return;
                                        try {
                                          await submitFeedback(attack.id, select.value);
                                          setData(prev => ({
                                            ...prev,
                                            attacks: prev.attacks.map(a => a.id === attack.id ? { ...a, feedback_label: select.value } : a)
                                          }));
                                        } catch (err) {
                                          alert('Failed to submit feedback');
                                        }
                                      }}
                                    >
                                      Correct Model
                                    </button>
                                  </div>
                                </div>
                              )}
                            </div>

                            <div className="detail-item full-width" style={{gridColumn: '1 / -1'}}>
                              <span className="detail-label">User Agent / Scanner</span>
                              <span className="detail-value" style={{wordBreak: 'break-all', fontSize: '0.8rem'}}>{attack.user_agent}</span>
                            </div>
                          </div>
                          {attack.payload && (
                            <div className="detail-payload">
                              <span className="detail-label">Captured Payload</span>
                              <pre className="payload-block">{attack.payload}</pre>
                            </div>
                          )}
                        </div>
                      </td>
                    </tr>
                  )}
                </>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {/* Pagination */}
      {data.pages > 1 && (
        <div className="logs-pagination">
          <button
            className="page-btn"
            disabled={page <= 1}
            onClick={() => setPage(p => Math.max(1, p - 1))}
          >
            <ChevronLeft size={18} /> Previous
          </button>

          <div className="page-info">
            <span>Page <strong>{data.page}</strong> of <strong>{data.pages}</strong></span>
            <span className="page-range">
              Showing {((data.page - 1) * perPage) + 1}–{Math.min(data.page * perPage, data.total)} of {data.total.toLocaleString()}
            </span>
          </div>

          <button
            className="page-btn"
            disabled={page >= data.pages}
            onClick={() => setPage(p => Math.min(data.pages, p + 1))}
          >
            Next <ChevronRight size={18} />
          </button>
        </div>
      )}
    </div>
  );
};

export default ThreatLogs;
