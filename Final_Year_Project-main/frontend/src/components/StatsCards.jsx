import { ShieldAlert, ShieldCheck, Activity, Target } from 'lucide-react';
import './StatsCards.css';

const StatsCards = ({ stats }) => {
  return (
    <div className="stats-grid">
      <div className="stat-card glass-card">
        <div className="stat-icon-wrapper high">
          <ShieldAlert size={24} className="stat-icon" />
        </div>
        <div className="stat-info">
          <p className="stat-label">Total Attacks</p>
          <h3 className="stat-value">{stats?.total_attacks || 0}</h3>
        </div>
      </div>

      <div className="stat-card glass-card">
        <div className="stat-icon-wrapper info">
          <Activity size={24} className="stat-icon" />
        </div>
        <div className="stat-info">
          <p className="stat-label">Active Honeypots</p>
          <h3 className="stat-value">{stats?.active_honeypots || 0}</h3>
        </div>
      </div>

      <div className="stat-card glass-card">
        <div className="stat-icon-wrapper critical">
          <Target size={24} className="stat-icon" />
        </div>
        <div className="stat-info">
          <p className="stat-label">High Severity</p>
          <h3 className="stat-value text-high">{stats?.high_severity || 0}</h3>
        </div>
      </div>

      <div className="stat-card glass-card">
        <div className="stat-icon-wrapper safe">
          <ShieldCheck size={24} className="stat-icon" />
        </div>
        <div className="stat-info">
          <p className="stat-label">Blocked IPs</p>
          <h3 className="stat-value">{stats?.blocked_ips || 0}</h3>
        </div>
      </div>
    </div>
  );
};

export default StatsCards;
