import { useState, useEffect } from 'react';
import StatsCards from '../components/StatsCards';
import AnalyticsCharts from '../components/AnalyticsCharts';
import ActivityFeed from '../components/ActivityFeed';
import { getDashboardData } from '../services/api';
import { socket } from '../services/socket';
import './Dashboard.css';

const Dashboard = () => {
  const [data, setData] = useState({
    stats: {},
    recent_attacks: [],
    attack_distribution: [],
    attack_trends: []
  });
  const [loading, setLoading] = useState(true);

  const fetchDashboardData = async () => {
    try {
      const responseData = await getDashboardData();
      setData(responseData);
      setLoading(false);
    } catch (error) {
      console.error('Error fetching dashboard data:', error);
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchDashboardData();

    const handleNewAttack = (attack) => {
      setData((prev) => {
        const updatedAttacks = [attack, ...prev.recent_attacks].slice(0, 10);
        const updatedStats = { ...prev.stats };
        updatedStats.total_attacks = (updatedStats.total_attacks || 0) + 1;
        if (attack.severity === 'high') {
          updatedStats.high_severity = (updatedStats.high_severity || 0) + 1;
        }

        // Normalize for distribution
        let t = attack.type || 'Benign';
        if (t.toUpperCase().includes('BENIGN')) t = 'Benign Traffic';
        else if (t.includes('DoS') || t.includes('DDoS')) t = 'DoS/DDoS Attacks';
        else if (t.includes('Brute Force')) t = 'Brute Force';
        else if (t.includes('SQL') || t.includes('XSS') || t.includes('Web')) t = 'Web Attacks';
        else if (t.includes('Anomaly') || t.includes('Threat Detected')) t = 'System Anomalies';

        const updatedDist = [...prev.attack_distribution];
        const distIndex = updatedDist.findIndex(d => d.type === t);
        if (distIndex >= 0) {
          updatedDist[distIndex].count += 1;
        } else {
          updatedDist.push({ type: t, count: 1 });
        }

        return {
          ...prev,
          recent_attacks: updatedAttacks,
          stats: updatedStats,
          attack_distribution: updatedDist.sort((a, b) => b.count - a.count)
        };
      });
    };

    socket.on('new_attack', handleNewAttack);
    return () => socket.off('new_attack', handleNewAttack);
  }, []);

  const handleIpBlocked = (ip) => {
    setData((prev) => {
      const updatedAttacks = prev.recent_attacks.map(a => 
        a.ip === ip ? { ...a, blocked: true } : a
      );
      return {
        ...prev,
        recent_attacks: updatedAttacks,
        stats: {
          ...prev.stats,
          blocked_ips: (prev.stats.blocked_ips || 0) + 1
        }
      };
    });
  };

  if (loading) {
    return <div className="loading-state">Loading Command Center...</div>;
  }

  return (
    <div className="dashboard animate-fade-in">
      <StatsCards stats={data.stats} />
      
      <div className="dashboard-grid">
        <div className="dashboard-main">
          <AnalyticsCharts 
            trends={data.attack_trends} 
            distribution={data.attack_distribution} 
          />
        </div>
        <div className="dashboard-feed">
          <ActivityFeed 
            attacks={data.recent_attacks} 
            onBlock={handleIpBlocked} 
          />
        </div>
      </div>
    </div>
  );
};

export default Dashboard;
