import { ResponsiveContainer, AreaChart, Area, XAxis, YAxis, Tooltip, CartesianGrid, PieChart, Pie, Cell } from 'recharts';
import './AnalyticsCharts.css';

const COLORS = ['#6366f1', '#f59e0b', '#ef4444', '#10b981', '#8b5cf6'];

const AnalyticsCharts = ({ trends = [], distribution = [] }) => {
  // Format dates for the X-axis
  const formattedTrends = trends.map(item => {
    const date = new Date(item.date);
    return {
      ...item,
      displayDate: `${date.getMonth() + 1}/${date.getDate()}`
    };
  });

  const CustomTooltip = ({ active, payload, label }) => {
    if (active && payload && payload.length) {
      return (
        <div className="custom-tooltip glass-card">
          <p className="label">{`${label}`}</p>
          <p className="desc"><span className="indicator" style={{backgroundColor: payload[0].color}}></span> {`Attacks: ${payload[0].value}`}</p>
        </div>
      );
    }
    return null;
  };

  return (
    <div className="charts-container">
      <div className="chart-wrapper glass-panel">
        <div className="chart-header">
          <h3>Attack Volume (7 Days)</h3>
        </div>
        <div className="chart-body">
          {formattedTrends.length > 0 ? (
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={formattedTrends} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                <defs>
                  <linearGradient id="colorCount" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="var(--accent-primary)" stopOpacity={0.8}/>
                    <stop offset="95%" stopColor="var(--accent-primary)" stopOpacity={0}/>
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.05)" vertical={false} />
                <XAxis dataKey="displayDate" stroke="var(--text-muted)" fontSize={12} tickLine={false} axisLine={false} />
                <YAxis stroke="var(--text-muted)" fontSize={12} tickLine={false} axisLine={false} />
                <Tooltip content={<CustomTooltip />} />
                <Area type="monotone" dataKey="count" stroke="var(--accent-primary)" strokeWidth={3} fillOpacity={1} fill="url(#colorCount)" />
              </AreaChart>
            </ResponsiveContainer>
          ) : (
            <div className="chart-empty">No trend data available</div>
          )}
        </div>
      </div>

      <div className="chart-wrapper glass-panel">
        <div className="chart-header">
          <h3>Attack Distribution</h3>
        </div>
        <div className="chart-body">
          {distribution.length > 0 ? (
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={distribution}
                  cx="50%"
                  cy="50%"
                  innerRadius={60}
                  outerRadius={80}
                  paddingAngle={5}
                  dataKey="count"
                  nameKey="type"
                >
                  {distribution.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
                  ))}
                </Pie>
                <Tooltip content={<CustomTooltip />} />
              </PieChart>
            </ResponsiveContainer>
          ) : (
            <div className="chart-empty">No distribution data</div>
          )}
          
          <div className="custom-legend">
            {distribution.map((entry, index) => (
              <div key={`legend-${index}`} className="legend-item">
                <span className="legend-color" style={{backgroundColor: COLORS[index % COLORS.length]}}></span>
                <span className="legend-label">{entry.type}</span>
                <span className="legend-value">{entry.count}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};

export default AnalyticsCharts;
