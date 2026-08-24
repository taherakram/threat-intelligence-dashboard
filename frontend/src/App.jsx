import { useEffect, useState } from "react";
import axios from "axios";

import {
  Routes,
  Route,
  NavLink,
} from "react-router-dom";

import {
  LineChart,
  Line,
  BarChart,
  Bar,
  PieChart,
  Pie,
  Cell,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
} from "recharts";

import "./App.css";

const API_URL = "http://127.0.0.1:8000";


function App() {

  const [logs, setLogs] = useState([]);
  const [threats, setThreats] = useState([]);

  const [stats, setStats] = useState({
    total_threats: 0,
    unresolved_threats: 0,
    by_type: [],
  });

  const [timeline, setTimeline] = useState([]);
  const [topSources, setTopSources] = useState([]);

  const [blacklist, setBlacklist] = useState([]);
  const [newIp, setNewIp] = useState("");
  const [blacklistMessage, setBlacklistMessage] = useState("");

  const [connected, setConnected] = useState(false);
  const [loading, setLoading] = useState(true);
  const [apiError, setApiError] = useState("");

  const [selectedThreat, setSelectedThreat] = useState(null);
  const [threatLoading, setThreatLoading] = useState(false);

  const [logSearch, setLogSearch] = useState("");
  const [logSeverity, setLogSeverity] = useState("all");

  const [threatSearch, setThreatSearch] = useState("");
  const [threatStatus, setThreatStatus] = useState("all");


  const loadDashboard = async () => {

    try {

      setApiError("");

      const [
        logsResponse,
        threatsResponse,
        statsResponse,
        timelineResponse,
        topSourcesResponse,
        blacklistResponse,
      ] = await Promise.all([

        axios.get(`${API_URL}/api/logs/recent`),

        axios.get(`${API_URL}/api/threats`),

        axios.get(`${API_URL}/api/threats/stats`),

        axios.get(`${API_URL}/api/analytics/timeline`),

        axios.get(`${API_URL}/api/analytics/top-sources`),

        axios.get(`${API_URL}/api/ips/blacklist`),

      ]);


      setLogs(
        logsResponse.data.data || []
      );


      setThreats(
        threatsResponse.data.data || []
      );


      setStats(
        statsResponse.data.data || {}
      );


      setTimeline(
        timelineResponse.data.data || []
      );


      setTopSources(
        topSourcesResponse.data.data || []
      );


      setBlacklist(
        blacklistResponse.data.data || []
      );


    } catch (error) {

      console.error(
        "Dashboard load failed:",
        error
      );

      setApiError(
        "Unable to connect to the backend API"
      );

    } finally {

      setLoading(false);

    }

  };


  useEffect(() => {

    loadDashboard();


    const socket = new WebSocket(
      "ws://127.0.0.1:8000/ws/logs"
    );


    socket.onopen = () => {

      setConnected(true);

    };


    socket.onclose = () => {

      setConnected(false);

    };


    socket.onerror = () => {

      setConnected(false);

    };


    socket.onmessage = () => {

      loadDashboard();

    };


    return () => {

      socket.close();

    };

  }, []);


  const resolveThreat = async (id) => {

    try {

      await axios.post(
        `${API_URL}/api/threats/${id}/resolve`
      );


      await loadDashboard();


      if (selectedThreat?.id === id) {

        const response = await axios.get(
          `${API_URL}/api/threats/${id}`
        );

        setSelectedThreat(
          response.data.data
        );

      }

    } catch (error) {

      console.error(
        "Resolve failed:",
        error
      );

    }

  };


  const openThreatDetails = async (id) => {

    try {

      setThreatLoading(true);


      const response = await axios.get(
        `${API_URL}/api/threats/${id}`
      );


      setSelectedThreat(
        response.data.data
      );


    } catch (error) {

      console.error(
        "Threat details failed:",
        error
      );


    } finally {

      setThreatLoading(false);

    }

  };


  const addBlacklistIp = async (event) => {

    event.preventDefault();

    setBlacklistMessage("");


    if (!newIp.trim()) {

      setBlacklistMessage(
        "Enter an IP address"
      );

      return;

    }


    try {

      const response = await axios.post(
        `${API_URL}/api/ips/blacklist`,
        {
          ip: newIp.trim(),
        }
      );


      if (response.data.success) {

        setNewIp("");

        setBlacklistMessage(
          "IP added successfully"
        );

        loadDashboard();

      } else {

        setBlacklistMessage(
          response.data.message
        );

      }


    } catch (error) {

      setBlacklistMessage(
        "Could not add IP"
      );

    }

  };


  const removeBlacklistIp = async (ip) => {

    try {

      await axios.delete(
        `${API_URL}/api/ips/blacklist/${encodeURIComponent(ip)}`
      );


      loadDashboard();


    } catch (error) {

      console.error(
        "Delete failed:",
        error
      );

    }

  };


  const severityClass = (score) => {

    if (score >= 81) return "critical";

    if (score >= 61) return "high";

    if (score >= 31) return "medium";

    return "low";

  };


  const formatDate = (value) => {

    if (!value) return "-";

    return new Date(value)
      .toLocaleString();

  };


  const Layout = ({ children }) => (

    <div className="app">

      <aside className="sidebar">

        <div>

          <div className="brand">

            <div className="brand-icon">
              🛡️
            </div>

            <div>

              <h2>
                Threat Intel
              </h2>

              <span>
                Security Dashboard
              </span>

            </div>

          </div>


          <nav>

            <NavLink
              to="/"
              end
              className={({ isActive }) =>
                isActive ? "active" : ""
              }
            >
              📊 Dashboard
            </NavLink>


            <NavLink
              to="/logs"
              className={({ isActive }) =>
                isActive ? "active" : ""
              }
            >
              📡 Live Logs
            </NavLink>


            <NavLink
              to="/threats"
              className={({ isActive }) =>
                isActive ? "active" : ""
              }
            >
              🚨 Threats
            </NavLink>


            <NavLink
              to="/analytics"
              className={({ isActive }) =>
                isActive ? "active" : ""
              }
            >
              📈 Analytics
            </NavLink>


            <NavLink
              to="/blacklist"
              className={({ isActive }) =>
                isActive ? "active" : ""
              }
            >
              ⛔ IP Blacklist
            </NavLink>

          </nav>

        </div>


        <div className="connection-box">

          <span
            className={`status-dot ${
              connected
                ? "online"
                : "offline"
            }`}
          />

          {connected
            ? "Live connection"
            : "Disconnected"}

        </div>

      </aside>


      <main className="content">

        {apiError && (

          <div className="api-error-banner">

            <div>
              ⚠️ {apiError}
            </div>

            <button
              onClick={() => {
                setLoading(true);
                loadDashboard();
              }}
            >
              Retry
            </button>

          </div>

        )}


        {loading ? (

          <div className="page-loading">

            <div className="loading-spinner"></div>

            <span>
              Loading security data...
            </span>

          </div>

        ) : (

          children

        )}

      </main>

    </div>

  );


  const Header = ({ title, subtitle }) => (

    <header className="top-header">

      <div>

        <h1>
          {title}
        </h1>

        <p>
          {subtitle}
        </p>

      </div>


      <div className="live-badge">

        <span
          className={`status-dot ${
            connected
              ? "online"
              : "offline"
          }`}
        />

        {connected
          ? "LIVE"
          : "OFFLINE"}

      </div>

    </header>

  );


  const ThreatList = ({ limit }) => {

    const list = limit
      ? threats.slice(0, limit)
      : threats;


    return (

      <div className="threat-list">

        {list.map((threat) => (

          <div
            className="threat-item threat-clickable"
            key={threat.id}
            onClick={() =>
              openThreatDetails(threat.id)
            }
          >

            <div>

              <div className="threat-top">

                <span className="threat-name">

                  {threat.threat_type}

                </span>


                <span
                  className={`severity ${severityClass(
                    threat.threat_score
                  )}`}
                >

                  {threat.threat_score}

                </span>

              </div>


              <p>

                {threat.description}

              </p>

            </div>


            <div className="threat-actions">

              <button
                className="details-button"
                onClick={(event) => {

                  event.stopPropagation();

                  openThreatDetails(
                    threat.id
                  );

                }}
              >
                Details
              </button>


              {!threat.is_resolved ? (

                <button
                  className="resolve-button"
                  onClick={(event) => {

                    event.stopPropagation();

                    resolveThreat(
                      threat.id
                    );

                  }}
                >
                  Resolve
                </button>

              ) : (

                <span className="resolved-label">

                  Resolved

                </span>

              )}

            </div>

          </div>

        ))}


        {list.length === 0 && (

          <div className="empty-state">

            No threats detected

          </div>

        )}

      </div>

    );

  };


  const DashboardPage = () => (

    <Layout>

      <Header
        title="Threat Intelligence Dashboard"
        subtitle="Monitor security events and threats in real time"
      />


      <section className="stats-grid">

        <div className="stat-card">

          <span>
            Total Logs
          </span>

          <strong>
            {logs.length}
          </strong>

          <small>
            Recent security events
          </small>

        </div>


        <div className="stat-card">

          <span>
            Total Threats
          </span>

          <strong>
            {stats.total_threats || 0}
          </strong>

          <small>
            Detected threats
          </small>

        </div>


        <div className="stat-card">

          <span>
            Unresolved
          </span>

          <strong>
            {stats.unresolved_threats || 0}
          </strong>

          <small>
            Require attention
          </small>

        </div>


        <div className="stat-card">

          <span>
            Top Source
          </span>

          <strong className="small-value">

            {topSources[0]?.source_ip || "N/A"}

          </strong>

          <small>

            {topSources[0]?.event_count || 0} events

          </small>

        </div>

      </section>


      <section className="panel">

        <div className="panel-header">

          <div>

            <h2>
              Security Activity
            </h2>

            <p>
              Events grouped by date
            </p>

          </div>

        </div>


        <div className="chart-wrapper">

          <ResponsiveContainer
            width="100%"
            height={280}
          >

            <LineChart data={timeline}>

              <CartesianGrid
                strokeDasharray="3 3"
              />

              <XAxis
                dataKey="date"
              />

              <YAxis
                allowDecimals={false}
              />

              <Tooltip />

              <Line
                type="monotone"
                dataKey="event_count"
                stroke="#4f8cff"
                strokeWidth={3}
              />

            </LineChart>

          </ResponsiveContainer>

        </div>

      </section>


      <section className="dashboard-columns">

        <div className="panel">

          <div className="panel-header">

            <div>

              <h2>
                Live Logs
              </h2>

              <p>
                Latest network events
              </p>

            </div>

          </div>


          <LogsTable
            logs={logs.slice(0, 8)}
          />

        </div>


        <div className="panel">

          <div className="panel-header">

            <div>

              <h2>
                Recent Threats
              </h2>

              <p>
                Detected suspicious activity
              </p>

            </div>

          </div>


          <ThreatList limit={6} />

        </div>

      </section>

    </Layout>

  );


  const LogsPage = () => (

    <Layout>

      <Header
        title="Live Logs"
        subtitle="Monitor incoming security events in real time"
      />


      <section className="panel">

        <div className="panel-header">

          <div>

            <h2>
              Security Event Logs
            </h2>

            <p>
              Latest 50 stored events
            </p>

          </div>

        </div>


        <div className="filter-bar">

          <input
            type="text"
            placeholder="Search IP, event or message..."
            value={logSearch}
            onChange={(event) =>
              setLogSearch(event.target.value)
            }
          />


          <select
            value={logSeverity}
            onChange={(event) =>
              setLogSeverity(event.target.value)
            }
          >

            <option value="all">
              All Severities
            </option>

            <option value="low">
              Low
            </option>

            <option value="medium">
              Medium
            </option>

            <option value="high">
              High
            </option>

            <option value="critical">
              Critical
            </option>

          </select>

        </div>


        <LogsTable logs={filteredLogs} />

      </section>

    </Layout>

  );


  const ThreatsPage = () => (

    <Layout>

      <Header
        title="Threats"
        subtitle="Review and resolve detected security threats"
      />


      <section className="stats-grid">

        <div className="stat-card">

          <span>
            Total Threats
          </span>

          <strong>
            {stats.total_threats || 0}
          </strong>

          <small>
            All detected threats
          </small>

        </div>


        <div className="stat-card">

          <span>
            Open Threats
          </span>

          <strong>
            {stats.unresolved_threats || 0}
          </strong>

          <small>
            Require attention
          </small>

        </div>

      </section>


      <section className="panel">

        <div className="panel-header">

          <div>

            <h2>
              Threat History
            </h2>

            <p>
              Click any threat for full details
            </p>

          </div>

        </div>


        <div className="filter-bar">

          <input
            type="text"
            placeholder="Search threat type or description..."
            value={threatSearch}
            onChange={(event) =>
              setThreatSearch(event.target.value)
            }
          />


          <select
            value={threatStatus}
            onChange={(event) =>
              setThreatStatus(event.target.value)
            }
          >

            <option value="all">
              All Statuses
            </option>

            <option value="open">
              Open
            </option>

            <option value="resolved">
              Resolved
            </option>

          </select>

        </div>


        <div className="threat-list">

          {filteredThreats.map((threat) => (

            <div
              className="threat-item threat-clickable"
              key={threat.id}
              onClick={() =>
                openThreatDetails(threat.id)
              }
            >

              <div>

                <div className="threat-top">

                  <span className="threat-name">
                    {threat.threat_type}
                  </span>

                  <span
                    className={`severity ${severityClass(
                      threat.threat_score
                    )}`}
                  >
                    {threat.threat_score}
                  </span>

                </div>

                <p>
                  {threat.description}
                </p>

              </div>


              <div className="threat-actions">

                <button
                  className="details-button"
                  onClick={(event) => {
                    event.stopPropagation();
                    openThreatDetails(threat.id);
                  }}
                >
                  Details
                </button>


                {!threat.is_resolved ? (

                  <button
                    className="resolve-button"
                    onClick={(event) => {
                      event.stopPropagation();
                      resolveThreat(threat.id);
                    }}
                  >
                    Resolve
                  </button>

                ) : (

                  <span className="resolved-label">
                    Resolved
                  </span>

                )}

              </div>

            </div>

          ))}


          {filteredThreats.length === 0 && (

            <div className="empty-state">
              No matching threats
            </div>

          )}

        </div>

      </section>

    </Layout>

  );


  const AnalyticsPage = () => (

    <Layout>

      <Header
        title="Analytics"
        subtitle="Analyze security activity and attack sources"
      />


      <section className="analytics-summary-grid">

        <div className="stat-card">

          <span>Total Events</span>

          <strong>{logs.length}</strong>

          <small>Stored recent events</small>

        </div>


        <div className="stat-card">

          <span>Total Threats</span>

          <strong>
            {stats.total_threats || 0}
          </strong>

          <small>Detected security threats</small>

        </div>


        <div className="stat-card">

          <span>Open Threats</span>

          <strong>
            {stats.unresolved_threats || 0}
          </strong>

          <small>Require investigation</small>

        </div>


        <div className="stat-card">

          <span>Top Source</span>

          <strong className="small-value">
            {topSources[0]?.source_ip || "N/A"}
          </strong>

          <small>
            {topSources[0]?.event_count || 0} events
          </small>

        </div>

      </section>


      <section className="panel">

        <div className="panel-header">

          <div>

            <h2>Security Activity Timeline</h2>

            <p>
              Number of events grouped by date
            </p>

          </div>

        </div>


        <div className="chart-wrapper">

          {timeline.length > 0 ? (

            <ResponsiveContainer
              width="100%"
              height={320}
            >

              <LineChart data={timeline}>

                <CartesianGrid
                  strokeDasharray="3 3"
                />

                <XAxis dataKey="date" />

                <YAxis allowDecimals={false} />

                <Tooltip />

                <Line
                  type="monotone"
                  dataKey="event_count"
                  stroke="#4f8cff"
                  strokeWidth={3}
                />

              </LineChart>

            </ResponsiveContainer>

          ) : (

            <div className="empty-state">
              No timeline data
            </div>

          )}

        </div>

      </section>


      <section className="analytics-grid">

        <div className="panel analytics-panel">

          <div className="panel-header">

            <div>

              <h2>Threat Types</h2>

              <p>
                Threats grouped by detection type
              </p>

            </div>

          </div>


          <div className="chart-wrapper">

            {stats.by_type?.length > 0 ? (

              <ResponsiveContainer
                width="100%"
                height={300}
              >

                <BarChart
                  data={stats.by_type}
                  layout="vertical"
                >

                  <CartesianGrid
                    strokeDasharray="3 3"
                  />

                  <XAxis
                    type="number"
                    allowDecimals={false}
                  />

                  <YAxis
                    type="category"
                    dataKey="threat_type"
                    width={130}
                  />

                  <Tooltip />

                  <Bar
                    dataKey="count"
                    fill="#4f8cff"
                    radius={[0, 6, 6, 0]}
                  />

                </BarChart>

              </ResponsiveContainer>

            ) : (

              <div className="empty-state">
                No threat type data
              </div>

            )}

          </div>

        </div>


        <div className="panel analytics-panel">

          <div className="panel-header">

            <div>

              <h2>Severity Distribution</h2>

              <p>
                Threats grouped by risk level
              </p>

            </div>

          </div>


          <div className="chart-wrapper">

            {threats.length > 0 ? (

              <ResponsiveContainer
                width="100%"
                height={300}
              >

                <PieChart>

                  <Pie
                    data={severityData}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    innerRadius={65}
                    outerRadius={105}
                    paddingAngle={4}
                    label
                  >

                    {severityData.map(
                      (_, index) => (

                        <Cell
                          key={index}
                          fill={[
                            "#21c77a",
                            "#f7b938",
                            "#ff7043",
                            "#ff445b",
                          ][index]}
                        />

                      )
                    )}

                  </Pie>

                  <Tooltip />

                </PieChart>

              </ResponsiveContainer>

            ) : (

              <div className="empty-state">
                No severity data
              </div>

            )}

          </div>


          <div className="severity-legend">

            {severityData.map(
              (item, index) => (

                <div
                  className="severity-legend-item"
                  key={item.name}
                >

                  <span
                    className="legend-dot"
                    style={{
                      backgroundColor: [
                        "#21c77a",
                        "#f7b938",
                        "#ff7043",
                        "#ff445b",
                      ][index],
                    }}
                  />

                  <span>{item.name}</span>

                  <strong>
                    {item.value}
                  </strong>

                </div>

              )
            )}

          </div>

        </div>

      </section>


      <section className="panel">

        <div className="panel-header">

          <div>

            <h2>Top Source IPs</h2>

            <p>
              Sources generating the most security events
            </p>

          </div>

        </div>


        <div className="table-wrapper">

          <table>

            <thead>

              <tr>

                <th>Rank</th>

                <th>Source IP</th>

                <th>Event Count</th>

              </tr>

            </thead>


            <tbody>

              {topSources.map(
                (source, index) => (

                  <tr key={source.source_ip}>

                    <td>
                      #{index + 1}
                    </td>

                    <td>
                      {source.source_ip}
                    </td>

                    <td>
                      {source.event_count}
                    </td>

                  </tr>

                )
              )}


              {topSources.length === 0 && (

                <tr>

                  <td colSpan="3">
                    No source data
                  </td>

                </tr>

              )}

            </tbody>

          </table>

        </div>

      </section>

    </Layout>

  );


  const BlacklistPage = () => (

    <Layout>

      <Header
        title="IP Blacklist"
        subtitle="Manage blocked and suspicious source addresses"
      />


      <section className="panel">

        <div className="panel-header">

          <div>

            <h2>
              Blocked IP Addresses
            </h2>

            <p>
              Blacklisted IPs receive +50 threat score
            </p>

          </div>


          <div className="blacklist-count">

            {blacklist.length} blocked

          </div>

        </div>


        <form
          className="blacklist-form"
          onSubmit={addBlacklistIp}
        >

          <input
            type="text"
            placeholder="Enter IP address e.g. 10.20.30.40"
            value={newIp}
            onChange={(event) =>
              setNewIp(
                event.target.value
              )
            }
          />


          <button type="submit">

            + Add IP

          </button>

        </form>


        {blacklistMessage && (

          <div className="blacklist-message">

            {blacklistMessage}

          </div>

        )}


        <div className="blacklist-grid">

          {blacklist.map((ip) => (

            <div
              className="blacklist-item"
              key={ip}
            >

              <div>

                <span className="blocked-icon">

                  ⛔

                </span>


                <div>

                  <strong>
                    {ip}
                  </strong>

                  <small>
                    Blocked source
                  </small>

                </div>

              </div>


              <button
                className="remove-button"
                onClick={() =>
                  removeBlacklistIp(ip)
                }
              >
                Remove
              </button>

            </div>

          ))}

        </div>

      </section>

    </Layout>

  );


  const filteredLogs = logs.filter((log) => {

    const search = logSearch.toLowerCase();

    const matchesSearch =
      (log.source_ip || "").toLowerCase().includes(search) ||
      (log.destination_ip || "").toLowerCase().includes(search) ||
      (log.event_type || "").toLowerCase().includes(search) ||
      (log.raw_message || "").toLowerCase().includes(search);

    const matchesSeverity =
      logSeverity === "all" ||
      log.severity === logSeverity;

    return matchesSearch && matchesSeverity;

  });


  const severityData = [
    {
      name: "Low",
      value: threats.filter(
        (threat) => threat.threat_score <= 30
      ).length,
    },
    {
      name: "Medium",
      value: threats.filter(
        (threat) =>
          threat.threat_score >= 31 &&
          threat.threat_score <= 60
      ).length,
    },
    {
      name: "High",
      value: threats.filter(
        (threat) =>
          threat.threat_score >= 61 &&
          threat.threat_score <= 80
      ).length,
    },
    {
      name: "Critical",
      value: threats.filter(
        (threat) => threat.threat_score >= 81
      ).length,
    },
  ];


  const filteredThreats = threats.filter((threat) => {

    const search = threatSearch.toLowerCase();

    const matchesSearch =
      (threat.threat_type || "").toLowerCase().includes(search) ||
      (threat.description || "").toLowerCase().includes(search);

    const matchesStatus =
      threatStatus === "all" ||
      (threatStatus === "open" && !threat.is_resolved) ||
      (threatStatus === "resolved" && threat.is_resolved);

    return matchesSearch && matchesStatus;

  });


  return (

    <>

      <Routes>

        <Route
          path="/"
          element={<DashboardPage />}
        />


        <Route
          path="/logs"
          element={<LogsPage />}
        />


        <Route
          path="/threats"
          element={<ThreatsPage />}
        />


        <Route
          path="/analytics"
          element={<AnalyticsPage />}
        />


        <Route
          path="/blacklist"
          element={<BlacklistPage />}
        />

      </Routes>


      {threatLoading && (

        <div className="threat-modal-overlay">

          <div className="threat-modal loading-modal">

            Loading threat...

          </div>

        </div>

      )}


      {selectedThreat && !threatLoading && (

        <div
          className="threat-modal-overlay"
          onClick={() =>
            setSelectedThreat(null)
          }
        >

          <div
            className="threat-modal"
            onClick={(event) =>
              event.stopPropagation()
            }
          >

            <div className="threat-modal-header">

              <div>

                <span className="modal-label">

                  Threat Details

                </span>


                <h2>

                  {selectedThreat.threat_type}

                </h2>

              </div>


              <button
                className="modal-close"
                onClick={() =>
                  setSelectedThreat(null)
                }
              >
                ×
              </button>

            </div>


            <div className="threat-score-section">

              <div>

                <span>
                  Threat Score
                </span>

                <strong>
                  {selectedThreat.threat_score}
                </strong>

              </div>


              <span
                className={`severity large-severity ${severityClass(
                  selectedThreat.threat_score
                )}`}
              >

                {severityClass(
                  selectedThreat.threat_score
                )}

              </span>

            </div>


            <div className="detail-grid">

              <div className="detail-box">

                <span>
                  Threat ID
                </span>

                <strong>
                  #{selectedThreat.id}
                </strong>

              </div>


              <div className="detail-box">

                <span>
                  Log ID
                </span>

                <strong>
                  #{selectedThreat.log_id}
                </strong>

              </div>


              <div className="detail-box">

                <span>
                  Status
                </span>

                <strong
                  className={
                    selectedThreat.is_resolved
                      ? "detail-resolved"
                      : "detail-open"
                  }
                >

                  {selectedThreat.is_resolved
                    ? "Resolved"
                    : "Open"}

                </strong>

              </div>


              <div className="detail-box">

                <span>
                  Created At
                </span>

                <strong className="date-value">

                  {formatDate(
                    selectedThreat.created_at
                  )}

                </strong>

              </div>

            </div>


            <div className="description-box">

              <span>
                Description
              </span>

              <p>
                {selectedThreat.description}
              </p>

            </div>


            <div className="modal-actions">

              <button
                className="modal-secondary"
                onClick={() =>
                  setSelectedThreat(null)
                }
              >
                Close
              </button>


              {!selectedThreat.is_resolved && (

                <button
                  className="resolve-button modal-resolve"
                  onClick={() =>
                    resolveThreat(
                      selectedThreat.id
                    )
                  }
                >
                  ✓ Resolve Threat
                </button>

              )}

            </div>

          </div>

        </div>

      )}

    </>

  );

}


function LogsTable({ logs }) {

  return (

    <div className="table-wrapper">

      <table>

        <thead>

          <tr>

            <th>
              Source IP
            </th>

            <th>
              Destination IP
            </th>

            <th>
              Event
            </th>

            <th>
              Severity
            </th>

            <th>
              Message
            </th>

          </tr>

        </thead>


        <tbody>

          {logs.map((log) => (

            <tr key={log.id}>

              <td>
                {log.source_ip || "-"}
              </td>

              <td>
                {log.destination_ip || "-"}
              </td>

              <td>
                {log.event_type}
              </td>

              <td>

                <span
                  className={`severity ${log.severity}`}
                >

                  {log.severity}

                </span>

              </td>

              <td>
                {log.raw_message}
              </td>

            </tr>

          ))}


          {logs.length === 0 && (

            <tr>

              <td colSpan="5">

                No logs available

              </td>

            </tr>

          )}

        </tbody>

      </table>

    </div>

  );

}


export default App;
