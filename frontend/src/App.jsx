import { useEffect, useState } from 'react'
import { apirequest } from './api'
import './App.css'

const FALLBACK_SCANNERS = [
  { name: 'hping3', category: 'network', target_type: 'host', scan_types: ['icmp_ping', 'tcp_syn', 'udp_probe'] },
  { name: 'tcpdump', category: 'network', target_type: 'host', scan_types: ['quick_capture', 'http_sniff', 'packet_dump', 'custom_capture'] },
  { name: 'nmap', category: 'reconnaissance', target_type: 'host', scan_types: ['quick', 'service', 'os', 'aggressive', 'full'] },
  { name: 'whatweb', category: 'reconnaissance', target_type: 'web', scan_types: ['passive', 'aggressive'] },
  { name: 'nikto', category: 'reconnaissance', target_type: 'web', scan_types: ['basic', 'ssl', 'redirects', 'info', 'injection'] },
  { name: 'nuclei', category: 'reconnaissance', target_type: 'web', scan_types: ['default'] },
  { name: 'enum4linux', category: 'enumeration', target_type: 'host', scan_types: ['basic_smb', 'user_enum', 'share_enum', 'group_enum', 'password_policy', 'rid_cycling', 'aggressive_enum'] },
  { name: 'setoolkit', category: 'social_engineering', target_type: 'host', scan_types: ['spoof_surface_audit', 'harvester_port_check', 'generate_qr_payload'] },
]

const DOMAIN_NAMES = {
  network: 'Network & Packet Analysis',
  reconnaissance: 'Reconnaissance & Web Scanners',
  enumeration: 'SMB & Host Enumeration',
  social_engineering: 'Social Engineering & Phishing Simulation',
}

function App() {
  const [activePage, setActivePage] = useState('dashboard')
  const [availableScanners, setAvailableScanners] = useState(FALLBACK_SCANNERS)
  const [scanMode, setScanMode] = useState('single') // 'single' | 'full'
  const [scanner, setScanner] = useState('nmap')
  const [scanType, setScanType] = useState('quick')
  const [target, setTarget] = useState('')
  const [apikey, setApiKey] = useState(() => localStorage.getItem('SENTINALX_API_KEY') || '')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [scanResult, setScanResult] = useState(null)
  const [showRawJson, setShowRawJson] = useState(false)

  // Advanced options state for tcpdump & enum4linux
  const [tcpdumpCount, setTcpdumpCount] = useState('')
  const [tcpdumpInterface, setTcpdumpInterface] = useState('')
  const [tcpdumpExpression, setTcpdumpExpression] = useState('')

  const [enumUsername, setEnumUsername] = useState('')
  const [enumPassword, setEnumPassword] = useState('')
  const [enumRidRange, setEnumRidRange] = useState('')

  const [history, setHistory] = useState([])
  const [dashboardLoading, setDashboardLoading] = useState(false)
  const [dashboardError, setDashboardError] = useState('')
  const [scannerCount, setScannerCount] = useState(null)
  const [lastRefreshed, setLastRefreshed] = useState(null)
  const [historyLoaded, setHistoryLoaded] = useState(false)

  const totalScans = history.length
  const totalFindings = history.reduce((total, scan) => {
    const findings = Array.isArray(scan.findings) ? scan.findings : []
    return total + findings.length
  }, 0)
  const latestScan = history.length > 0 ? history[0] : null

  const [historyLoading, setHistoryLoading] = useState(false)
  const [historyError, setHistoryError] = useState('')
  const [selectedScan, setSelectedScan] = useState(null)
  const [detailsLoading, setDetailsLoading] = useState(false)
  const [comparisonIds, setComparisonIds] = useState({
    previous_id: '',
    current_id: '',
  })
  const [comparisonResult, setComparisonResult] = useState(null)
  const [comparisonError, setComparisonError] = useState('')

  const [credentialType, setCredentialType] = useState('hash_identification')
  const [credentialTarget, setCredentialTarget] = useState('')
  const [hashfile, setHashFile] = useState('')
  const [wordlist, setWordlist] = useState('')
  const [hashmode, setHashMode] = useState('0')
  const [credentialLoading, setCredentialLoading] = useState(false)
  const [credentialError, setCredentialError] = useState('')
  const [credentialResult, setCredentialResult] = useState(null)

  const handleApiKeyChange = (value) => {
    setApiKey(value)
    localStorage.setItem('SENTINALX_API_KEY', value)
  }

  const handleSelectTool = (tool) => {
    setScanMode('single')
    setScanner(tool.name)
    setScanType(tool.scan_types?.[0] || 'quick_capture')
    setScanResult(null)
    setError('')
  }

  const handleSelectFullScan = () => {
    setScanMode('full')
    setScanResult(null)
    setError('')
  }

  const selectedScannerObj = availableScanners.find((s) => s.name === scanner)
  const availableScanTypes = selectedScannerObj?.scan_types?.length
    ? selectedScannerObj.scan_types
    : ['default']

  const handleScanSubmit = async (event) => {
    event.preventDefault()
    setLoading(true)
    setError('')
    setScanResult(null)

    try {
      const endpoint = scanMode === 'full' ? '/api/v1/scans/full' : '/api/v1/scans'
      
      let optionsObj = {}
      if (scanner === 'tcpdump') {
        if (tcpdumpCount) optionsObj.count = Number(tcpdumpCount)
        if (tcpdumpInterface.trim()) optionsObj.interface = tcpdumpInterface.trim()
        if (tcpdumpExpression.trim()) optionsObj.expression = tcpdumpExpression.trim()
      } else if (scanner === 'enum4linux') {
        if (enumUsername.trim()) optionsObj.username = enumUsername.trim()
        if (enumPassword.trim()) optionsObj.password = enumPassword.trim()
        if (enumRidRange.trim()) optionsObj.rid_range = enumRidRange.trim()
      }

      const payload =
        scanMode === 'full'
          ? { target: target.trim() }
          : {
              scanner,
              scan_type: scanType,
              target: target.trim(),
              options: Object.keys(optionsObj).length > 0 ? optionsObj : undefined,
            }

      const result = await apirequest(endpoint, {
        method: 'POST',
        apiKey: apikey,
        body: JSON.stringify(payload),
      })
      setScanResult(result)
      await loadDashboardData()
    } catch (requestError) {
      setError(requestError.message || 'Unable to start scan.')
    } finally {
      setLoading(false)
    }
  }

  const handleCredentialSubmit = async (event) => {
    event.preventDefault()
    setCredentialLoading(true)
    setCredentialError('')
    setCredentialResult(null)
    if (!apikey.trim()) {
      setCredentialError('Enter your API key in scan center first.')
      setCredentialLoading(false)
      return
    }
    if (
      (credentialType === 'hashcat' || credentialType === 'john') &&
      (!hashfile.trim() || !wordlist.trim())
    ) {
      setCredentialError('Hash file and wordlist paths are required for this scan type.')
      setCredentialLoading(false)
      return
    }
    if (credentialType === 'hashcat' && !hashmode.trim()) {
      setCredentialError('Hashcat mode is required.')
      setCredentialLoading(false)
      return
    }
    try {
      const result = await apirequest('/api/v1/credential-scans', {
        method: 'POST',
        apiKey: apikey,
        body: JSON.stringify({
          scan_type: credentialType,
          target: credentialTarget.trim(),
          hash_file: hashfile.trim() || null,
          wordlist: wordlist.trim() || null,
          mode: credentialType === 'hashcat' ? hashmode.trim() : null,
        }),
      })
      setCredentialResult(result?.result ?? result)
    } catch (requestError) {
      setCredentialError(requestError.message || 'Unable to run credential audit.')
    } finally {
      setCredentialLoading(false)
    }
  }

  const loadScanHistory = async () => {
    setHistoryLoading(true)
    setHistoryError('')
    setSelectedScan(null)
    setComparisonResult(null)
    setComparisonError('')
    setComparisonIds({ previous_id: '', current_id: '' })
    if (!apikey.trim()) {
      setHistoryError('Enter your API key in Scan Center first')
      setHistoryLoading(false)
      return
    }
    try {
      const result = await apirequest('/api/v1/history', {
        method: 'GET',
        apiKey: apikey,
      })
      setHistory(Array.isArray(result?.history) ? result.history : [])
    } catch (requestError) {
      setHistoryError(requestError.message || 'Unable to load scan history.')
    } finally {
      setHistoryLoading(false)
    }
  }

  const loadScanDetails = async (scanId) => {
    if (!scanId) {
      setHistoryError('Invalid scan ID. Please select a valid scan.')
      return
    }
    setDetailsLoading(true)
    setHistoryError('')
    setSelectedScan(null)
    setComparisonResult(null)
    setComparisonError('')
    if (!apikey.trim()) {
      setHistoryError('Enter your API key in Scan Center first.')
      setDetailsLoading(false)
      return
    }
    try {
      const isNumeric = Number.isInteger(Number(scanId)) && Number(scanId) > 0
      const path = isNumeric ? `/api/v1/history/${scanId}` : `/api/v1/history/db/${scanId}`
      const result = await apirequest(path, {
        method: 'GET',
        apiKey: apikey,
      })
      setSelectedScan(result?.scan ?? result ?? null)
    } catch (requestError) {
      setHistoryError(requestError.message || 'Unable to load scan details')
    } finally {
      setDetailsLoading(false)
    }
  }

  const compareScanHistory = async () => {
    setComparisonError('')
    setComparisonResult(null)
    if (!apikey.trim()) {
      setComparisonError('Enter your API key in Scan Center first.')
      return
    }
    const previousId = Number(comparisonIds.previous_id)
    const currentId = Number(comparisonIds.current_id)
    if (
      !Number.isInteger(previousId) ||
      !Number.isInteger(currentId) ||
      previousId <= 0 ||
      currentId <= 0
    ) {
      setComparisonError('Select two valid numeric scan IDs.')
      return
    }
    if (previousId === currentId) {
      setComparisonError('Select two different scans.')
      return
    }
    const availablescanIds = new Set(history.map((scan) => Number(scan.id ?? scan.scan_id)))
    if (!availablescanIds.has(previousId) || !availablescanIds.has(currentId)) {
      setComparisonError('One or both selected scans are no longer available.')
      return
    }
    try {
      const result = await apirequest(
        `/api/v1/history/compare?previous_id=${previousId}&current_id=${currentId}`,
        {
          method: 'GET',
          apiKey: apikey,
        }
      )
      setComparisonResult(result?.comparison ?? result)
    } catch (requestError) {
      setComparisonError(requestError.message || 'Unable to compare scans.')
    }
  }

  const loadDashboardData = async () => {
    setHistoryLoaded(false)
    setDashboardLoading(true)
    setDashboardError('')
    try {
      const scannerResponse = await apirequest('/api/v1/scanners')
      const scannersList = scannerResponse?.scanners
      if (Array.isArray(scannersList) && scannersList.length > 0) {
        const scanCenterTools = scannersList.filter((s) => s.name !== 'credential_scanner')
        if (scanCenterTools.length > 0) {
          setAvailableScanners(scanCenterTools)
        }
        setScannerCount(scannersList.length)
      } else if (scannersList && typeof scannersList === 'object') {
        setScannerCount(Object.keys(scannersList).length)
      }

      if (apikey.trim()) {
        const historyResponse = await apirequest('/api/v1/history', {
          method: 'GET',
          apiKey: apikey,
        })
        setHistory(Array.isArray(historyResponse?.history) ? historyResponse.history : [])
        setHistoryLoaded(true)
      } else {
        setHistory([])
      }
    } catch (requestError) {
      setDashboardError(requestError.message || 'Unable to load dashboard data.')
    } finally {
      setLastRefreshed(new Date())
      setDashboardLoading(false)
    }
  }

  useEffect(() => {
    if (activePage === 'dashboard') {
      loadDashboardData()
    }
  }, [activePage])

  const extractedFindings = scanResult?.result?.findings || scanResult?.findings || []

  // Group tools by domain category
  const groupedTools = availableScanners.reduce((acc, tool) => {
    const cat = tool.category || 'general'
    if (!acc[cat]) acc[cat] = []
    acc[cat].push(tool)
    return acc
  }, {})

  return (
    <div className="app-shell">
      <header className="topbar">
        <a
          className="brand"
          href="#dashboard"
          onClick={(event) => {
            event.preventDefault()
            setActivePage('dashboard')
          }}
        >
          <span className="brand-icon">S</span>
          <span>
            SENTINAL<span className="brand-accent">X</span>
          </span>
        </a>

        <nav className="main-nav">
          <button
            className={`nav-link ${activePage === 'dashboard' ? 'active' : ''}`}
            onClick={() => {
              if (activePage === 'dashboard') {
                loadDashboardData()
              } else {
                setActivePage('dashboard')
              }
            }}
          >
            Dashboard
          </button>
          <button
            className={`nav-link ${activePage === 'scans' ? 'active' : ''}`}
            onClick={() => setActivePage('scans')}
          >
            Scan Center
          </button>
          <button
            className={`nav-link ${activePage === 'credentials' ? 'active' : ''}`}
            onClick={() => setActivePage('credentials')}
          >
            Credential Audit
          </button>
          <button
            className={`nav-link ${activePage === 'history' ? 'active' : ''}`}
            onClick={() => setActivePage('history')}
          >
            Scan History
          </button>
        </nav>

        <div className="system-status">
          <span className="status-dot"></span>
          <span>Security Console</span>
        </div>
      </header>

      <main className="main-content" id={activePage}>
        {activePage === 'dashboard' && (
          <>
            <section className="welcome-section">
              <div>
                <p className="eyebrow">SECURITY OPERATIONS</p>
                <h1>Security Dashboard</h1>
                <p className="subtitle">Your security assessment workspace.</p>
              </div>

              <div className="dashboard-actions">
                <span className="environment-label">
                  <span className="status-dot"></span>
                  SENTINALX Console
                </span>
                <button
                  type="button"
                  className="refresh-button"
                  onClick={loadDashboardData}
                  disabled={dashboardLoading}
                >
                  {dashboardLoading ? 'Refreshing...' : '↻ Refresh Dashboard'}
                </button>
              </div>
            </section>
            {lastRefreshed && (
              <p className="card-note">Last refreshed: {lastRefreshed.toLocaleTimeString()}</p>
            )}
            {dashboardError && (
              <p className="dashboard-error" role="alert">
                {dashboardError}
              </p>
            )}
            <section className="overview-grid">
              <article className="overview-card">
                <p className="card-label">Total Scans</p>
                <h2>{dashboardLoading ? '...' : totalScans}</h2>
                <p className="card-note">
                  {!apikey.trim()
                    ? 'Enter your API key in Scan Center'
                    : !historyLoaded && dashboardLoading
                    ? 'Loading scan history...'
                    : totalScans === 0
                    ? 'No scan history available'
                    : 'Recorded security assessments'}
                </p>
              </article>

              <article className="overview-card">
                <p className="card-label">Findings</p>
                <h2>{dashboardLoading ? '...' : totalFindings}</h2>
                <p className="card-note">
                  {totalScans === 0
                    ? 'Run a scan to discover findings'
                    : 'Findings in recorded scans'}
                </p>
              </article>

              <article className="overview-card">
                <p className="card-label">Scanners</p>
                <h2>{dashboardLoading ? '...' : scannerCount ?? '-'}</h2>
                <p className="card-note">
                  {scannerCount === null
                    ? 'Scanner information unavailable'
                    : 'Registered security plugins'}
                </p>
              </article>

              <article className="overview-card">
                <p className="card-label">Latest Scan</p>
                <h2 className="platform-value">
                  {dashboardLoading
                    ? 'Loading...'
                    : latestScan
                    ? String(latestScan.status ?? 'Recorded')
                        .replaceAll('_', ' ')
                        .replace(/\b\w/g, (letter) => letter.toUpperCase())
                    : 'No scans yet'}
                </h2>
                <p className="card-note">
                  {latestScan
                    ? `${latestScan.scanner ?? 'Full Pipeline'} · ${
                        latestScan.target ?? latestScan.target_url ?? 'Target unavailable'
                      }`
                    : 'Run a scan to see activity here'}
                </p>
              </article>
            </section>

            <section className="panel">
              <div className="panel-heading">
                <div>
                  <h2>Welcome to SENTINALX</h2>
                  <p>Choose a workspace from the navigation above.</p>
                </div>
                <span className="panel-icon">SX</span>
              </div>

              <div className="workspace-grid">
                <button
                  type="button"
                  className="workspace-card"
                  onClick={() => setActivePage('scans')}
                >
                  <span className="workspace-symbol">01</span>
                  <h3>Scan Center</h3>
                  <p>Run solo domain tools or Full Scan pipeline.</p>
                  <span className="workspace-action">Explore workspace →</span>
                </button>

                <button
                  type="button"
                  className="workspace-card"
                  onClick={() => setActivePage('credentials')}
                >
                  <span className="workspace-symbol">02</span>
                  <h3>Credential Audit</h3>
                  <p>Access supported hash auditing workflows.</p>
                  <span className="workspace-action">Explore workspace →</span>
                </button>

                <button
                  type="button"
                  className="workspace-card"
                  onClick={() => setActivePage('history')}
                >
                  <span className="workspace-symbol">03</span>
                  <h3>Scan History</h3>
                  <p>Review past assessments and compare results.</p>
                  <span className="workspace-action">Explore workspace →</span>
                </button>
              </div>
            </section>
          </>
        )}

        {activePage === 'scans' && (
          <section className="panel scan-panel">
            <div className="panel-heading">
              <div>
                <p className="eyebrow">SECURITY OPERATIONS</p>
                <h1>Scan Center</h1>
                <p>Select a specific tool grouped by security domain or run the Full Scan pipeline.</p>
              </div>
            </div>

            {/* Grouped Domain Tool Selector */}
            {Object.entries(groupedTools).map(([cat, tools]) => (
              <div key={cat} className="domain-section">
                <div className="domain-title">{DOMAIN_NAMES[cat] || cat}</div>
                <div className="tool-selector-grid">
                  {tools.map((tool) => {
                    const isSelected = scanMode === 'single' && scanner === tool.name
                    return (
                      <button
                        key={tool.name}
                        type="button"
                        className={`tool-card ${isSelected ? 'active' : ''}`}
                        onClick={() => handleSelectTool(tool)}
                      >
                        <div className="tool-card-top">
                          <span className="tool-card-name">{tool.name.toUpperCase()}</span>
                          <span className="tool-card-badge">{tool.target_type}</span>
                        </div>
                        <span className="tool-card-domain">
                          {tool.scan_types?.length ? `${tool.scan_types.length} profiles` : 'Solo'}
                        </span>
                      </button>
                    )
                  })}
                </div>
              </div>
            ))}

            {/* Full Scan Pipeline Section */}
            <div className="domain-section">
              <div className="domain-title">Automated Orchestration</div>
              <div className="tool-selector-grid">
                <button
                  type="button"
                  className={`tool-card pipeline-card ${scanMode === 'full' ? 'active' : ''}`}
                  onClick={handleSelectFullScan}
                >
                  <div className="tool-card-top">
                    <span className="tool-card-name">FULL SCAN PIPELINE</span>
                    <span className="tool-card-badge">ALL TOOLS</span>
                  </div>
                  <span className="tool-card-domain">Chains hping3, nmap, whatweb, nikto, nuclei</span>
                </button>
              </div>
            </div>

            <form className="scan-form" onSubmit={handleScanSubmit}>
              {scanMode === 'single' && (
                <>
                  <label>
                    Selected Solo Tool
                    <input type="text" value={scanner.toUpperCase()} readOnly />
                  </label>

                  <label>
                    Scan Profile ({scanner})
                    <select
                      value={scanType}
                      onChange={(event) => setScanType(event.target.value)}
                    >
                      {availableScanTypes.map((type) => (
                        <option key={type} value={type}>
                          {type}
                        </option>
                      ))}
                    </select>
                  </label>

                  {/* Advanced Options for Tcpdump */}
                  {scanner === 'tcpdump' && (
                    <>
                      <label>
                        Packet Count (-c)
                        <input
                          type="number"
                          placeholder="50"
                          value={tcpdumpCount}
                          onChange={(e) => setTcpdumpCount(e.target.value)}
                        />
                      </label>
                      <label>
                        Network Interface (-i)
                        <input
                          type="text"
                          placeholder="eth0 or lo"
                          value={tcpdumpInterface}
                          onChange={(e) => setTcpdumpInterface(e.target.value)}
                        />
                      </label>
                      <label>
                        Filter Expression
                        <input
                          type="text"
                          placeholder="port 80 or icmp"
                          value={tcpdumpExpression}
                          onChange={(e) => setTcpdumpExpression(e.target.value)}
                        />
                      </label>
                    </>
                  )}

                  {/* Advanced Options for Enum4linux */}
                  {scanner === 'enum4linux' && (
                    <>
                      <label>
                        Username (-u)
                        <input
                          type="text"
                          placeholder="administrator"
                          value={enumUsername}
                          onChange={(e) => setEnumUsername(e.target.value)}
                        />
                      </label>
                      <label>
                        Password (-p)
                        <input
                          type="password"
                          placeholder="password123"
                          value={enumPassword}
                          onChange={(e) => setEnumPassword(e.target.value)}
                        />
                      </label>
                      <label>
                        RID Range (-R)
                        <input
                          type="text"
                          placeholder="500-550,1000-1050"
                          value={enumRidRange}
                          onChange={(e) => setEnumRidRange(e.target.value)}
                        />
                      </label>
                    </>
                  )}
                </>
              )}

              <label>
                Authorized target
                <input
                  type="text"
                  value={target}
                  onChange={(event) => setTarget(event.target.value)}
                  placeholder={
                    scanMode === 'full'
                      ? '127.0.0.1 or example.com'
                      : selectedScannerObj?.target_type === 'web'
                      ? 'http://127.0.0.1:8000'
                      : selectedScannerObj?.name === 'tcpdump'
                      ? 'lo or eth0'
                      : '127.0.0.1'
                  }
                  required
                />
              </label>

              <label>
                API key
                <input
                  type="password"
                  value={apikey}
                  onChange={(event) => handleApiKeyChange(event.target.value)}
                  placeholder="Enter SENTINALX_API_KEY"
                  autoComplete="off"
                  required
                />
              </label>

              {error && <p role="alert">{error}</p>}

              <button type="submit" disabled={loading}>
                {loading
                  ? scanMode === 'full'
                    ? 'Running Full Scan Pipeline…'
                    : `Running ${scanner.toUpperCase()}…`
                  : scanMode === 'full'
                  ? 'Launch Full Scan Pipeline'
                  : `Run Solo ${scanner.toUpperCase()} Scan`}
              </button>
            </form>

            {scanResult && (
              <div className="history-details">
                <div className="history-panel-heading">
                  <h2>
                    Findings ({extractedFindings.length}) · Status:{' '}
                    {scanResult?.result?.status || scanResult?.status || 'COMPLETED'}
                  </h2>
                  <button type="button" onClick={() => setShowRawJson((prev) => !prev)}>
                    {showRawJson ? 'Hide Raw JSON' : 'Show Raw JSON'}
                  </button>
                </div>

                {extractedFindings.length > 0 ? (
                  <div className="history-records">
                    {extractedFindings.map((f, idx) => (
                      <article className="history-item" key={f.finding_id || f.id || idx}>
                        <div className="history-record-top">
                          <div>
                            <span className="history-id">
                              {(f.scanner || scanner).toUpperCase()} ·{' '}
                              {f.finding_id || f.id || `#${idx + 1}`}
                            </span>
                            <h3>{f.title}</h3>
                          </div>
                          <span
                            className={`history-status status-${String(
                              f.severity || 'info'
                            ).toLowerCase()}`}
                          >
                            {f.severity || 'Info'}
                          </span>
                        </div>
                        <p>{f.description}</p>
                        {f.recommendation && (
                          <p className="card-note">
                            <strong>Remediation:</strong> {f.recommendation}
                          </p>
                        )}
                      </article>
                    ))}
                  </div>
                ) : (
                  <p className="history-muted">No security findings reported for this scan.</p>
                )}

                {showRawJson && (
                  <pre className="scan-result">{JSON.stringify(scanResult, null, 2)}</pre>
                )}
              </div>
            )}
          </section>
        )}

        {activePage === 'credentials' && (
          <section className="panel credential-page">
            <div className="panel-heading">
              <div>
                <span className="eyebrow">SECURITY OPERATIONS</span>
                <h1>Credential Audit</h1>
                <p>Inspect authorized hashes and run credential-security checks.</p>
              </div>
            </div>
            <form className="scan-form" onSubmit={handleCredentialSubmit}>
              <div className="form-group">
                <label htmlFor="credentialType">Audit type</label>
                <select
                  id="credentialType"
                  value={credentialType}
                  onChange={(event) => {
                    setCredentialType(event.target.value)
                    setCredentialError('')
                    setCredentialResult(null)
                  }}
                >
                  <option value="hash_identification">Hash identification</option>
                  <option value="hashcat">Hashcat audit</option>
                  <option value="john">John the Ripper audit</option>
                </select>
              </div>
              <div className="form-group">
                <label htmlFor="credentialTarget">Target / description</label>
                <input
                  id="credentialTarget"
                  value={credentialTarget}
                  onChange={(event) => setCredentialTarget(event.target.value)}
                  placeholder="Describe the authorized audit"
                  required
                />
              </div>
              {credentialType !== 'hash_identification' && (
                <>
                  <div className="form-group">
                    <label htmlFor="hashFile">Hash file path</label>
                    <input
                      id="hashFile"
                      value={hashfile}
                      onChange={(event) => setHashFile(event.target.value)}
                      placeholder="data/credential_inputs/hashes.txt"
                      required
                    />
                  </div>
                  <div className="form-group">
                    <label htmlFor="wordlist">Wordlist path</label>
                    <input
                      id="wordlist"
                      value={wordlist}
                      onChange={(event) => setWordlist(event.target.value)}
                      placeholder="data/credential_inputs/wordlist.txt"
                      required
                    />
                  </div>
                </>
              )}
              {credentialType === 'hashcat' && (
                <div className="form-group">
                  <label htmlFor="hashmode">Hashcat Mode</label>
                  <input
                    id="hashmode"
                    type="number"
                    min="0"
                    value={hashmode}
                    onChange={(event) => setHashMode(event.target.value)}
                    placeholder="0"
                    required
                  />
                  <p className="field-help">
                    Enter the Hashcat mode appropriate for your authorized hash audit.
                  </p>
                </div>
              )}
              <button type="submit" disabled={credentialLoading}>
                {credentialLoading ? 'Running audit…' : 'Run audit'}
              </button>
            </form>
            {credentialError && (
              <p className="history-error" role="alert">
                {credentialError}
              </p>
            )}
            {credentialResult && (
              <section className="history-details">
                <h2>Audit Results</h2>
                <pre className="scan-result">{JSON.stringify(credentialResult, null, 2)}</pre>
              </section>
            )}
          </section>
        )}

        {activePage === 'history' && (
          <section className="panel history-page">
            <div className="panel-heading">
              <div>
                <span className="eyebrow">SECURITY OPERATIONS</span>
                <h1>Scan History</h1>
                <p>Review past scans, inspect findings, and compare results.</p>
              </div>
              <button type="button" onClick={loadScanHistory} disabled={historyLoading}>
                {historyLoading ? 'Loading...' : 'Refresh History'}
              </button>
            </div>
            {historyError && (
              <p className="history-error" role="alert">
                {historyError}
              </p>
            )}
            {historyLoading && <p className="history-muted">Loading scan records...</p>}
            {!historyLoading && !historyError && history.length === 0 && (
              <div className="history-empty">
                <h3>No scans recorded yet</h3>
                <p>Run a scan from Scan Center to populate your history.</p>
              </div>
            )}
            {history.length > 0 && (
              <>
                <div className="history-summary">
                  <div>
                    <span>Total records</span>
                    <strong>{history.length}</strong>
                  </div>
                  <div>
                    <span>Completed</span>
                    <strong>
                      {
                        history.filter((scan) => {
                          const status = String(scan.status ?? '').toLowerCase()
                          return status === 'completed' || status === 'success'
                        }).length
                      }
                    </strong>
                  </div>
                  <div>
                    <span>With errors</span>
                    <strong>{history.filter((scan) => Boolean(scan.error)).length}</strong>
                  </div>
                </div>
                <div className="history-records">
                  {history.map((scan, index) => (
                    <article className="history-item" key={scan.id ?? scan.scan_id ?? index}>
                      <div className="history-record-top">
                        <div>
                          <span className="history-id">
                            SCAN #{scan.id ?? scan.scan_id ?? '—'}
                          </span>
                          <h3>{scan.target ?? scan.target_url ?? 'Unknown target'}</h3>
                        </div>
                        <span
                          className={`history-status status-${String(
                            scan.status ?? 'unknown'
                          ).toLowerCase()}`}
                        >
                          {scan.status ?? 'Unknown'}
                        </span>
                      </div>
                      <div className="history-metadata">
                        <div>
                          <span>Scanner</span>
                          <strong>{scan.scanner ?? scan.tool ?? 'Full Pipeline'}</strong>
                        </div>
                        <div>
                          <span>Scan type</span>
                          <strong>{scan.scan_type ?? 'full'}</strong>
                        </div>
                        <div>
                          <span>Date</span>
                          <strong>{scan.timestamp ?? 'Unknown'}</strong>
                        </div>
                        <div>
                          <span>Duration</span>
                          <strong>{scan.duration ?? scan.total_duration ?? 'Unknown'}</strong>
                        </div>
                      </div>
                      <div className="history-record-actions">
                        <button
                          type="button"
                          onClick={() => loadScanDetails(scan.id ?? scan.scan_id)}
                        >
                          View details
                        </button>
                        <label className="history-select">
                          <input
                            type="checkbox"
                            checked={
                              String(comparisonIds.previous_id) ===
                                String(scan.id ?? scan.scan_id) ||
                              String(comparisonIds.current_id) === String(scan.id ?? scan.scan_id)
                            }
                            onChange={(event) => {
                              const checked = event.target.checked
                              const scanId = scan.id ?? scan.scan_id
                              if (!checked) {
                                setComparisonIds((ids) => ({
                                  previous_id:
                                    String(ids.previous_id) === String(scanId)
                                      ? ''
                                      : ids.previous_id,
                                  current_id:
                                    String(ids.current_id) === String(scanId) ? '' : ids.current_id,
                                }))
                                setComparisonResult(null)
                                setComparisonError('')
                                return
                              }
                              setComparisonIds((ids) => {
                                if (!ids.previous_id) {
                                  return { ...ids, previous_id: String(scanId) }
                                }
                                if (!ids.current_id) {
                                  return { ...ids, current_id: String(scanId) }
                                }
                                return { previous_id: String(scanId), current_id: '' }
                              })
                              setComparisonResult(null)
                              setComparisonError('')
                            }}
                          />
                          Select to compare
                        </label>
                      </div>
                    </article>
                  ))}
                </div>
                <section className="history-comparison">
                  <div>
                    <h2>Compare scans</h2>
                    <p>Select two scans above, then compare their findings.</p>
                  </div>
                  <div className="comparison-selected">
                    <span>Previous: {comparisonIds.previous_id || 'Not selected'}</span>
                    <span>Current: {comparisonIds.current_id || 'Not selected'}</span>
                  </div>
                  <button
                    type="button"
                    onClick={compareScanHistory}
                    disabled={!comparisonIds.previous_id || !comparisonIds.current_id}
                  >
                    Compare Selected Scans
                  </button>
                  {comparisonError && (
                    <p className="history-error" role="alert">
                      {comparisonError}
                    </p>
                  )}
                  {comparisonResult && (
                    <pre className="scan-result">{JSON.stringify(comparisonResult, null, 2)}</pre>
                  )}
                </section>
              </>
            )}
            {detailsLoading && <p className="history-muted">Loading scan details....</p>}
            {selectedScan && (
              <section className="history-details">
                <div className="history-panel-heading">
                  <h2>Scan details - #{selectedScan.id ?? selectedScan.scan_id ?? '-'}</h2>
                  <button type="button" onClick={() => setSelectedScan(null)}>
                    Close
                  </button>
                </div>
                <pre className="scan-result">{JSON.stringify(selectedScan, null, 2)}</pre>
              </section>
            )}
          </section>
        )}
      </main>
    </div>
  )
}

export default App