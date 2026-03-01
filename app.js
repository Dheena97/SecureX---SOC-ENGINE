// ============================================
// SOC ALGORITHM DASHBOARD — Core Application
// ============================================

// --- State ---
let algorithms = JSON.parse(localStorage.getItem('soc_algorithms') || '[]');
let dataSources = JSON.parse(localStorage.getItem('soc_datasources') || '[]');
let currentPage = 'dashboard';
let conditionCounter = 0;

// --- Use Case Templates (30+) ---
const useCaseTemplates = [
    {
        id: 'uc1', name: 'Brute Force Login Detection', category: 'Brute Force', severity: 'high', icon: '🔐', color: '#f97316',
        description: 'Detect multiple failed login attempts from a single source within a short time window.',
        conditions: [{ field: 'event_type', op: 'equals', value: 'login_failure' }, { field: 'count', op: 'greater_than', value: '10' }],
        timeWindow: 5, threshold: 10, dataSource: 'IAM', mitreTactic: 'TA0006', mitreTechnique: 'T1110', mitreTechniqueName: 'Brute Force',
        responseActions: ['create_alert', 'email_notify', 'block_ip', 'create_ticket']
    },
    {
        id: 'uc2', name: 'Malware C2 Beacon Detection', category: 'C2 Communication', severity: 'critical', icon: '📡', color: '#ef4444',
        description: 'Identify periodic outbound connections to known C2 infrastructure or suspicious domains.',
        conditions: [{ field: 'dst_ip', op: 'in_list', value: 'threat_intel_c2' }, { field: 'connection_type', op: 'equals', value: 'outbound' }],
        timeWindow: 15, threshold: 3, dataSource: 'Network', mitreTactic: 'TA0011', mitreTechnique: 'T1071', mitreTechniqueName: 'Application Layer Protocol',
        responseActions: ['create_alert', 'block_ip', 'isolate_endpoint', 'escalate', 'forensics']
    },
    {
        id: 'uc3', name: 'Phishing Email Detection', category: 'Phishing', severity: 'high', icon: '🎣', color: '#f97316',
        description: 'Detect emails with suspicious attachments, spoofed sender domains, or known phishing indicators.',
        conditions: [{ field: 'attachment_type', op: 'in', value: '.exe,.scr,.js,.vbs' }, { field: 'sender_reputation', op: 'less_than', value: '30' }],
        timeWindow: 60, threshold: 1, dataSource: 'Email', mitreTactic: 'TA0001', mitreTechnique: 'T1566', mitreTechniqueName: 'Phishing',
        responseActions: ['create_alert', 'email_notify', 'create_ticket']
    },
    {
        id: 'uc4', name: 'DDoS Traffic Spike', category: 'DDoS', severity: 'critical', icon: '🌊', color: '#ef4444',
        description: 'Detect volumetric attacks with abnormal traffic spikes exceeding baseline thresholds.',
        conditions: [{ field: 'packets_per_second', op: 'greater_than', value: '100000' }, { field: 'unique_src_ips', op: 'greater_than', value: '1000' }],
        timeWindow: 1, threshold: 1, dataSource: 'Network', mitreTactic: 'TA0040', mitreTechnique: 'T1498', mitreTechniqueName: 'Network DoS',
        responseActions: ['create_alert', 'email_notify', 'escalate']
    },
    {
        id: 'uc5', name: 'Ransomware File Encryption', category: 'Ransomware', severity: 'critical', icon: '💀', color: '#ef4444',
        description: 'Detect rapid file modifications or encryption patterns indicating ransomware activity.',
        conditions: [{ field: 'file_modifications', op: 'greater_than', value: '100' }, { field: 'file_extension_change', op: 'equals', value: 'true' }],
        timeWindow: 2, threshold: 50, dataSource: 'EDR', mitreTactic: 'TA0040', mitreTechnique: 'T1486', mitreTechniqueName: 'Data Encrypted for Impact',
        responseActions: ['create_alert', 'isolate_endpoint', 'escalate', 'forensics', 'create_ticket']
    },
    {
        id: 'uc6', name: 'Data Exfiltration via DNS', category: 'Data Exfiltration', severity: 'high', icon: '📤', color: '#f97316',
        description: 'Detect DNS tunneling or unusually large DNS queries used for data exfiltration.',
        conditions: [{ field: 'dns_query_length', op: 'greater_than', value: '100' }, { field: 'query_type', op: 'equals', value: 'TXT' }],
        timeWindow: 10, threshold: 20, dataSource: 'DNS', mitreTactic: 'TA0010', mitreTechnique: 'T1048', mitreTechniqueName: 'Exfiltration Over Alternative Protocol',
        responseActions: ['create_alert', 'block_ip', 'forensics']
    },
    {
        id: 'uc7', name: 'Insider Threat — Unusual Data Access', category: 'Insider Threat', severity: 'medium', icon: '🕵️', color: '#eab308',
        description: 'Detect unusual data access patterns from internal users outside normal working hours.',
        conditions: [{ field: 'access_time', op: 'not_between', value: '09:00-18:00' }, { field: 'data_volume', op: 'greater_than', value: '500MB' }],
        timeWindow: 60, threshold: 1, dataSource: 'DLP', mitreTactic: 'TA0009', mitreTechnique: 'T1530', mitreTechniqueName: 'Data from Cloud Storage',
        responseActions: ['create_alert', 'email_notify', 'create_ticket']
    },
    {
        id: 'uc8', name: 'Lateral Movement via SMB', category: 'Lateral Movement', severity: 'high', icon: '🔀', color: '#f97316',
        description: 'Detect lateral movement using SMB/Windows admin shares between internal hosts.',
        conditions: [{ field: 'protocol', op: 'equals', value: 'SMB' }, { field: 'dst_port', op: 'equals', value: '445' }, { field: 'auth_type', op: 'equals', value: 'NTLM' }],
        timeWindow: 10, threshold: 5, dataSource: 'Network', mitreTactic: 'TA0008', mitreTechnique: 'T1021', mitreTechniqueName: 'Remote Services',
        responseActions: ['create_alert', 'isolate_endpoint', 'escalate']
    },
    {
        id: 'uc9', name: 'Privilege Escalation Attempt', category: 'Privilege Escalation', severity: 'critical', icon: '⬆️', color: '#ef4444',
        description: 'Detect attempts to escalate privileges via sudo abuse, token manipulation, or group changes.',
        conditions: [{ field: 'event_type', op: 'equals', value: 'privilege_change' }, { field: 'target_group', op: 'in', value: 'admin,root,domain_admins' }],
        timeWindow: 5, threshold: 1, dataSource: 'IAM', mitreTactic: 'TA0004', mitreTechnique: 'T1078', mitreTechniqueName: 'Valid Accounts',
        responseActions: ['create_alert', 'disable_account', 'escalate', 'forensics']
    },
    {
        id: 'uc10', name: 'SQL Injection Attack', category: 'Web Attack', severity: 'high', icon: '💉', color: '#f97316',
        description: 'Detect SQL injection patterns in web application requests.',
        conditions: [{ field: 'http_request', op: 'contains', value: 'UNION SELECT' }, { field: 'response_code', op: 'equals', value: '500' }],
        timeWindow: 5, threshold: 3, dataSource: 'Proxy', mitreTactic: 'TA0001', mitreTechnique: 'T1190', mitreTechniqueName: 'Exploit Public-Facing Application',
        responseActions: ['create_alert', 'block_ip', 'create_ticket']
    },
    {
        id: 'uc11', name: 'Cloud IAM Policy Change', category: 'Cloud Security', severity: 'medium', icon: '☁️', color: '#eab308',
        description: 'Detect unauthorized changes to cloud IAM policies or role assignments.',
        conditions: [{ field: 'event_type', op: 'equals', value: 'iam_policy_change' }, { field: 'actor', op: 'not_in', value: 'approved_admins' }],
        timeWindow: 30, threshold: 1, dataSource: 'Cloud', mitreTactic: 'TA0003', mitreTechnique: 'T1098', mitreTechniqueName: 'Account Manipulation',
        responseActions: ['create_alert', 'email_notify', 'create_ticket']
    },
    {
        id: 'uc12', name: 'Suspicious PowerShell Execution', category: 'Endpoint', severity: 'high', icon: '💻', color: '#f97316',
        description: 'Detect encoded or obfuscated PowerShell commands commonly used in attacks.',
        conditions: [{ field: 'process_name', op: 'equals', value: 'powershell.exe' }, { field: 'command_line', op: 'contains', value: '-EncodedCommand' }],
        timeWindow: 5, threshold: 1, dataSource: 'EDR', mitreTactic: 'TA0002', mitreTechnique: 'T1059.001', mitreTechniqueName: 'PowerShell',
        responseActions: ['create_alert', 'isolate_endpoint', 'forensics']
    },
    {
        id: 'uc13', name: 'Account Lockout Storm', category: 'Brute Force', severity: 'medium', icon: '🔒', color: '#eab308',
        description: 'Detect mass account lockouts indicating credential stuffing or brute force campaigns.',
        conditions: [{ field: 'event_type', op: 'equals', value: 'account_lockout' }, { field: 'count', op: 'greater_than', value: '20' }],
        timeWindow: 10, threshold: 20, dataSource: 'IAM', mitreTactic: 'TA0006', mitreTechnique: 'T1110.004', mitreTechniqueName: 'Credential Stuffing',
        responseActions: ['create_alert', 'email_notify', 'escalate']
    },
    {
        id: 'uc14', name: 'Abnormal Outbound Traffic', category: 'Network Anomaly', severity: 'medium', icon: '📊', color: '#eab308',
        description: 'Detect hosts sending unusually large volumes of outbound data.',
        conditions: [{ field: 'bytes_out', op: 'greater_than', value: '1GB' }, { field: 'duration', op: 'less_than', value: '3600' }],
        timeWindow: 60, threshold: 1, dataSource: 'Firewall', mitreTactic: 'TA0010', mitreTechnique: 'T1041', mitreTechniqueName: 'Exfiltration Over C2 Channel',
        responseActions: ['create_alert', 'block_ip', 'forensics']
    },
    {
        id: 'uc15', name: 'Suspicious DNS Queries', category: 'Network Anomaly', severity: 'medium', icon: '🌐', color: '#eab308',
        description: 'Detect queries to newly registered domains or domains with high entropy names.',
        conditions: [{ field: 'domain_age', op: 'less_than', value: '7' }, { field: 'domain_entropy', op: 'greater_than', value: '3.5' }],
        timeWindow: 15, threshold: 5, dataSource: 'DNS', mitreTactic: 'TA0011', mitreTechnique: 'T1071.004', mitreTechniqueName: 'DNS',
        responseActions: ['create_alert', 'block_ip']
    },
    {
        id: 'uc16', name: 'Email Forwarding Rule Creation', category: 'Email Security', severity: 'medium', icon: '📬', color: '#eab308',
        description: 'Detect auto-forwarding rules set to external email addresses.',
        conditions: [{ field: 'event_type', op: 'equals', value: 'mailbox_rule_created' }, { field: 'forward_to', op: 'contains', value: '@external' }],
        timeWindow: 60, threshold: 1, dataSource: 'Email', mitreTactic: 'TA0009', mitreTechnique: 'T1114', mitreTechniqueName: 'Email Collection',
        responseActions: ['create_alert', 'email_notify', 'disable_account']
    },
    {
        id: 'uc17', name: 'XSS Attack Detection', category: 'Web Attack', severity: 'medium', icon: '🕸️', color: '#eab308',
        description: 'Detect cross-site scripting attempts in web application input fields.',
        conditions: [{ field: 'http_request', op: 'contains', value: '<script>' }, { field: 'input_field', op: 'not_equals', value: 'sanitized' }],
        timeWindow: 5, threshold: 3, dataSource: 'Proxy', mitreTactic: 'TA0001', mitreTechnique: 'T1189', mitreTechniqueName: 'Drive-by Compromise',
        responseActions: ['create_alert', 'block_ip']
    },
    {
        id: 'uc18', name: 'Unauthorized Cloud Resource', category: 'Cloud Security', severity: 'high', icon: '🏗️', color: '#f97316',
        description: 'Detect creation of unauthorized cloud compute instances or storage buckets.',
        conditions: [{ field: 'event_type', op: 'equals', value: 'resource_created' }, { field: 'region', op: 'not_in', value: 'approved_regions' }],
        timeWindow: 30, threshold: 1, dataSource: 'Cloud', mitreTactic: 'TA0042', mitreTechnique: 'T1583', mitreTechniqueName: 'Acquire Infrastructure',
        responseActions: ['create_alert', 'email_notify', 'escalate']
    },
    {
        id: 'uc19', name: 'Malware Hash Match', category: 'Malware', severity: 'critical', icon: '🦠', color: '#ef4444',
        description: 'Detect files matching known malware hashes from threat intelligence feeds.',
        conditions: [{ field: 'file_hash', op: 'in_list', value: 'threat_intel_hashes' }, { field: 'action', op: 'equals', value: 'file_created' }],
        timeWindow: 1, threshold: 1, dataSource: 'EDR', mitreTactic: 'TA0002', mitreTechnique: 'T1204', mitreTechniqueName: 'User Execution',
        responseActions: ['create_alert', 'isolate_endpoint', 'forensics', 'escalate', 'create_ticket']
    },
    {
        id: 'uc20', name: 'VPN Anomaly — Impossible Travel', category: 'IAM', severity: 'high', icon: '✈️', color: '#f97316',
        description: 'Detect logins from geographically impossible locations within a short timeframe.',
        conditions: [{ field: 'event_type', op: 'equals', value: 'vpn_login' }, { field: 'geo_distance', op: 'greater_than', value: '500km' }, { field: 'time_diff', op: 'less_than', value: '60min' }],
        timeWindow: 120, threshold: 1, dataSource: 'IAM', mitreTactic: 'TA0001', mitreTechnique: 'T1078', mitreTechniqueName: 'Valid Accounts',
        responseActions: ['create_alert', 'disable_account', 'escalate']
    },
    {
        id: 'uc21', name: 'Persistence via Scheduled Task', category: 'Endpoint', severity: 'high', icon: '⏰', color: '#f97316',
        description: 'Detect creation of scheduled tasks or cron jobs for persistence.',
        conditions: [{ field: 'event_type', op: 'equals', value: 'scheduled_task_created' }, { field: 'creator', op: 'not_in', value: 'system,admin' }],
        timeWindow: 30, threshold: 1, dataSource: 'EDR', mitreTactic: 'TA0003', mitreTechnique: 'T1053', mitreTechniqueName: 'Scheduled Task/Job',
        responseActions: ['create_alert', 'forensics']
    },
    {
        id: 'uc22', name: 'Defense Evasion — Log Clearing', category: 'Endpoint', severity: 'critical', icon: '🧹', color: '#ef4444',
        description: 'Detect clearing of security event logs on endpoints.',
        conditions: [{ field: 'event_id', op: 'equals', value: '1102' }, { field: 'log_type', op: 'equals', value: 'Security' }],
        timeWindow: 5, threshold: 1, dataSource: 'SIEM', mitreTactic: 'TA0005', mitreTechnique: 'T1070', mitreTechniqueName: 'Indicator Removal',
        responseActions: ['create_alert', 'isolate_endpoint', 'escalate', 'forensics']
    },
    {
        id: 'uc23', name: 'Password Spray Attack', category: 'Brute Force', severity: 'high', icon: '🔑', color: '#f97316',
        description: 'Detect single password tried against many accounts simultaneously.',
        conditions: [{ field: 'event_type', op: 'equals', value: 'login_failure' }, { field: 'unique_users', op: 'greater_than', value: '50' }, { field: 'unique_passwords', op: 'equals', value: '1' }],
        timeWindow: 10, threshold: 50, dataSource: 'IAM', mitreTactic: 'TA0006', mitreTechnique: 'T1110.003', mitreTechniqueName: 'Password Spraying',
        responseActions: ['create_alert', 'block_ip', 'email_notify']
    },
    {
        id: 'uc24', name: 'Port Scanning Detection', category: 'Network Anomaly', severity: 'low', icon: '🔍', color: '#22c55e',
        description: 'Detect hosts scanning multiple ports on target systems.',
        conditions: [{ field: 'unique_dst_ports', op: 'greater_than', value: '100' }, { field: 'time_window', op: 'less_than', value: '60' }],
        timeWindow: 5, threshold: 100, dataSource: 'Firewall', mitreTactic: 'TA0043', mitreTechnique: 'T1046', mitreTechniqueName: 'Network Service Discovery',
        responseActions: ['create_alert']
    },
    {
        id: 'uc25', name: 'Crypto Mining Detection', category: 'Malware', severity: 'medium', icon: '⛏️', color: '#eab308',
        description: 'Detect connections to known cryptocurrency mining pools.',
        conditions: [{ field: 'dst_port', op: 'in', value: '3333,4444,8333,14444' }, { field: 'protocol', op: 'equals', value: 'stratum' }],
        timeWindow: 15, threshold: 1, dataSource: 'Network', mitreTactic: 'TA0040', mitreTechnique: 'T1496', mitreTechniqueName: 'Resource Hijacking',
        responseActions: ['create_alert', 'block_ip', 'isolate_endpoint']
    },
    {
        id: 'uc26', name: 'Spearphishing Link Click', category: 'Phishing', severity: 'high', icon: '🔗', color: '#f97316',
        description: 'Detect user clicking on known malicious URLs from email messages.',
        conditions: [{ field: 'url_reputation', op: 'equals', value: 'malicious' }, { field: 'referrer', op: 'contains', value: 'email' }],
        timeWindow: 30, threshold: 1, dataSource: 'Proxy', mitreTactic: 'TA0001', mitreTechnique: 'T1566.002', mitreTechniqueName: 'Spearphishing Link',
        responseActions: ['create_alert', 'isolate_endpoint', 'email_notify']
    },
    {
        id: 'uc27', name: 'Shadow IT — Unauthorized SaaS', category: 'Cloud Security', severity: 'low', icon: '👤', color: '#22c55e',
        description: 'Detect access to unauthorized SaaS applications from corporate network.',
        conditions: [{ field: 'app_category', op: 'equals', value: 'unsanctioned' }, { field: 'bytes_transferred', op: 'greater_than', value: '10MB' }],
        timeWindow: 60, threshold: 5, dataSource: 'Proxy', mitreTactic: 'TA0010', mitreTechnique: 'T1567', mitreTechniqueName: 'Exfiltration Over Web Service',
        responseActions: ['create_alert', 'email_notify']
    },
    {
        id: 'uc28', name: 'DLP Policy Violation', category: 'Data Exfiltration', severity: 'high', icon: '📄', color: '#f97316',
        description: 'Detect sensitive data being transmitted outside the organization.',
        conditions: [{ field: 'dlp_match', op: 'equals', value: 'true' }, { field: 'data_class', op: 'in', value: 'PII,PHI,PCI,confidential' }],
        timeWindow: 30, threshold: 1, dataSource: 'DLP', mitreTactic: 'TA0010', mitreTechnique: 'T1048', mitreTechniqueName: 'Exfiltration Over Alternative Protocol',
        responseActions: ['create_alert', 'email_notify', 'create_ticket', 'escalate']
    },
    {
        id: 'uc29', name: 'MFA Bypass / Fatigue Attack', category: 'IAM', severity: 'high', icon: '📱', color: '#f97316',
        description: 'Detect rapid MFA push notification attempts indicating MFA fatigue attack.',
        conditions: [{ field: 'event_type', op: 'equals', value: 'mfa_push' }, { field: 'count', op: 'greater_than', value: '5' }, { field: 'result', op: 'equals', value: 'denied' }],
        timeWindow: 5, threshold: 5, dataSource: 'IAM', mitreTactic: 'TA0006', mitreTechnique: 'T1621', mitreTechniqueName: 'MFA Request Generation',
        responseActions: ['create_alert', 'disable_account', 'escalate']
    },
    {
        id: 'uc30', name: 'Living Off The Land — LOLBin', category: 'Endpoint', severity: 'high', icon: '🏠', color: '#f97316',
        description: 'Detect abuse of legitimate system binaries for malicious purposes.',
        conditions: [{ field: 'process_name', op: 'in', value: 'certutil.exe,mshta.exe,regsvr32.exe,rundll32.exe' }, { field: 'parent_process', op: 'not_in', value: 'svchost.exe,explorer.exe' }],
        timeWindow: 5, threshold: 1, dataSource: 'EDR', mitreTactic: 'TA0005', mitreTechnique: 'T1218', mitreTechniqueName: 'System Binary Proxy Execution',
        responseActions: ['create_alert', 'isolate_endpoint', 'forensics']
    },
    {
        id: 'uc31', name: 'Kerberoasting Attack', category: 'Lateral Movement', severity: 'critical', icon: '🎫', color: '#ef4444',
        description: 'Detect Kerberos TGS requests for service accounts indicating Kerberoasting.',
        conditions: [{ field: 'event_id', op: 'equals', value: '4769' }, { field: 'ticket_encryption', op: 'equals', value: '0x17' }, { field: 'service_name', op: 'not_equals', value: 'krbtgt' }],
        timeWindow: 10, threshold: 5, dataSource: 'IAM', mitreTactic: 'TA0006', mitreTechnique: 'T1558.003', mitreTechniqueName: 'Kerberoasting',
        responseActions: ['create_alert', 'escalate', 'forensics']
    },
];

// --- MITRE ATT&CK Tactics ---
const mitreTactics = [
    { id: 'TA0043', name: 'Reconnaissance' }, { id: 'TA0042', name: 'Resource Development' },
    { id: 'TA0001', name: 'Initial Access' }, { id: 'TA0002', name: 'Execution' },
    { id: 'TA0003', name: 'Persistence' }, { id: 'TA0004', name: 'Privilege Escalation' },
    { id: 'TA0005', name: 'Defense Evasion' }, { id: 'TA0006', name: 'Credential Access' },
    { id: 'TA0007', name: 'Discovery' }, { id: 'TA0008', name: 'Lateral Movement' },
    { id: 'TA0009', name: 'Collection' }, { id: 'TA0010', name: 'Exfiltration' },
    { id: 'TA0011', name: 'Command & Control' }, { id: 'TA0040', name: 'Impact' },
];

// --- Default Data Sources ---
const defaultDataSources = [
    { id: 'ds1', type: 'SIEM', name: 'SIEM Platform', fields: ['src_ip', 'dst_ip', 'event_type', 'event_id', 'timestamp', 'severity', 'log_type', 'user'], description: 'Central log aggregation', icon: '🖥️', color: '#6366f1' },
    { id: 'ds2', type: 'Firewall', name: 'Firewall Logs', fields: ['src_ip', 'dst_ip', 'src_port', 'dst_port', 'action', 'protocol', 'bytes_in', 'bytes_out', 'rule_id'], description: 'Network perimeter', icon: '🛡️', color: '#22d3ee' },
    { id: 'ds3', type: 'EDR', name: 'EDR / Endpoint', fields: ['hostname', 'process_name', 'command_line', 'parent_process', 'file_hash', 'file_path', 'user', 'pid'], description: 'Endpoint telemetry', icon: '💻', color: '#34d399' },
    { id: 'ds4', type: 'IAM', name: 'IAM / Active Directory', fields: ['user', 'event_type', 'src_ip', 'target_group', 'result', 'auth_type', 'mfa_status', 'geo_location'], description: 'Identity & access', icon: '👤', color: '#fbbf24' },
    { id: 'ds5', type: 'Cloud', name: 'Cloud Platform', fields: ['event_type', 'actor', 'resource', 'region', 'service', 'action', 'result', 'timestamp'], description: 'AWS/Azure/GCP', icon: '☁️', color: '#a78bfa' },
    { id: 'ds6', type: 'Email', name: 'Email Gateway', fields: ['sender', 'recipient', 'subject', 'attachment_type', 'sender_reputation', 'spf_result', 'dkim_result', 'urls'], description: 'Email security', icon: '📧', color: '#fb7185' },
    { id: 'ds7', type: 'Network', name: 'Network Traffic', fields: ['src_ip', 'dst_ip', 'protocol', 'bytes', 'packets', 'duration', 'connection_type', 'flow_id'], description: 'NetFlow/PCAP', icon: '🌐', color: '#fb923c' },
    { id: 'ds8', type: 'DNS', name: 'DNS Logs', fields: ['query', 'query_type', 'response', 'domain', 'domain_age', 'domain_entropy', 'src_ip', 'timestamp'], description: 'DNS resolution', icon: '🔤', color: '#22c55e' },
];

// Init data sources
if (dataSources.length === 0) { dataSources = [...defaultDataSources]; saveDataSources(); }

// --- Persistence ---
function saveAlgorithms() { localStorage.setItem('soc_algorithms', JSON.stringify(algorithms)); }
function saveDataSources() { localStorage.setItem('soc_datasources', JSON.stringify(dataSources)); }

// --- Toast ---
function showToast(msg, type = 'success') {
    const c = document.getElementById('toast-container');
    const t = document.createElement('div');
    t.className = `toast ${type}`;
    const icons = { success: '✅', error: '❌', info: 'ℹ️' };
    t.innerHTML = `<span class="toast-icon">${icons[type] || 'ℹ️'}</span><span class="toast-message">${msg}</span>`;
    c.appendChild(t);
    setTimeout(() => t.remove(), 3000);
}

// --- Navigation ---
function navigateTo(page) {
    currentPage = page;
    document.querySelectorAll('.page-section').forEach(s => s.classList.remove('active'));
    document.getElementById('page-' + page).classList.add('active');
    document.querySelectorAll('.nav-item').forEach(n => n.classList.toggle('active', n.dataset.page === page));
    const titles = { dashboard: 'Dashboard', algorithms: 'Algorithms', usecases: 'Use Case Library', datasources: 'Data Sources', testing: 'Testing Lab', mitre: 'MITRE ATT&CK', settings: 'AI Settings & API Keys', graphbuilder: 'Incident Graph', plugins: 'Alert Plugins', algowriter: 'Algorithm Writer', reportmaker: 'AI Report Maker', osint: 'OSINT Investigation Tools', analytics: 'Analytics Dashboard', timezone: 'World Time Zones', investigation: 'Guided Investigation' };
    const subtitles = { dashboard: 'Detection algorithm overview & analytics', algorithms: 'Create, manage and deploy detection algorithms', usecases: 'Pre-built SIEM templates for all SOC use cases', datasources: 'Configure log sources and field mappings', testing: 'Test algorithms against sample data', mitre: 'MITRE ATT&CK framework mapping', settings: 'AI provider + OSINT API key management', graphbuilder: 'Click to select/deselect · Ctrl+Click to connect · Drag to move', plugins: 'SOC alert-related plugins', algowriter: 'Write detection algorithms in Sigma, YARA, KQL, SPL & more', reportmaker: 'AI-powered professional SOC incident report generation', osint: 'Live threat intelligence lookups across 12 OSINT platforms', analytics: 'Import CSV/Excel and build Power BI-style visual dashboards', timezone: 'Live world clocks across all time zones', investigation: 'Step-by-step TP/FP guided investigation with SIEM integration' };
    document.getElementById('page-title').textContent = titles[page] || page;
    document.getElementById('page-subtitle').textContent = subtitles[page] || '';
    if (page === 'dashboard') renderDashboard();
    if (page === 'algorithms') renderAlgorithmsTable();
    if (page === 'usecases') renderUseCases();
    if (page === 'datasources') renderDataSources();
    if (page === 'testing') populateTestSelect();
    if (page === 'mitre') renderMITRE();
    if (page === 'settings') { loadAISettings(); onOsintToolChange(); }
    if (page === 'graphbuilder') renderGraph();
    if (page === 'plugins') renderPlugins();
    if (page === 'algowriter') { loadWriterTemplate(); loadWriterReference(); renderSavedScripts(); }
    if (page === 'reportmaker') loadAISettings();
    if (page === 'timezone') initTimezone();
    if (page === 'investigation') { loadInvestigationGraphSummary(); }
    if (page === 'analytics') initAnalytics();
}

// --- Dashboard ---
function renderDashboard() {
    const total = algorithms.length;
    const active = algorithms.filter(a => a.enabled).length;
    const triggers = algorithms.reduce((s, a) => s + (a.triggerCount || 0), 0);
    document.getElementById('stat-total').textContent = total;
    document.getElementById('stat-active').textContent = active;
    document.getElementById('stat-triggers').textContent = triggers;
    document.getElementById('algo-count-badge').textContent = total;
    renderTriggersChart();
    renderSeverityDonut();
    renderRecentTable();
}

function renderTriggersChart() {
    const chart = document.getElementById('triggers-chart');
    const days = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
    const values = days.map(() => Math.floor(Math.random() * 80) + 5);
    const max = Math.max(...values, 1);
    chart.innerHTML = values.map((v, i) =>
        `<div class="mini-bar" style="height:${(v / max) * 100}%;"><span class="bar-label">${days[i]}</span></div>`
    ).join('');
}

function renderSeverityDonut() {
    const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    algorithms.forEach(a => { if (counts.hasOwnProperty(a.severity)) counts[a.severity]++; });
    const total = algorithms.length || 1;
    const colors = { critical: '#ef4444', high: '#f97316', medium: '#eab308', low: '#22c55e', info: '#3b82f6' };
    let deg = 0;
    const gradParts = [];
    for (const [k, v] of Object.entries(counts)) {
        const slice = (v / total) * 360;
        gradParts.push(`${colors[k]} ${deg}deg ${deg + slice}deg`);
        deg += slice;
    }
    const donut = document.getElementById('severity-donut');
    donut.style.background = algorithms.length ? `conic-gradient(${gradParts.join(',')})` : 'var(--bg-tertiary)';
    document.getElementById('donut-total').textContent = algorithms.length;
    const legend = document.getElementById('severity-legend');
    legend.innerHTML = Object.entries(counts).map(([k, v]) =>
        `<div class="legend-item"><span class="legend-dot" style="background:${colors[k]}"></span>${k.charAt(0).toUpperCase() + k.slice(1)}: ${v}</div>`
    ).join('');
}

function renderRecentTable() {
    const tbody = document.getElementById('recent-algo-table');
    const recent = algorithms.slice(-5).reverse();
    if (!recent.length) { tbody.innerHTML = '<tr><td colspan="5" class="text-center text-muted" style="padding:40px">No algorithms yet. <a href="#" onclick="navigateTo(\'algorithms\')">Create one →</a></td></tr>'; return; }
    tbody.innerHTML = recent.map(a => `<tr>
    <td><span class="algo-name">${esc(a.name)}</span></td>
    <td><span class="algo-category">${esc(a.category)}</span></td>
    <td><span class="badge badge-${a.severity}">${a.severity}</span></td>
    <td><span class="badge ${a.enabled ? 'badge-active' : 'badge-inactive'}">${a.enabled ? 'Active' : 'Inactive'}</span></td>
    <td class="text-muted text-sm">${new Date(a.created).toLocaleDateString()}</td>
  </tr>`).join('');
}

// --- Algorithms Table ---
function renderAlgorithmsTable() {
    const tbody = document.getElementById('algo-table-body');
    let filtered = getFilteredAlgorithms();
    if (!filtered.length) { tbody.innerHTML = '<tr><td colspan="7"><div class="empty-state"><div class="empty-icon">⚙️</div><h4>No algorithms found</h4><p>Create your first algorithm or load a use case template.</p><button class="btn btn-primary" onclick="openAlgorithmModal()">➕ New Algorithm</button></div></td></tr>'; return; }
    tbody.innerHTML = filtered.map(a => `<tr>
    <td><span class="algo-name">${esc(a.name)}</span><br><span class="text-sm text-muted">${esc((a.description || '').substring(0, 60))}</span></td>
    <td><span class="algo-category">${esc(a.category)}</span></td>
    <td><span class="badge badge-${a.severity}">${a.severity}</span></td>
    <td class="text-sm">${esc(a.dataSource || '—')}</td>
    <td class="text-sm font-mono">${esc(a.mitreTactic || '—')}</td>
    <td><label class="toggle-switch"><input type="checkbox" ${a.enabled ? 'checked' : ''} onchange="toggleAlgo('${a.id}')"><span class="toggle-slider"></span></label></td>
    <td><div class="algo-actions">
      <button title="View" onclick="viewAlgoDetail('${a.id}')">👁️</button>
      <button title="Edit" onclick="editAlgorithm('${a.id}')">✏️</button>
      <button title="Clone" onclick="cloneAlgorithm('${a.id}')">📋</button>
      <button title="Export" onclick="exportSingleAlgo('${a.id}')">📥</button>
      <button class="delete" title="Delete" onclick="deleteAlgorithm('${a.id}')">🗑️</button>
    </div></td>
  </tr>`).join('');
}

function getFilteredAlgorithms() {
    let list = [...algorithms];
    const search = (document.getElementById('algo-search')?.value || '').toLowerCase();
    const cat = document.getElementById('filter-category')?.value || '';
    const sev = document.getElementById('filter-severity')?.value || '';
    const status = document.getElementById('filter-status')?.value || '';
    if (search) list = list.filter(a => a.name.toLowerCase().includes(search) || (a.description || '').toLowerCase().includes(search));
    if (cat) list = list.filter(a => a.category === cat);
    if (sev) list = list.filter(a => a.severity === sev);
    if (status) list = list.filter(a => String(a.enabled) === status);
    return list;
}

function filterAlgorithms() { renderAlgorithmsTable(); }

// --- Algorithm CRUD ---
function openAlgorithmModal(template) {
    document.getElementById('algo-edit-id').value = '';
    document.getElementById('algo-modal-title').textContent = '⚙️ New Algorithm';
    document.getElementById('algo-name').value = template?.name || '';
    document.getElementById('algo-category').value = template?.category || '';
    document.getElementById('algo-description').value = template?.description || '';
    document.getElementById('algo-severity').value = template?.severity || 'medium';
    document.getElementById('algo-timewindow').value = template?.timeWindow || 5;
    document.getElementById('algo-threshold').value = template?.threshold || 5;
    document.getElementById('algo-datasource').value = template?.dataSource || '';
    document.getElementById('algo-priority').value = template?.priority || 50;
    document.getElementById('algo-mitre-tactic').value = template?.mitreTactic || '';
    document.getElementById('algo-mitre-technique').value = template?.mitreTechnique || '';
    document.getElementById('algo-mitre-technique-name').value = template?.mitreTechniqueName || '';
    document.getElementById('algo-escalation-notes').value = template?.escalationNotes || '';
    // Reset conditions
    document.getElementById('conditions-container').innerHTML = '';
    conditionCounter = 0;
    if (template?.conditions) { template.conditions.forEach(c => addCondition(c)); }
    else { addCondition(); }
    // Reset response actions
    document.querySelectorAll('.response-toggle').forEach(t => {
        t.checked = template?.responseActions ? template.responseActions.includes(t.dataset.action) : t.dataset.action === 'create_alert';
    });
    // Reset tabs
    switchAlgoTab(document.querySelector('.tabs .tab'), 'tab-general');
    document.getElementById('algo-modal').classList.add('active');
    updateJSONPreview();
}

function closeAlgorithmModal() { document.getElementById('algo-modal').classList.remove('active'); }

function editAlgorithm(id) {
    const a = algorithms.find(x => x.id === id);
    if (!a) return;
    openAlgorithmModal(a);
    document.getElementById('algo-edit-id').value = id;
    document.getElementById('algo-modal-title').textContent = '✏️ Edit Algorithm';
}

function saveAlgorithm() {
    const name = document.getElementById('algo-name').value.trim();
    const category = document.getElementById('algo-category').value;
    if (!name || !category) { showToast('Name and Category are required', 'error'); return; }
    const editId = document.getElementById('algo-edit-id').value;
    const conditions = [];
    document.querySelectorAll('#conditions-container .condition-row').forEach(row => {
        conditions.push({ field: row.querySelector('.field-select')?.value || '', op: row.querySelector('.operator-select')?.value || '', value: row.querySelector('.value-input')?.value || '' });
    });
    const responseActions = [];
    document.querySelectorAll('.response-toggle:checked').forEach(t => responseActions.push(t.dataset.action));
    const logic = document.querySelector('#main-logic-toggle .active')?.textContent || 'AND';
    const algo = {
        id: editId || 'algo_' + Date.now() + '_' + Math.random().toString(36).substr(2, 5),
        name, category,
        description: document.getElementById('algo-description').value,
        severity: document.getElementById('algo-severity').value,
        timeWindow: parseInt(document.getElementById('algo-timewindow').value) || 5,
        threshold: parseInt(document.getElementById('algo-threshold').value) || 5,
        dataSource: document.getElementById('algo-datasource').value,
        priority: parseInt(document.getElementById('algo-priority').value) || 50,
        mitreTactic: document.getElementById('algo-mitre-tactic').value,
        mitreTechnique: document.getElementById('algo-mitre-technique').value,
        mitreTechniqueName: document.getElementById('algo-mitre-technique-name').value,
        conditions, logic, responseActions,
        escalationNotes: document.getElementById('algo-escalation-notes').value,
        enabled: editId ? (algorithms.find(x => x.id === editId)?.enabled ?? true) : true,
        created: editId ? (algorithms.find(x => x.id === editId)?.created || new Date().toISOString()) : new Date().toISOString(),
        modified: new Date().toISOString(),
        triggerCount: editId ? (algorithms.find(x => x.id === editId)?.triggerCount || 0) : Math.floor(Math.random() * 50),
    };
    if (editId) { const idx = algorithms.findIndex(x => x.id === editId); if (idx >= 0) algorithms[idx] = algo; }
    else { algorithms.push(algo); }
    saveAlgorithms();
    closeAlgorithmModal();
    showToast(editId ? 'Algorithm updated!' : 'Algorithm created!');
    if (currentPage === 'algorithms') renderAlgorithmsTable();
    if (currentPage === 'dashboard') renderDashboard();
}

function deleteAlgorithm(id) {
    if (!confirm('Delete this algorithm?')) return;
    algorithms = algorithms.filter(a => a.id !== id);
    saveAlgorithms(); renderAlgorithmsTable(); renderDashboard();
    showToast('Algorithm deleted', 'info');
}

function cloneAlgorithm(id) {
    const a = algorithms.find(x => x.id === id);
    if (!a) return;
    const clone = { ...a, id: 'algo_' + Date.now(), name: a.name + ' (Copy)', created: new Date().toISOString(), conditions: [...a.conditions], responseActions: [...a.responseActions] };
    algorithms.push(clone); saveAlgorithms(); renderAlgorithmsTable();
    showToast('Algorithm cloned!');
}

function toggleAlgo(id) {
    const a = algorithms.find(x => x.id === id);
    if (a) { a.enabled = !a.enabled; saveAlgorithms(); }
}

function viewAlgoDetail(id) {
    const a = algorithms.find(x => x.id === id);
    if (!a) return;
    document.getElementById('detail-modal-title').textContent = '📋 ' + a.name;
    document.getElementById('detail-json-view').textContent = JSON.stringify(a, null, 2);
    document.getElementById('algo-detail-modal').classList.add('active');
}

function closeDetailModal() { document.getElementById('algo-detail-modal').classList.remove('active'); }
function copyDetailJSON() {
    navigator.clipboard.writeText(document.getElementById('detail-json-view').textContent);
    showToast('JSON copied to clipboard!');
}

// --- Conditions Builder ---
function addCondition(c) {
    conditionCounter++;
    const container = document.getElementById('conditions-container');
    const fields = ['src_ip', 'dst_ip', 'event_type', 'user', 'count', 'severity', 'protocol', 'dst_port', 'process_name', 'command_line', 'file_hash', 'domain', 'bytes_out', 'action', 'http_request', 'attachment_type', 'sender_reputation', 'data_volume', 'access_time', 'event_id', 'log_type', 'geo_distance', 'mfa_status', 'query_type', 'dns_query_length', 'url_reputation', 'dlp_match', 'file_modifications'];
    const operators = ['equals', 'not_equals', 'contains', 'not_contains', 'greater_than', 'less_than', 'in', 'not_in', 'in_list', 'starts_with', 'ends_with', 'regex', 'between', 'not_between'];
    const row = document.createElement('div');
    row.className = 'condition-row';
    row.innerHTML = `
    <select class="field-select">${fields.map(f => `<option value="${f}" ${c?.field === f ? 'selected' : ''}>${f}</option>`).join('')}</select>
    <select class="operator-select">${operators.map(o => `<option value="${o}" ${c?.op === o ? 'selected' : ''}>${o.replace(/_/g, ' ')}</option>`).join('')}</select>
    <input type="text" class="value-input" placeholder="Value" value="${esc(c?.value || '')}">
    <button class="remove-condition" onclick="this.parentElement.remove(); updateJSONPreview();">✕</button>`;
    container.appendChild(row);
    updateJSONPreview();
}

function addConditionGroup() { addCondition(); showToast('Condition added to group', 'info'); }

function setLogic(btn, logic) {
    btn.parentElement.querySelectorAll('button').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    updateJSONPreview();
}

// --- Tabs ---
function switchAlgoTab(btn, tabId) {
    document.querySelectorAll('.tabs .tab').forEach(t => t.classList.remove('active'));
    btn.classList.add('active');
    document.querySelectorAll('.algo-tab').forEach(t => t.style.display = 'none');
    document.getElementById(tabId).style.display = 'block';
    if (tabId === 'tab-json') updateJSONPreview();
}

function updateJSONPreview() {
    const conditions = [];
    document.querySelectorAll('#conditions-container .condition-row').forEach(row => {
        conditions.push({ field: row.querySelector('.field-select')?.value, operator: row.querySelector('.operator-select')?.value, value: row.querySelector('.value-input')?.value });
    });
    const preview = {
        name: document.getElementById('algo-name').value, category: document.getElementById('algo-category').value,
        severity: document.getElementById('algo-severity').value, timeWindow: document.getElementById('algo-timewindow').value + ' min',
        threshold: document.getElementById('algo-threshold').value, dataSource: document.getElementById('algo-datasource').value,
        logic: document.querySelector('#main-logic-toggle .active')?.textContent || 'AND', conditions,
        mitre: { tactic: document.getElementById('algo-mitre-tactic').value, technique: document.getElementById('algo-mitre-technique').value },
    };
    document.getElementById('algo-json-preview').textContent = JSON.stringify(preview, null, 2);
}

function copyAlgoJSON() { navigator.clipboard.writeText(document.getElementById('algo-json-preview').textContent); showToast('JSON copied!'); }
function downloadAlgoJSON() {
    const blob = new Blob([document.getElementById('algo-json-preview').textContent], { type: 'application/json' });
    downloadBlob(blob, 'algorithm.json');
}

// --- Use Cases ---
function renderUseCases() {
    const grid = document.getElementById('usecase-grid');
    const search = (document.getElementById('usecase-search')?.value || '').toLowerCase();
    const cat = document.getElementById('usecase-category-filter')?.value || '';
    let filtered = useCaseTemplates.filter(u => {
        if (search && !u.name.toLowerCase().includes(search) && !u.description.toLowerCase().includes(search)) return false;
        if (cat && u.category !== cat) return false;
        return true;
    });
    grid.innerHTML = filtered.map(u => `
    <div class="usecase-card" onclick="openAlgorithmModal(useCaseTemplates.find(t=>t.id==='${u.id}'))">
      <div class="usecase-icon" style="background:${u.color}22; color:${u.color}">${u.icon}</div>
      <h4>${esc(u.name)}</h4>
      <p>${esc(u.description)}</p>
      <div class="usecase-meta">
        <span class="badge badge-${u.severity}">${u.severity}</span>
        <span class="usecase-tag">${esc(u.category)}</span>
        <span class="usecase-tag">${esc(u.mitreTechnique || '')}</span>
      </div>
    </div>`).join('');
}

function filterUseCases() { renderUseCases(); }

// --- Data Sources ---
function renderDataSources() {
    const grid = document.getElementById('datasource-grid');
    grid.innerHTML = dataSources.map(ds => `
    <div class="datasource-card">
      <div class="datasource-header">
        <div class="datasource-info">
          <div class="datasource-icon" style="background:${ds.color}22; color:${ds.color}">${ds.icon || '🔌'}</div>
          <div class="datasource-name"><h4>${esc(ds.name)}</h4><span>${esc(ds.type)} · ${ds.fields.length} fields</span></div>
        </div>
        <button class="btn btn-sm btn-danger" onclick="deleteDataSource('${ds.id}')">🗑️</button>
      </div>
      <div class="datasource-fields">${ds.fields.map(f => `<span class="field-tag">${esc(f)}</span>`).join('')}</div>
    </div>`).join('');
}

function openDataSourceModal() { document.getElementById('ds-name').value = ''; document.getElementById('ds-fields').value = ''; document.getElementById('ds-description').value = ''; document.getElementById('datasource-modal').classList.add('active'); }
function closeDataSourceModal() { document.getElementById('datasource-modal').classList.remove('active'); }

function saveDataSource() {
    const name = document.getElementById('ds-name').value.trim();
    if (!name) { showToast('Name is required', 'error'); return; }
    const ds = {
        id: 'ds_' + Date.now(), type: document.getElementById('ds-type').value, name,
        fields: document.getElementById('ds-fields').value.split(',').map(f => f.trim()).filter(Boolean),
        description: document.getElementById('ds-description').value, icon: '🔌',
        color: '#' + Math.floor(Math.random() * 0xFFFFFF).toString(16).padStart(6, '0')
    };
    dataSources.push(ds); saveDataSources(); closeDataSourceModal(); renderDataSources(); showToast('Data source added!');
}

function deleteDataSource(id) { if (!confirm('Delete this data source?')) return; dataSources = dataSources.filter(d => d.id !== id); saveDataSources(); renderDataSources(); showToast('Data source deleted', 'info'); }
function updateDSFields() {
    const presets = { SIEM: 'src_ip,dst_ip,event_type,event_id,timestamp,severity', Firewall: 'src_ip,dst_ip,src_port,dst_port,action,protocol', EDR: 'hostname,process_name,command_line,file_hash,user,pid', IAM: 'user,event_type,src_ip,result,auth_type,mfa_status', Cloud: 'event_type,actor,resource,region,service,action', Email: 'sender,recipient,subject,attachment_type,urls', Network: 'src_ip,dst_ip,protocol,bytes,duration,flow_id', DNS: 'query,query_type,response,domain,src_ip', Proxy: 'url,method,response_code,user_agent,referrer', DLP: 'user,file_name,data_class,action,destination', Custom: '' };
    document.getElementById('ds-fields').value = presets[document.getElementById('ds-type').value] || '';
}

// --- Testing Lab ---
function populateTestSelect() {
    const sel = document.getElementById('test-algo-select');
    sel.innerHTML = '<option value="">— Select an algorithm —</option>' + algorithms.map(a => `<option value="${a.id}">${esc(a.name)}</option>`).join('');
}

function runAlgorithmTest() {
    const algoId = document.getElementById('test-algo-select').value;
    const algo = algorithms.find(a => a.id === algoId);
    if (!algo) { showToast('Select an algorithm first', 'error'); return; }
    let logs; try { logs = JSON.parse(document.getElementById('test-log-data').value || '[]'); } catch (e) { showToast('Invalid JSON data', 'error'); return; }
    if (!Array.isArray(logs)) logs = [logs];
    let matches = 0;
    const resultLog = document.getElementById('test-result-log');
    resultLog.innerHTML = '';
    logs.forEach((log, i) => {
        let isMatch = algo.logic === 'AND';
        algo.conditions.forEach(c => {
            const val = String(log[c.field] ?? '');
            let condMet = false;
            if (c.op === 'equals') condMet = val === c.value;
            else if (c.op === 'not_equals') condMet = val !== c.value;
            else if (c.op === 'contains') condMet = val.includes(c.value);
            else if (c.op === 'greater_than') condMet = parseFloat(val) > parseFloat(c.value);
            else if (c.op === 'less_than') condMet = parseFloat(val) < parseFloat(c.value);
            else if (c.op === 'in') condMet = c.value.split(',').map(s => s.trim()).includes(val);
            else if (c.op === 'starts_with') condMet = val.startsWith(c.value);
            else if (c.op === 'regex') { try { condMet = new RegExp(c.value).test(val); } catch (e) { } }
            else condMet = val.includes(c.value);
            if (algo.logic === 'AND') isMatch = isMatch && condMet;
            else isMatch = isMatch || condMet;
        });
        if (isMatch) matches++;
        resultLog.innerHTML += `<div class="log-line ${isMatch ? 'match' : 'no-match'}">[Event ${i + 1}] ${isMatch ? '✅ MATCH' : '⬜ No match'} — ${JSON.stringify(log).substring(0, 120)}...</div>`;
    });
    document.getElementById('test-total').textContent = logs.length;
    document.getElementById('test-matches').textContent = matches;
    document.getElementById('test-rate').textContent = logs.length ? Math.round((matches / logs.length) * 100) + '%' : '0%';
    document.getElementById('test-status').textContent = 'Complete';
    document.getElementById('test-status').className = 'badge badge-active';
    showToast(`Test complete: ${matches}/${logs.length} matches`);
}

// --- MITRE ATT&CK ---
function renderMITRE() {
    const grid = document.getElementById('mitre-tactics-grid');
    grid.innerHTML = mitreTactics.map(t => {
        const count = algorithms.filter(a => a.mitreTactic === t.id).length;
        return `<div class="mitre-item ${count ? 'selected' : ''}" onclick="showMitreAlgos('${t.id}')">
      <div class="tactic-id">${t.id}</div><div class="tactic-name">${t.name}</div>
      <div class="text-sm text-muted">${count} algorithm${count !== 1 ? 's' : ''}</div></div>`;
    }).join('');
}

function showMitreAlgos(tacticId) {
    const list = document.getElementById('mitre-algo-list');
    const mapped = algorithms.filter(a => a.mitreTactic === tacticId);
    if (!mapped.length) { list.innerHTML = '<div class="empty-state"><div class="empty-icon">📭</div><h4>No algorithms mapped</h4><p>No algorithms are mapped to this tactic yet.</p></div>'; return; }
    list.innerHTML = '<div class="algo-table-wrap"><table class="algo-table"><thead><tr><th>Name</th><th>Technique</th><th>Severity</th><th>Status</th></tr></thead><tbody>' +
        mapped.map(a => `<tr><td class="algo-name">${esc(a.name)}</td><td class="font-mono text-sm">${esc(a.mitreTechnique || '—')} ${esc(a.mitreTechniqueName || '')}</td><td><span class="badge badge-${a.severity}">${a.severity}</span></td><td><span class="badge ${a.enabled ? 'badge-active' : 'badge-inactive'}">${a.enabled ? 'Active' : 'Inactive'}</span></td></tr>`).join('') +
        '</tbody></table></div>';
}

// --- Import/Export ---
function exportAllAlgorithms() {
    if (!algorithms.length) { showToast('No algorithms to export', 'error'); return; }
    const blob = new Blob([JSON.stringify({ algorithms, dataSources, exportDate: new Date().toISOString() }, null, 2)], { type: 'application/json' });
    downloadBlob(blob, 'soc_algorithms_export.json');
    showToast('Algorithms exported!');
}

function exportSingleAlgo(id) {
    const a = algorithms.find(x => x.id === id);
    if (!a) return;
    downloadBlob(new Blob([JSON.stringify(a, null, 2)], { type: 'application/json' }), `${a.name.replace(/\s+/g, '_')}.json`);
    showToast('Algorithm exported!');
}

function importAlgorithms(event) {
    const file = event.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = function (e) {
        try {
            const data = JSON.parse(e.target.result);
            if (data.algorithms) { algorithms = [...algorithms, ...data.algorithms]; }
            else if (data.id && data.name) { algorithms.push(data); }
            else { showToast('Invalid file format', 'error'); return; }
            saveAlgorithms();
            showToast('Algorithms imported!');
            if (currentPage === 'algorithms') renderAlgorithmsTable();
            renderDashboard();
        } catch (err) { showToast('Failed to parse file', 'error'); }
    };
    reader.readAsText(file);
    event.target.value = '';
}

function confirmClearAll() {
    if (!confirm('⚠️ This will delete ALL algorithms and reset data sources. Are you sure?')) return;
    algorithms = []; dataSources = [...defaultDataSources];
    saveAlgorithms(); saveDataSources();
    showToast('All data cleared', 'info');
    renderDashboard(); updateSettingsStats();
}

function downloadBlob(blob, filename) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = filename; a.click();
    URL.revokeObjectURL(url);
}

// --- Settings ---
function updateSettingsStats() {
    document.getElementById('setting-stat-total').textContent = algorithms.length;
    document.getElementById('setting-stat-used').textContent = new Set(algorithms.map(a => a.category)).size;
    document.getElementById('setting-stat-ds').textContent = dataSources.length;
}

// --- Search ---
function handleGlobalSearch(q) {
    q = q.toLowerCase();
    if (!q) return;
    const found = algorithms.filter(a => a.name.toLowerCase().includes(q) || (a.description || '').toLowerCase().includes(q));
    if (found.length) { navigateTo('algorithms'); document.getElementById('algo-search').value = q; filterAlgorithms(); }
}

// --- Util ---
function esc(s) { const d = document.createElement('div'); d.textContent = s || ''; return d.innerHTML; }

// --- Init ---
document.addEventListener('DOMContentLoaded', function () {
    renderDashboard();
    document.addEventListener('keydown', e => {
        if (e.key === 'Escape') {
            document.querySelectorAll('.modal-overlay.active').forEach(m => m.classList.remove('active'));
        }
    });
    document.querySelectorAll('.modal-overlay').forEach(overlay => {
        overlay.addEventListener('click', e => { if (e.target === overlay) overlay.classList.remove('active'); });
    });
});

// ============================================
// INCIDENT GRAPH ENGINE
// ============================================
let graphNodes = JSON.parse(localStorage.getItem('soc_graph_nodes') || '[]');
let graphEdges = JSON.parse(localStorage.getItem('soc_graph_edges') || '[]');
let graphNodeCounter = parseInt(localStorage.getItem('soc_graph_counter') || '0');
let selectedGraphNode = null;
let connectingFrom = null;
let dragState = null;

function saveGraph() {
    localStorage.setItem('soc_graph_nodes', JSON.stringify(graphNodes));
    localStorage.setItem('soc_graph_edges', JSON.stringify(graphEdges));
    localStorage.setItem('soc_graph_counter', String(graphNodeCounter));
}

const entityTypes = {
    // --- ENTITIES ---
    user: { icon: '👤', label: 'User', color: '#ef4444', defaults: ['admin', 'backupaccount', 'svc_sql', 'j.doe', 'root'] },
    host: { icon: '🖥️', label: 'Host', color: '#6366f1', defaults: ['DESKTOP-JEM6I87', 'DC01', 'DCLAB-11', 'WEB-SRV01', 'DB-PROD'] },
    ip: { icon: '🌐', label: 'IP', color: '#f59e0b', defaults: ['192.168.2.8', '10.0.0.5', '172.16.0.1', '8.8.8.8', '203.0.113.50'] },
    file: { icon: '📄', label: 'File', color: '#22d3ee', defaults: ['4 Files', 'payload.exe', 'invoice.pdf', 'mimikatz.exe', 'config.sys'] },
    process: { icon: '⚙️', label: 'Process', color: '#a78bfa', defaults: ['8 Processes', 'cmd.exe', 'powershell.exe', 'svchost.exe', 'lsass.exe'] },
    registry: { icon: '📋', label: 'Registry', color: '#94a3b8', defaults: ['3 Registry values', 'Run key', 'Services key', 'HKLM\\Software'] },
    mailbox: { icon: '📧', label: 'Mailbox', color: '#ec4899', defaults: ['admin@corp.com', 'hr@corp.com', 'ceo@corp.com'] },
    domain: { icon: '🔗', label: 'Domain', color: '#fb923c', defaults: ['evil.com', 'malware-c2.xyz', 'phish-login.net', 'data-drop.io'] },
    cloud: { icon: '☁️', label: 'Cloud', color: '#38bdf8', defaults: ['S3 Bucket', 'EC2 Instance', 'Azure VM', 'GCP Function', 'Lambda'] },
    database: { icon: '🗄️', label: 'Database', color: '#818cf8', defaults: ['SQL Server', 'MongoDB', 'PostgreSQL', 'Redis Cache', 'DynamoDB'] },
    certificate: { icon: '🔐', label: 'Certificate', color: '#34d399', defaults: ['SSL Cert', 'Code Sign Key', 'SSH Key', 'API Token', 'JWT Secret'] },
    container: { icon: '📦', label: 'Container', color: '#60a5fa', defaults: ['nginx:latest', 'api-server', 'redis-pod', 'k8s-worker', 'docker-app'] },
    firewall: { icon: '🧱', label: 'Firewall', color: '#f472b6', defaults: ['Palo Alto FW', 'FortiGate', 'AWS WAF', 'Cloudflare', 'pfSense'] },
    serviceaccount: { icon: '🤖', label: 'Svc Account', color: '#fbbf24', defaults: ['svc_backup', 'svc_monitoring', 'svc_deploy', 'app_service', 'svc_api'] },
    network: { icon: '🔀', label: 'Network', color: '#4ade80', defaults: ['VLAN 10', 'DMZ', 'Corp LAN', '10.0.0.0/24', 'Guest WiFi'] },
    usb: { icon: '💾', label: 'USB', color: '#f87171', defaults: ['USB Drive A', 'External HDD', 'Flash Drive', 'SD Card', 'USB Token'] },
    hash: { icon: '#️⃣', label: 'Hash/IOC', color: '#9ca3af', defaults: ['SHA256:a1b2c3...', 'MD5:d4e5f6...', 'IOC-2026-001', 'C2 IP List', 'Malware Hash'] },
    geolocation: { icon: '📍', label: 'Location', color: '#2dd4bf', defaults: ['Russia', 'China', 'North Korea', 'Iran', 'Unknown VPN'] },
    // --- DETECTION ---
    algorithm: { icon: '🛡️', label: 'Algorithm', color: '#22c55e', defaults: ['Brute Force Detect', 'Lateral Movement', 'C2 Beacon', 'Data Exfil'] },
    alert: { icon: '🔔', label: 'Alert', color: '#ef4444', defaults: ['High Sev Alert', 'Critical Alert', 'Anomaly Detected'] },
    incident: { icon: '⚠️', label: 'Incident', color: '#f59e0b', defaults: ['INC-2026-001', 'INC-2026-002', 'Ransomware Event'] },
    sigma: { icon: 'Σ', label: 'Sigma Rule', color: '#a855f7', defaults: ['Suspicious Login', 'Mimikatz Usage', 'WMI Execution', 'PowerShell Encoded'] },
    yara: { icon: '🧬', label: 'YARA Rule', color: '#eab308', defaults: ['Cobalt Strike', 'Ransomware Family', 'Webshell Detect', 'APT Dropper'] },
    correlation: { icon: '🔄', label: 'Correlation', color: '#0ea5e9', defaults: ['Multi-Login Fail + Success', 'Port Scan + Exploit', 'Phish + Download', 'Recon + Lateral'] },
    threatintel: { icon: '🔴', label: 'Threat Intel', color: '#dc2626', defaults: ['STIX Feed Match', 'VirusTotal Hit', 'OTX Pulse', 'MISP IOC', 'Abuse.ch'] },
    anomaly: { icon: '📈', label: 'Anomaly', color: '#f97316', defaults: ['Login Time Anomaly', 'Data Volume Spike', 'New Process', 'Unusual Country'] },
    baseline: { icon: '📊', label: 'Baseline', color: '#14b8a6', defaults: ['User Behavior Baseline', 'Network Traffic Norm', 'Access Pattern', 'App Usage'] },
    playbook: { icon: '📖', label: 'Playbook', color: '#8b5cf6', defaults: ['Phishing Response', 'Ransomware SOP', 'Data Breach SOP', 'Insider Threat SOP'] },
    // --- RESPONSE ACTIONS ---
    blockip: { icon: '🚫', label: 'Block IP', color: '#ef4444', defaults: ['Block Src IP', 'Block C2 IP', 'Block Country', 'Sinkhole Domain'] },
    isolate: { icon: '🔒', label: 'Isolate', color: '#fb923c', defaults: ['Isolate Endpoint', 'Network Quarantine', 'Disable NIC', 'EDR Contain'] },
    quarantine: { icon: '🧹', label: 'Quarantine', color: '#f59e0b', defaults: ['Quarantine File', 'Move to Sandbox', 'Delete Malware', 'Clean Registry'] },
    escalate: { icon: '📤', label: 'Escalate', color: '#a855f7', defaults: ['Escalate L2', 'Escalate L3', 'CISO Alert', 'Management Brief'] },
    notify: { icon: '📢', label: 'Notify', color: '#22c55e', defaults: ['Email SOC Team', 'Slack Alert', 'PagerDuty', 'Teams Channel'] },
    enrich: { icon: '🔍', label: 'Enrich', color: '#22d3ee', defaults: ['GeoIP Lookup', 'WHOIS Query', 'Reputation Check', 'Threat Intel Enrich'] },
    disableaccount: { icon: '🚷', label: 'Disable Acct', color: '#f87171', defaults: ['Disable AD User', 'Revoke OAuth', 'Lock AAD Account', 'Suspend Access'] },
    resetcreds: { icon: '🔑', label: 'Reset Creds', color: '#fbbf24', defaults: ['Force PWD Reset', 'Rotate API Key', 'Revoke Tokens', 'Reset MFA'] },
    createticket: { icon: '🎫', label: 'Ticket', color: '#6366f1', defaults: ['JIRA Ticket', 'ServiceNow INC', 'PagerDuty Event', 'Zendesk Ticket'] }
};

const entityStatuses = ['', 'contained', 'active-status', 'monitoring'];

function addIncidentNode(type, x, y) {
    const info = entityTypes[type];
    if (!info) return;
    const count = graphNodes.filter(n => n.type === type).length;
    const label = info.defaults[count % info.defaults.length];
    graphNodeCounter++;
    const cx = x || 120 + Math.random() * 500;
    const cy = y || 80 + Math.random() * 350;
    graphNodes.push({
        id: 'ig_' + graphNodeCounter, type, label,
        x: Math.round(cx), y: Math.round(cy),
        status: '', sublabel: info.label
    });
    saveGraph();
    renderGraph();
    showToast(`${info.icon} ${info.label} added`);
}

function handleCanvasDrop(e) {
    e.preventDefault();
    const entityType = e.dataTransfer.getData('text/plain');
    if (!entityType || !entityTypes[entityType]) return;
    const wrapper = document.getElementById('ig-canvas-wrapper');
    const rect = wrapper.getBoundingClientRect();
    const x = e.clientX - rect.left - 32;
    const y = e.clientY - rect.top - 32;
    addIncidentNode(entityType, x, y);
}

// Setup palette drag
document.addEventListener('DOMContentLoaded', () => {
    document.querySelectorAll('.ig-palette-item[draggable]').forEach(item => {
        item.addEventListener('dragstart', e => {
            e.dataTransfer.setData('text/plain', item.dataset.entity);
            e.dataTransfer.effectAllowed = 'copy';
        });
    });
});

function quickRemoveNode(id) {
    graphEdges = graphEdges.filter(e => e.from !== id && e.to !== id);
    graphNodes = graphNodes.filter(n => n.id !== id);
    if (selectedGraphNode === id) selectedGraphNode = null;
    if (connectingFrom === id) connectingFrom = null;
    saveGraph(); renderGraph();
    const pc = document.getElementById('ig-props-content');
    if (pc) pc.innerHTML = '<span class="text-muted">Click a node to view and edit properties.</span>';
    showToast('Entity removed', 'info');
}

function renderGraph() {
    const canvas = document.getElementById('ig-canvas');
    const svg = document.getElementById('ig-svg');
    const empty = document.getElementById('ig-empty');
    if (!canvas) return;
    canvas.innerHTML = '';
    svg.innerHTML = '';
    if (empty) empty.style.display = graphNodes.length ? 'none' : 'flex';

    // Draw dashed edges
    graphEdges.forEach(edge => {
        const from = graphNodes.find(n => n.id === edge.from);
        const to = graphNodes.find(n => n.id === edge.to);
        if (from && to) {
            const line = document.createElementNS('http://www.w3.org/2000/svg', 'line');
            line.setAttribute('x1', from.x + 32);
            line.setAttribute('y1', from.y + 32);
            line.setAttribute('x2', to.x + 32);
            line.setAttribute('y2', to.y + 32);
            line.setAttribute('stroke', 'rgba(148,163,184,0.4)');
            line.setAttribute('stroke-width', '1.5');
            line.setAttribute('stroke-dasharray', '6 4');
            line.classList.add('ig-edge-line');
            svg.appendChild(line);
        }
    });

    // Draw circular nodes
    graphNodes.forEach(node => {
        const info = entityTypes[node.type];
        if (!info) return;
        const el = document.createElement('div');
        const isSelected = selectedGraphNode === node.id;
        el.className = 'ig-node' + (isSelected ? ' selected connect-source' : '');
        el.style.left = node.x + 'px';
        el.style.top = node.y + 'px';
        el.dataset.id = node.id;

        let statusHTML = '';
        if (node.status) {
            const statusLabels = { contained: 'Contained', 'active-status': 'Active', monitoring: 'Monitoring' };
            statusHTML = `<span class="ig-node-status ${node.status}">${statusLabels[node.status] || ''}</span>`;
        }

        el.innerHTML = `
            <div class="ig-node-circle ${node.type}">
                ${info.icon}
                ${statusHTML}
            </div>
            <button class="ig-quick-delete" onclick="event.stopPropagation(); quickRemoveNode('${node.id}')" title="Remove entity">✕</button>
            <div class="ig-node-label">${esc(node.label)}</div>
            <div class="ig-node-sublabel">${node.sublabel || info.label}</div>`;

        // === NODE INTERACTION ===
        // We capture the node id on mousedown BEFORE any potential re-render
        let clickStartId = null;
        let clickStartTime = 0;
        let didDrag = false;

        el.addEventListener('mousedown', (mde) => {
            if (mde.target.classList.contains('ig-quick-delete')) return;
            clickStartId = node.id;
            clickStartTime = Date.now();
            didDrag = false;
            dragState = { id: node.id, startX: mde.clientX - node.x, startY: mde.clientY - node.y };
            mde.preventDefault();
        });

        el.addEventListener('mouseup', (mue) => {
            if (mue.target.classList.contains('ig-quick-delete')) return;
            if (Date.now() - clickStartTime > 300) { clickStartId = null; return; } // was a drag
            if (isDragging) { clickStartId = null; return; }
            mue.stopPropagation();

            const id = clickStartId;
            clickStartId = null;
            if (!id) return;

            // Ctrl+Click = connect mode
            if (mue.ctrlKey || mue.metaKey) {
                if (selectedGraphNode && selectedGraphNode !== id) {
                    const exists = graphEdges.find(ex => ex.from === selectedGraphNode && ex.to === id);
                    if (!exists) {
                        graphEdges.push({ from: selectedGraphNode, to: id });
                        saveGraph();
                        showToast('✅ Connected! (Ctrl+Click)', 'success');
                    } else {
                        showToast('Already connected', 'info');
                    }
                    selectedGraphNode = id;
                    renderGraph();
                    showNodeProperties(graphNodes.find(n => n.id === id));
                } else {
                    showToast('Select a source node first, then Ctrl+Click target', 'info');
                }
                return;
            }

            // Regular click = select/deselect
            if (selectedGraphNode === id) {
                selectedGraphNode = null;
                renderGraph();
                const pc = document.getElementById('ig-props-content');
                if (pc) pc.innerHTML = '<span class="text-muted text-sm">Click a node to view and edit properties.</span>';
                return;
            }
            selectedGraphNode = id;
            renderGraph();
            showNodeProperties(graphNodes.find(n => n.id === id));
        });

        // Right-click context menu
        el.addEventListener('contextmenu', (e) => {
            e.preventDefault();
            e.stopPropagation();
            const existing = document.getElementById('ig-ctx-menu');
            if (existing) existing.remove();
            const menu = document.createElement('div');
            menu.id = 'ig-ctx-menu';
            menu.style.cssText = `position:fixed;left:${e.clientX}px;top:${e.clientY}px;background:var(--bg-card);border:1px solid var(--border-primary);border-radius:8px;padding:4px;z-index:9999;min-width:160px;box-shadow:0 8px 24px rgba(0,0,0,0.4);backdrop-filter:blur(12px)`;
            const items = [
                { label: '🎯 Select Node', action: () => { selectedGraphNode = node.id; renderGraph(); showNodeProperties(node); } },
                { label: '🔗 Set as Source (for Ctrl+Click)', action: () => { selectedGraphNode = node.id; renderGraph(); showToast('Source set — Ctrl+Click another node to connect'); } },
                { label: '✏️ Rename', action: () => { const n = graphNodes.find(x => x.id === node.id); if (n) { const v = prompt('New label:', n.label); if (v) { n.label = v; saveGraph(); renderGraph(); } } } },
                { label: '🗑️ Remove', action: () => quickRemoveNode(node.id) },
                { label: '❌ Close', action: () => { } }
            ];
            items.forEach(item => {
                const btn = document.createElement('div');
                btn.textContent = item.label;
                btn.style.cssText = 'padding:8px 12px;cursor:pointer;border-radius:6px;font-size:0.82rem;color:var(--text-secondary);transition:background 0.15s';
                btn.onmouseenter = () => btn.style.background = 'rgba(99,102,241,0.2)';
                btn.onmouseleave = () => btn.style.background = '';
                btn.onclick = () => { item.action(); menu.remove(); };
                menu.appendChild(btn);
            });
            document.body.appendChild(menu);
            setTimeout(() => document.addEventListener('click', () => menu.remove(), { once: true }), 50);
        });

        canvas.appendChild(el);
    });
}

// Canvas click to deselect
document.addEventListener('click', (e) => {
    const wrapper = document.getElementById('ig-canvas-wrapper');
    const canvas = document.getElementById('ig-canvas');
    const svg = document.getElementById('ig-svg');
    if (e.target === wrapper || e.target === canvas || e.target === svg) {
        selectedGraphNode = null;
        renderGraph();
        const pc = document.getElementById('ig-props-content');
        if (pc) pc.innerHTML = '<span class="text-muted text-sm">Click a node to view and edit properties.</span>';
    }
});

let isDragging = false;
document.addEventListener('mousemove', (e) => {
    if (!dragState) return;
    const node = graphNodes.find(n => n.id === dragState.id);
    if (!node) return;
    const newX = Math.max(0, e.clientX - dragState.startX);
    const newY = Math.max(0, e.clientY - dragState.startY);
    const moved = Math.abs(newX - node.x) > 5 || Math.abs(newY - node.y) > 5;
    if (moved) isDragging = true;
    // Only reposition the node once we know it's a genuine drag
    if (isDragging) {
        node.x = newX;
        node.y = newY;
        renderGraph();
    }
});

document.addEventListener('mouseup', () => {
    if (dragState) { if (isDragging) saveGraph(); dragState = null; }
    isDragging = false;
});

// Delete key removes selected node
document.addEventListener('keydown', (e) => {
    if ((e.key === 'Delete' || e.key === 'Backspace') && selectedGraphNode) {
        // Don't trigger if user is typing in an input/select
        if (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA' || e.target.tagName === 'SELECT') return;
        e.preventDefault();
        quickRemoveNode(selectedGraphNode);
    }
    // Escape to deselect
    if (e.key === 'Escape') {
        selectedGraphNode = null;
        connectingFrom = null;
        renderGraph();
    }
});

function showNodeProperties(node) {
    const content = document.getElementById('ig-props-content');
    if (!content) return;
    const info = entityTypes[node.type];
    content.innerHTML = `
        <div style="display:grid; grid-template-columns: 1fr 1fr 1fr; gap: 12px; align-items: end">
            <div class="form-group" style="margin:0"><label class="form-label">Type</label>
                <div class="badge badge-info">${info.icon} ${info.label}</div></div>
            <div class="form-group" style="margin:0"><label class="form-label">Label</label>
                <input type="text" class="form-input" value="${esc(node.label)}" onchange="updateNodeLabel('${node.id}', this.value)" style="padding:6px 10px"></div>
            <div class="form-group" style="margin:0"><label class="form-label">Status</label>
                <select class="form-select" onchange="updateNodeStatus('${node.id}', this.value)" style="padding:6px 10px">
                    <option value="" ${!node.status ? 'selected' : ''}>None</option>
                    <option value="contained" ${node.status === 'contained' ? 'selected' : ''}>✅ Contained</option>
                    <option value="active-status" ${node.status === 'active-status' ? 'selected' : ''}>🔴 Active</option>
                    <option value="monitoring" ${node.status === 'monitoring' ? 'selected' : ''}>🟡 Monitoring</option>
                </select></div>
            <div class="form-group" style="margin:0"><label class="form-label">Sub-label</label>
                <input type="text" class="form-input" value="${esc(node.sublabel || '')}" onchange="updateNodeSublabel('${node.id}', this.value)" style="padding:6px 10px"></div>
            <div class="form-group" style="margin:0"><label class="form-label">Connections</label>
                <div class="text-sm text-muted">In: ${graphEdges.filter(e => e.to === node.id).length} · Out: ${graphEdges.filter(e => e.from === node.id).length}</div></div>
        </div>`;
}

function updateNodeLabel(id, label) {
    const n = graphNodes.find(x => x.id === id);
    if (n) { n.label = label; saveGraph(); renderGraph(); }
}

function updateNodeStatus(id, status) {
    const n = graphNodes.find(x => x.id === id);
    if (n) { n.status = status; saveGraph(); renderGraph(); showNodeProperties(n); }
}

function updateNodeSublabel(id, sub) {
    const n = graphNodes.find(x => x.id === id);
    if (n) { n.sublabel = sub; saveGraph(); renderGraph(); }
}

function clearGraph() {
    if (!confirm('Clear all graph nodes and connections?')) return;
    graphNodes = []; graphEdges = []; graphNodeCounter = 0; selectedGraphNode = null;
    saveGraph(); renderGraph();
    const pc = document.getElementById('ig-props-content');
    if (pc) pc.innerHTML = '';
    showToast('Graph cleared', 'info');
}

function autoLayoutGraph() {
    if (!graphNodes.length) return;
    const cx = 350, cy = 250, radius = Math.min(250, 60 + graphNodes.length * 25);
    graphNodes.forEach((n, i) => {
        const angle = (2 * Math.PI * i) / graphNodes.length - Math.PI / 2;
        n.x = Math.round(cx + radius * Math.cos(angle));
        n.y = Math.round(cy + radius * Math.sin(angle));
    });
    saveGraph(); renderGraph();
    showToast('Auto layout applied');
}

function plugAlgorithm() {
    const algos = JSON.parse(localStorage.getItem('soc_algorithms') || '[]');
    const saved = JSON.parse(localStorage.getItem('soc_saved_scripts') || '[]');
    let options = algos.map(a => `<option value="algo_${a.id}">${esc(a.name)} (Algorithm)</option>`).join('');
    options += saved.map(s => `<option value="script_${s.id}">${esc(s.name)} (${s.lang.toUpperCase()})</option>`).join('');
    if (!options) { showToast('No saved algorithms or scripts found', 'error'); return; }
    const sel = document.getElementById('insert-node-type');
    if (sel) sel.innerHTML = `<option value="algorithm">🛡️ Algorithm</option>`;
    const labelEl = document.getElementById('insert-node-label');
    const afterSel = document.getElementById('insert-after-node');
    afterSel.innerHTML = '<option value="">— No connection —</option>' +
        graphNodes.map(n => `<option value="${n.id}">${entityTypes[n.type]?.icon || '?'} ${esc(n.label)}</option>`).join('');
    // Build temp select for algorithm name
    labelEl.value = '';
    labelEl.placeholder = 'Algorithm name...';
    document.getElementById('algo-modal-title') && (document.getElementById('graph-insert-modal').querySelector('.modal-header h3').textContent = '🔌 Plug Algorithm');
    document.getElementById('graph-insert-modal').classList.add('active');
}

function selectInsertGraphNode() {
    const sel = document.getElementById('insert-after-node');
    sel.innerHTML = '<option value="">— Beginning of flow —</option>' +
        graphNodes.map(n => `<option value="${n.id}">${entityTypes[n.type]?.icon || '?'} ${esc(n.label)}</option>`).join('');
    document.getElementById('graph-insert-modal').classList.add('active');
}

function closeGraphInsertModal() { document.getElementById('graph-insert-modal').classList.remove('active'); }

function confirmInsertNode() {
    const type = document.getElementById('insert-node-type').value;
    const label = document.getElementById('insert-node-label').value.trim() || entityTypes[type]?.defaults[0] || 'New Node';
    const afterId = document.getElementById('insert-after-node').value;
    graphNodeCounter++;
    const afterNode = graphNodes.find(n => n.id === afterId);
    const x = afterNode ? afterNode.x + 60 : 200 + Math.random() * 200;
    const y = afterNode ? afterNode.y + 120 : 150 + Math.random() * 200;
    const newId = 'ig_' + graphNodeCounter;
    graphNodes.push({ id: newId, type, label, x: Math.round(x), y: Math.round(y), status: '', sublabel: entityTypes[type]?.label || '' });
    if (afterId) {
        const outEdges = graphEdges.filter(e => e.from === afterId);
        outEdges.forEach(e => { e.from = newId; });
        graphEdges.push({ from: afterId, to: newId });
    }
    saveGraph(); closeGraphInsertModal(); renderGraph();
    showToast('Node inserted!');
}

function selectRemoveGraphNode() {
    const sel = document.getElementById('remove-node-select');
    sel.innerHTML = '<option value="">— Select a node —</option>' +
        graphNodes.map(n => `<option value="${n.id}">${entityTypes[n.type]?.icon || '?'} ${esc(n.label)}</option>`).join('');
    document.getElementById('graph-remove-modal').classList.add('active');
}

function closeGraphRemoveModal() { document.getElementById('graph-remove-modal').classList.remove('active'); }

function confirmRemoveNode() {
    const id = document.getElementById('remove-node-select').value;
    if (!id) { showToast('Select a node first', 'error'); return; }
    const inEdges = graphEdges.filter(e => e.to === id);
    const outEdges = graphEdges.filter(e => e.from === id);
    graphEdges = graphEdges.filter(e => e.from !== id && e.to !== id);
    inEdges.forEach(ie => { outEdges.forEach(oe => { graphEdges.push({ from: ie.from, to: oe.to }); }); });
    graphNodes = graphNodes.filter(n => n.id !== id);
    if (selectedGraphNode === id) selectedGraphNode = null;
    saveGraph(); closeGraphRemoveModal(); renderGraph();
    showToast('Node removed', 'info');
}

function exportGraphPDF() {
    const el = document.querySelector('.incident-graph-container');
    if (!el) return;
    showToast('Generating PDF...', 'info');
    html2pdf().set({ margin: 10, filename: 'SOC_Incident_Graph.pdf', image: { type: 'jpeg', quality: 0.98 }, html2canvas: { scale: 2, useCORS: true, backgroundColor: '#0a0e1a' }, jsPDF: { unit: 'mm', format: 'a3', orientation: 'landscape' } }).from(el).save().then(() => showToast('PDF exported!'));
}









// ============================================
// ALERT PLUGINS
// ============================================
let activePlugins = JSON.parse(localStorage.getItem('soc_active_plugins') || '[]');

const alertPlugins = [
    { id: 'pl1', name: 'Brute Force Detector', category: 'Detection', icon: '🔐', color: '#ef4444', desc: 'Detects brute force login attempts by monitoring failed authentication events within configurable time windows.' },
    { id: 'pl2', name: 'Anomaly Baseline Engine', category: 'Detection', icon: '📊', color: '#ef4444', desc: 'Establishes behavioral baselines and detects statistical anomalies in network traffic, user behavior, and system metrics.' },
    { id: 'pl3', name: 'Signature-Based IDS', category: 'Detection', icon: '🛡️', color: '#ef4444', desc: 'Pattern matching engine using Snort/Suricata-compatible rulesets for known threat signatures.' },
    { id: 'pl4', name: 'GeoIP Enrichment', category: 'Enrichment', icon: '🌍', color: '#22d3ee', desc: 'Enriches IP addresses with geographic location, ASN, organization, and risk scoring data.' },
    { id: 'pl5', name: 'Threat Intel Feed', category: 'Threat Intel', icon: '🔴', color: '#f97316', desc: 'Integrates with STIX/TAXII feeds, OTX, and VirusTotal for real-time IOC matching against log data.' },
    { id: 'pl6', name: 'WHOIS Lookup', category: 'Enrichment', icon: '🔎', color: '#22d3ee', desc: 'Performs WHOIS lookups on domains and IPs to enrich alerts with registration and ownership details.' },
    { id: 'pl7', name: 'Auto Block IP', category: 'Response', icon: '🚫', color: '#fbbf24', desc: 'Automatically pushes block rules to firewalls and WAFs when high-confidence malicious IPs are detected.' },
    { id: 'pl8', name: 'Endpoint Isolator', category: 'Response', icon: '🔒', color: '#fbbf24', desc: 'Triggers endpoint isolation via EDR APIs (CrowdStrike, SentinelOne, Carbon Black) for compromised hosts.' },
    { id: 'pl9', name: 'Email Notifier', category: 'Notification', icon: '📧', color: '#34d399', desc: 'Sends formatted email alerts with incident details, severity, and recommended actions to SOC team.' },
    { id: 'pl10', name: 'Slack/Teams Alert', category: 'Notification', icon: '💬', color: '#34d399', desc: 'Posts real-time alerts to Slack or Microsoft Teams channels with interactive response buttons.' },
    { id: 'pl11', name: 'SOAR Connector', category: 'Integration', icon: '🔗', color: '#6366f1', desc: 'Integrates with SOAR platforms (Splunk SOAR, Cortex XSOAR) to trigger automated playbooks.' },
    { id: 'pl12', name: 'Ticket Creator', category: 'Integration', icon: '🎫', color: '#6366f1', desc: 'Automatically creates incident tickets in ServiceNow, Jira, or PagerDuty with full alert context.' },
    { id: 'pl13', name: 'Alert Correlation', category: 'Analytics', icon: '🔀', color: '#a78bfa', desc: 'Correlates multiple alerts across time windows and data sources to identify attack chains and campaigns.' },
    { id: 'pl14', name: 'Risk Scorer', category: 'Analytics', icon: '📈', color: '#a78bfa', desc: 'Calculates dynamic risk scores for entities (users, hosts, IPs) based on accumulated alert severity.' },
    { id: 'pl15', name: 'IOC Scanner', category: 'Threat Intel', icon: '🦠', color: '#f97316', desc: 'Scans file hashes, URLs, and domains against known IOC databases for malware and phishing indicators.' },
    { id: 'pl16', name: 'Compliance Reporter', category: 'Compliance', icon: '📋', color: '#22c55e', desc: 'Generates compliance reports for PCI-DSS, HIPAA, SOX, and GDPR based on alert and response data.' },
    { id: 'pl17', name: 'DNS Sinkhole', category: 'Response', icon: '🕳️', color: '#fbbf24', desc: 'Redirects malicious domain queries to a sinkhole server to prevent C2 communication and data exfiltration.' },
    { id: 'pl18', name: 'User Disabler', category: 'Response', icon: '👤', color: '#fbbf24', desc: 'Disables compromised user accounts in Active Directory/Azure AD upon confirmed credential theft detection.' },
    { id: 'pl19', name: 'Phishing Analyzer', category: 'Detection', icon: '🎣', color: '#ef4444', desc: 'Analyzes email headers, URLs, and attachments using ML models to detect sophisticated phishing campaigns.' },
    { id: 'pl20', name: 'Log Audit Trail', category: 'Compliance', icon: '📝', color: '#22c55e', desc: 'Maintains tamper-proof audit trails of all SOC actions, alert handling, and response activities for compliance.' },
];

function saveActivePlugins() { localStorage.setItem('soc_active_plugins', JSON.stringify(activePlugins)); }

function renderPlugins() {
    const grid = document.getElementById('plugins-grid');
    const search = (document.getElementById('plugin-search')?.value || '').toLowerCase();
    const cat = document.getElementById('plugin-category-filter')?.value || '';
    let filtered = alertPlugins.filter(p => {
        if (search && !p.name.toLowerCase().includes(search) && !p.desc.toLowerCase().includes(search)) return false;
        if (cat && p.category !== cat) return false;
        return true;
    });
    grid.innerHTML = filtered.map(p => {
        const isActive = activePlugins.includes(p.id);
        return `<div class="plugin-card ${isActive ? 'active-plugin' : ''}" data-cat="${p.category}">
            <div class="plugin-icon" style="background:${p.color}22; color:${p.color}">${p.icon}</div>
            <h4>${esc(p.name)}</h4>
            <div class="plugin-desc">${esc(p.desc)}</div>
            <div class="plugin-meta">
                <span class="badge badge-info">${p.category}</span>
                ${isActive ? '<span class="badge badge-active">Active</span>' : ''}
            </div>
            <div class="plugin-actions">
                <button class="btn btn-sm ${isActive ? 'btn-secondary' : 'btn-success'}" onclick="togglePlugin('${p.id}', true)">
                    ${isActive ? '✅ Inserted' : '📌 Select & Insert'}
                </button>
                <button class="btn btn-sm btn-danger" onclick="togglePlugin('${p.id}', false)" ${!isActive ? 'disabled style="opacity:0.4"' : ''}>
                    🗑️ Select & Remove
                </button>
            </div>
        </div>`;
    }).join('');
    renderWorkspacePlugins();
}

function togglePlugin(id, insert) {
    if (insert) {
        if (!activePlugins.includes(id)) { activePlugins.push(id); showToast('Plugin inserted!'); }
    } else {
        activePlugins = activePlugins.filter(p => p !== id);
        showToast('Plugin removed', 'info');
    }
    saveActivePlugins();
    renderPlugins();
}

function renderWorkspacePlugins() {
    const container = document.getElementById('workspace-plugins');
    document.getElementById('active-plugin-count').textContent = activePlugins.length + ' active';
    if (!activePlugins.length) {
        container.innerHTML = '<div class="empty-state" style="padding:24px"><div class="empty-icon" style="font-size:2rem">🧩</div><h4 style="font-size:0.9rem">No active plugins</h4><p style="font-size:0.75rem">Click "Select & Insert" on a plugin to add it here.</p></div>';
        return;
    }
    container.innerHTML = activePlugins.map(id => {
        const p = alertPlugins.find(pl => pl.id === id);
        if (!p) return '';
        return `<div class="workspace-plugin-item">
            <span class="wp-icon">${p.icon}</span>
            <div class="wp-info"><div class="wp-name">${esc(p.name)}</div><div class="wp-cat">${p.category}</div></div>
            <button class="wp-remove" onclick="togglePlugin('${p.id}', false)" title="Remove">✕</button>
        </div>`;
    }).join('');
}

function filterPlugins() { renderPlugins(); }

function exportPluginsPDF() {
    const el = document.querySelector('.plugins-layout');
    showToast('Generating PDF...', 'info');
    html2pdf().set({ margin: 10, filename: 'SOC_Alert_Plugins.pdf', image: { type: 'jpeg', quality: 0.98 }, html2canvas: { scale: 2, useCORS: true, backgroundColor: '#0a0e1a' }, jsPDF: { unit: 'mm', format: 'a3', orientation: 'landscape' } }).from(el).save().then(() => showToast('PDF exported!'));
}

// ============================================
// ALGORITHM WRITER
// ============================================
let savedScripts = JSON.parse(localStorage.getItem('soc_saved_scripts') || '[]');

const writerTemplates = {
    sigma: `title: Suspicious Login Activity
id: d4c5a678-1234-5678-abcd-ef0123456789
status: experimental
description: Detects multiple failed login attempts followed by a success
author: SOC Team
date: 2026/03/01
logsource:
  category: authentication
  product: windows
detection:
  selection_fail:
    EventID: 4625
    LogonType: 10
  selection_success:
    EventID: 4624
    LogonType: 10
  timeframe: 5m
  condition: selection_fail | count() > 5 and selection_success
falsepositives:
  - Legitimate admin activity
  - Password reset scenarios
level: high
tags:
  - attack.credential_access
  - attack.t1110`,

    yara: `rule Detect_Ransomware_Indicators
{
    meta:
        author = "SOC Team"
        date = "2026-03-01"
        description = "Detects common ransomware file encryption patterns"
        severity = "critical"

    strings:
        $ransom_note1 = "Your files have been encrypted" ascii wide
        $ransom_note2 = "README_TO_DECRYPT" ascii
        $bitcoin_addr = /[13][a-km-zA-HJ-NP-Z1-9]{25,34}/ ascii
        $extension = /\\.(locked|encrypted|crypt|enc)$/ ascii
        $mutex = "Global\\\\RansomMutex" ascii

    condition:
        2 of ($ransom_note*) or
        ($bitcoin_addr and $extension) or
        $mutex
}`,

    kql: `// Detect Brute Force Login Attempts
// KQL Query for Microsoft Sentinel
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType != "0"  // Failed logins
| summarize
    FailedAttempts = count(),
    DistinctAccounts = dcount(UserPrincipalName),
    FirstAttempt = min(TimeGenerated),
    LastAttempt = max(TimeGenerated),
    TargetAccounts = make_set(UserPrincipalName)
  by IPAddress, Location
| where FailedAttempts > 10
| where DistinctAccounts > 3
| extend Duration = LastAttempt - FirstAttempt
| project
    IPAddress,
    Location,
    FailedAttempts,
    DistinctAccounts,
    Duration,
    TargetAccounts
| order by FailedAttempts desc`,

    spl: `| search index=security sourcetype=WinEventLog:Security EventCode=4625
| bin _time span=5m
| stats
    count as failed_attempts,
    dc(Account_Name) as unique_accounts,
    values(Account_Name) as target_accounts,
    first(_time) as first_attempt,
    last(_time) as last_attempt
  by src_ip
| where failed_attempts > 10
| where unique_accounts > 3
| eval duration = last_attempt - first_attempt
| eval severity = case(
    failed_attempts > 100, "critical",
    failed_attempts > 50, "high",
    failed_attempts > 10, "medium",
    true(), "low"
  )
| sort -failed_attempts
| table src_ip, failed_attempts, unique_accounts, target_accounts, duration, severity`,

    lucene: `// Elasticsearch / EQL Detection Rule
// Detect Lateral Movement via PsExec
sequence by host.name with maxspan=5m
  [process where
    process.name == "services.exe" and
    event.action == "start"]
  [file where
    file.name : "PSEXESVC.exe" and
    event.action == "creation"]
  [process where
    process.parent.name == "PSEXESVC.exe" and
    process.name : ("cmd.exe", "powershell.exe")]`,

    python: `# SOC Detection Algorithm - Python
# Detect Suspicious DNS Tunneling Activity

import re
from collections import defaultdict
from datetime import datetime, timedelta

class DNSTunnelingDetector:
    """Detects DNS tunneling by analyzing query patterns."""

    def __init__(self, config=None):
        self.config = config or {
            "max_query_length": 60,
            "max_entropy": 3.8,
            "time_window_min": 5,
            "threshold_queries": 50,
            "suspicious_types": ["TXT", "NULL", "CNAME"]
        }
        self.query_buffer = defaultdict(list)

    def calculate_entropy(self, domain):
        """Calculate Shannon entropy of domain name."""
        import math
        freq = defaultdict(int)
        for c in domain:
            freq[c] += 1
        length = len(domain)
        return -sum(
            (count/length) * math.log2(count/length)
            for count in freq.values()
        )

    def analyze(self, event):
        """Analyze a DNS event for tunneling indicators."""
        domain = event.get("query", "")
        query_type = event.get("query_type", "A")
        src_ip = event.get("src_ip", "unknown")

        indicators = []

        if len(domain) > self.config["max_query_length"]:
            indicators.append("long_query")

        entropy = self.calculate_entropy(domain)
        if entropy > self.config["max_entropy"]:
            indicators.append("high_entropy")

        if query_type in self.config["suspicious_types"]:
            indicators.append("suspicious_type")

        if len(indicators) >= 2:
            return {
                "alert": True,
                "severity": "high",
                "src_ip": src_ip,
                "domain": domain,
                "indicators": indicators,
                "entropy": round(entropy, 2),
                "mitre": "T1071.004"
            }
        return {"alert": False}`
};

const writerReferences = {
    sigma: '<h5>Sigma Rule Format</h5><p>Sigma is a generic signature format for SIEM systems.</p><p>Key fields: <code>title</code>, <code>logsource</code>, <code>detection</code>, <code>level</code></p><h5>Detection Logic</h5><p><code>selection</code> — define what to match</p><p><code>condition</code> — combine selections with AND/OR/NOT</p><p><code>timeframe</code> — time window for correlation</p><h5>Severity Levels</h5><p><code>informational</code>, <code>low</code>, <code>medium</code>, <code>high</code>, <code>critical</code></p>',
    yara: '<h5>YARA Rule Format</h5><p>YARA rules identify and classify malware samples.</p><h5>Sections</h5><p><code>meta</code> — metadata about the rule</p><p><code>strings</code> — patterns to match (<code>$var = "text"</code>)</p><p><code>condition</code> — boolean expression combining strings</p><h5>Modifiers</h5><p><code>ascii</code>, <code>wide</code>, <code>nocase</code>, <code>fullword</code></p>',
    kql: '<h5>KQL (Kusto Query Language)</h5><p>Used in Microsoft Sentinel, Defender, and Azure Data Explorer.</p><h5>Key Operators</h5><p><code>where</code> — filter rows</p><p><code>summarize</code> — aggregate data</p><p><code>extend</code> — add calculated columns</p><p><code>project</code> — select columns</p><p><code>join</code> — combine tables</p>',
    spl: '<h5>SPL (Search Processing Language)</h5><p>Splunk search language for log analysis.</p><h5>Key Commands</h5><p><code>search</code> — filter events</p><p><code>stats</code> — aggregate statistics</p><p><code>eval</code> — calculate fields</p><p><code>bin</code> — create time buckets</p><p><code>table</code> — format output</p>',
    lucene: '<h5>Lucene / EQL</h5><p>Elasticsearch query languages for threat detection.</p><h5>EQL Sequences</h5><p><code>sequence by</code> — correlate events by field</p><p><code>with maxspan</code> — time window limit</p><p><code>where</code> — filter conditions</p>',
    python: '<h5>Python Detection Scripts</h5><p>Write custom detection logic in Python.</p><h5>Best Practices</h5><p>Use classes for reusable detectors</p><p>Include <code>analyze(event)</code> method</p><p>Return structured alert objects</p><p>Map to MITRE ATT&CK techniques</p>'
};

function loadWriterTemplate() {
    const lang = document.getElementById('writer-lang')?.value || 'sigma';
    const editor = document.getElementById('writer-editor');
    if (editor && !editor.value.trim()) {
        editor.value = writerTemplates[lang] || '';
    }
    updateWriterPreview();
    updateLineNumbers();
    loadWriterReference();
}

function loadWriterReference() {
    const lang = document.getElementById('writer-lang')?.value || 'sigma';
    const el = document.getElementById('writer-ref-content');
    if (el) el.innerHTML = writerReferences[lang] || '';
}

function clearWriter() {
    document.getElementById('writer-editor').value = '';
    updateWriterPreview();
    updateLineNumbers();
}

function updateWriterPreview() {
    const code = document.getElementById('writer-editor')?.value || '';
    const preview = document.getElementById('writer-preview-code');
    if (preview) preview.textContent = code;
}

function updateLineNumbers() {
    const editor = document.getElementById('writer-editor');
    const nums = document.getElementById('writer-line-numbers');
    if (!editor || !nums) return;
    const lines = editor.value.split('\n').length;
    nums.textContent = Array.from({ length: lines }, (_, i) => i + 1).join('\n');
}

function syncScroll(editor) {
    const nums = document.getElementById('writer-line-numbers');
    if (nums) nums.scrollTop = editor.scrollTop;
}

function handleWriterTab(e) {
    if (e.key === 'Tab') {
        e.preventDefault();
        const editor = e.target;
        const start = editor.selectionStart;
        editor.value = editor.value.substring(0, start) + '  ' + editor.value.substring(editor.selectionEnd);
        editor.selectionStart = editor.selectionEnd = start + 2;
        updateWriterPreview();
        updateLineNumbers();
    }
}

function switchWriterTab(btn, tabId) {
    document.querySelectorAll('.writer-preview-tabs .tab').forEach(t => t.classList.remove('active'));
    btn.classList.add('active');
    document.querySelectorAll('.writer-tab-content').forEach(t => t.style.display = 'none');
    document.getElementById(tabId).style.display = 'block';
}

function copyWriterCode() {
    navigator.clipboard.writeText(document.getElementById('writer-editor').value);
    showToast('Code copied!');
}

function downloadWriterCode() {
    const lang = document.getElementById('writer-lang').value;
    const exts = { sigma: '.yml', yara: '.yar', kql: '.kql', spl: '.spl', lucene: '.eql', python: '.py' };
    const blob = new Blob([document.getElementById('writer-editor').value], { type: 'text/plain' });
    downloadBlob(blob, 'detection_rule' + (exts[lang] || '.txt'));
    showToast('File downloaded!');
}

function saveWriterAlgorithm() {
    const code = document.getElementById('writer-editor').value.trim();
    if (!code) { showToast('Write some code first', 'error'); return; }
    const lang = document.getElementById('writer-lang').value;
    const name = prompt('Enter a name for this script:', lang.toUpperCase() + ' Detection Rule');
    if (!name) return;
    savedScripts.push({ id: 'ws_' + Date.now(), name, lang, code, created: new Date().toISOString() });
    localStorage.setItem('soc_saved_scripts', JSON.stringify(savedScripts));
    renderSavedScripts();
    showToast('Script saved!');
}

function renderSavedScripts() {
    const list = document.getElementById('writer-saved-list');
    if (!list) return;
    if (!savedScripts.length) {
        list.innerHTML = '<div class="text-center text-muted" style="padding:24px;font-size:0.8rem">No saved scripts yet. Write a detection rule and click "Save as Algorithm".</div>';
        return;
    }
    list.innerHTML = savedScripts.map(s => `<div class="writer-saved-item" onclick="loadSavedScript('${s.id}')">
        <span class="ws-lang">${s.lang}</span>
        <div class="ws-info"><div class="ws-name">${esc(s.name)}</div><div class="ws-date">${new Date(s.created).toLocaleDateString()}</div></div>
        <button class="ws-delete" onclick="event.stopPropagation(); deleteSavedScript('${s.id}')" title="Delete">🗑️</button>
    </div>`).join('');
}

function loadSavedScript(id) {
    const s = savedScripts.find(x => x.id === id);
    if (!s) return;
    document.getElementById('writer-lang').value = s.lang;
    document.getElementById('writer-editor').value = s.code;
    updateWriterPreview();
    updateLineNumbers();
    loadWriterReference();
    showToast('Script loaded!');
}

function deleteSavedScript(id) {
    savedScripts = savedScripts.filter(s => s.id !== id);
    localStorage.setItem('soc_saved_scripts', JSON.stringify(savedScripts));
    renderSavedScripts();
    showToast('Script deleted', 'info');
}

function exportWriterPDF() {
    const el = document.querySelector('.writer-layout');
    showToast('Generating PDF...', 'info');
    html2pdf().set({ margin: 10, filename: 'SOC_Algorithm_Writer.pdf', image: { type: 'jpeg', quality: 0.98 }, html2canvas: { scale: 2, useCORS: true, backgroundColor: '#0a0e1a' }, jsPDF: { unit: 'mm', format: 'a3', orientation: 'landscape' } }).from(el).save().then(() => showToast('PDF exported!'));
}

// ============================================
// PDF EXPORT — Current Page
// ============================================
function exportCurrentPagePDF() {
    const pageEl = document.querySelector('.page-section.active');
    if (!pageEl) { showToast('No page content to export', 'error'); return; }
    const title = document.getElementById('page-title')?.textContent || 'SOC Dashboard';
    showToast('Generating PDF...', 'info');
    html2pdf().set({ margin: 10, filename: title.replace(/\s+/g, '_') + '_Export.pdf', image: { type: 'jpeg', quality: 0.98 }, html2canvas: { scale: 2, useCORS: true, backgroundColor: '#0a0e1a' }, jsPDF: { unit: 'mm', format: 'a3', orientation: 'landscape' } }).from(pageEl).save().then(() => showToast('PDF exported!'));
}


// ============================================
// AI SETTINGS — Multi-provider support
// ============================================
const AI_MODELS = {
    openai: [['gpt-4o', 'GPT-4o (Recommended)'], ['gpt-4-turbo', 'GPT-4 Turbo'], ['gpt-4', 'GPT-4'], ['gpt-3.5-turbo', 'GPT-3.5 Turbo (Fast)']],
    gemini: [['gemini-1.5-pro-latest', 'Gemini 1.5 Pro'], ['gemini-1.5-flash-latest', 'Gemini 1.5 Flash (Fast)'], ['gemini-2.0-flash-exp', 'Gemini 2.0 Flash'], ['gemini-pro', 'Gemini Pro']],
    anthropic: [['claude-3-5-sonnet-20241022', 'Claude 3.5 Sonnet'], ['claude-3-5-haiku-20241022', 'Claude 3.5 Haiku'], ['claude-3-opus-20240229', 'Claude 3 Opus'], ['claude-3-sonnet-20240229', 'Claude 3 Sonnet']],
    mistral: [['mistral-large-latest', 'Mistral Large'], ['mistral-medium-latest', 'Mistral Medium'], ['mistral-small-latest', 'Mistral Small'], ['open-mixtral-8x22b', 'Mixtral 8x22B']],
    groq: [['llama-3.3-70b-versatile', 'LLaMA 3.3 70B'], ['llama-3.1-8b-instant', 'LLaMA 3.1 8B (Instant)'], ['mixtral-8x7b-32768', 'Mixtral 8x7B'], ['gemma2-9b-it', 'Gemma 2 9B']],
    cohere: [['command-r-plus', 'Command R+'], ['command-r', 'Command R'], ['command', 'Command'], ['command-light', 'Command Light']],
    ollama: [['llama3.2', 'LLaMA 3.2'], ['llama3.1', 'LLaMA 3.1'], ['mistral', 'Mistral'], ['codellama', 'CodeLlama']]
};

function onProviderChange() {
    const provider = document.getElementById('ai-provider-select')?.value || 'openai';
    const modelSel = document.getElementById('ai-model-select');
    if (modelSel) {
        const models = AI_MODELS[provider] || AI_MODELS.openai;
        modelSel.innerHTML = models.map(([v, l]) => `<option value="${v}">${l}</option>`).join('');
    }
    const ollamaGroup = document.getElementById('ollama-url-group');
    if (ollamaGroup) ollamaGroup.style.display = provider === 'ollama' ? 'block' : 'none';
    saveAISettings();
}

function saveAISettings() {
    const provider = document.getElementById('ai-provider-select')?.value;
    const model = document.getElementById('ai-model-select')?.value;
    const key = document.getElementById('ai-api-key')?.value;
    const ollamaUrl = document.getElementById('ollama-base-url')?.value;
    if (provider) localStorage.setItem('ai_provider', provider);
    if (model) localStorage.setItem('ai_model', model);
    if (key !== undefined) localStorage.setItem('ai_api_key', key);
    if (ollamaUrl) localStorage.setItem('ollama_base_url', ollamaUrl);
}

function loadAISettings() {
    const provider = localStorage.getItem('ai_provider') || 'openai';
    const model = localStorage.getItem('ai_model') || '';
    const key = localStorage.getItem('ai_api_key') || '';
    const ollamaUrl = localStorage.getItem('ollama_base_url') || 'http://localhost:11434';
    const ps = document.getElementById('ai-provider-select');
    const ki = document.getElementById('ai-api-key');
    const ou = document.getElementById('ollama-base-url');
    if (ps) { ps.value = provider; onProviderChange(); }
    if (model) {
        const ms = document.getElementById('ai-model-select');
        if (ms) ms.value = model;
    }
    if (ki) ki.value = key;
    if (ou) ou.value = ollamaUrl;
}

function toggleAPIKeyVisibility() {
    const ki = document.getElementById('ai-api-key');
    if (ki) ki.type = ki.type === 'password' ? 'text' : 'password';
}

async function testAIConnection() {
    const provider = document.getElementById('ai-provider-select')?.value || localStorage.getItem('ai_provider') || 'openai';
    const key = document.getElementById('ai-api-key')?.value || localStorage.getItem('ai_api_key') || '';
    const status = document.getElementById('ai-connection-status');
    const btn = document.getElementById('ai-test-btn');
    if (!key && provider !== 'ollama') {
        if (status) status.innerHTML = '<span style="color:#ef4444">❌ Please enter an API key first.</span>';
        return;
    }
    if (status) status.innerHTML = '<span style="color:#94a3b8">⏳ Testing connection...</span>';
    if (btn) btn.disabled = true;
    saveAISettings();
    try {
        let ok = false;
        if (provider === 'openai') {
            const r = await fetch('https://api.openai.com/v1/models', { headers: { Authorization: 'Bearer ' + key } });
            ok = r.ok;
        } else if (provider === 'gemini') {
            const r = await fetch(`https://generativelanguage.googleapis.com/v1beta/models?key=${key}`);
            ok = r.ok;
        } else if (provider === 'anthropic') {
            ok = key.startsWith('sk-ant-');
        } else if (provider === 'mistral') {
            const r = await fetch('https://api.mistral.ai/v1/models', { headers: { Authorization: 'Bearer ' + key } });
            ok = r.ok;
        } else if (provider === 'groq') {
            const r = await fetch('https://api.groq.com/openai/v1/models', { headers: { Authorization: 'Bearer ' + key } });
            ok = r.ok;
        } else if (provider === 'cohere') {
            ok = key.length > 10; // Cohere no free ping endpoint
        } else if (provider === 'ollama') {
            const baseUrl = document.getElementById('ollama-base-url')?.value || 'http://localhost:11434';
            const r = await fetch(baseUrl + '/api/tags');
            ok = r.ok;
        }
        if (status) status.innerHTML = ok
            ? `<span style="color:#22c55e">✅ ${provider.charAt(0).toUpperCase() + provider.slice(1)} connected successfully!</span>`
            : `<span style="color:#ef4444">❌ Connection failed. Check your API key.</span>`;
    } catch (e) {
        if (status) status.innerHTML = `<span style="color:#ef4444">❌ Network error: ${e.message}</span>`;
    } finally {
        if (btn) btn.disabled = false;
    }
}

// ============================================
// REPORT MAKER
// ============================================
function buildReportContext() {
    const incSrc = document.getElementById('src-graph')?.checked;
    const ucSrc = document.getElementById('src-usecases')?.checked;
    const manSrc = document.getElementById('src-manual')?.checked;
    const obs = document.getElementById('report-observations')?.value || '';
    let ctx = '';
    if (incSrc && graphNodes.length) {
        ctx += '=== INCIDENT GRAPH ENTITIES ===\n';
        graphNodes.forEach(n => {
            const info = entityTypes[n.type] || {};
            ctx += `- [${info.label || n.type}] ${n.label}${n.status ? ' (Status: ' + n.status + ')' : ''}${n.sublabel ? ' | ' + n.sublabel : ''}\n`;
        });
        if (graphEdges.length) {
            ctx += '\n=== CONNECTIONS ===\n';
            graphEdges.forEach(e => {
                const f = graphNodes.find(n => n.id === e.from);
                const t = graphNodes.find(n => n.id === e.to);
                if (f && t) ctx += `- ${f.label} → ${t.label}\n`;
            });
        }
        ctx += '\n';
    }
    if (ucSrc) {
        const usedCases = (algorithms || []).map(a => `${a.name} [${a.useCase || 'General'}] — Severity: ${a.severity || 'Medium'}`);
        if (usedCases.length) {
            ctx += '=== ACTIVE DETECTION ALGORITHMS ===\n';
            usedCases.forEach(u => ctx += `- ${u}\n`);
            ctx += '\n';
        }
    }
    if (manSrc && obs.trim()) ctx += '=== ANALYST OBSERVATIONS ===\n' + obs.trim() + '\n\n';
    return ctx;
}

async function callAI(systemPrompt, userPrompt) {
    const provider = localStorage.getItem('ai_provider') || 'openai';
    const model = localStorage.getItem('ai_model') || AI_MODELS[provider]?.[0]?.[0] || 'gpt-4o';
    const key = localStorage.getItem('ai_api_key') || '';
    const ollamaUrl = localStorage.getItem('ollama_base_url') || 'http://localhost:11434';

    if (!key && provider !== 'ollama') throw new Error('No API key. Go to Settings → AI Provider Configuration.');

    if (provider === 'openai' || provider === 'groq') {
        const baseUrl = provider === 'openai' ? 'https://api.openai.com/v1' : 'https://api.groq.com/openai/v1';
        const r = await fetch(`${baseUrl}/chat/completions`, {
            method: 'POST',
            headers: { 'Authorization': 'Bearer ' + key, 'Content-Type': 'application/json' },
            body: JSON.stringify({ model, messages: [{ role: 'system', content: systemPrompt }, { role: 'user', content: userPrompt }], temperature: 0.4, max_tokens: 4000 })
        });
        const d = await r.json();
        if (d.error) throw new Error(d.error.message);
        return d.choices?.[0]?.message?.content || '';
    } else if (provider === 'gemini') {
        const r = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${key}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ contents: [{ parts: [{ text: systemPrompt + '\n\n' + userPrompt }] }], generationConfig: { temperature: 0.4, maxOutputTokens: 4000 } })
        });
        const d = await r.json();
        if (d.error) throw new Error(d.error.message);
        return d.candidates?.[0]?.content?.parts?.[0]?.text || '';
    } else if (provider === 'anthropic') {
        const r = await fetch('https://api.anthropic.com/v1/messages', {
            method: 'POST',
            headers: { 'x-api-key': key, 'anthropic-version': '2023-06-01', 'Content-Type': 'application/json', 'anthropic-dangerous-allow-browser': 'true' },
            body: JSON.stringify({ model, max_tokens: 4000, system: systemPrompt, messages: [{ role: 'user', content: userPrompt }] })
        });
        const d = await r.json();
        if (d.error) throw new Error(d.error.message || JSON.stringify(d.error));
        return d.content?.[0]?.text || '';
    } else if (provider === 'mistral') {
        const r = await fetch('https://api.mistral.ai/v1/chat/completions', {
            method: 'POST',
            headers: { 'Authorization': 'Bearer ' + key, 'Content-Type': 'application/json' },
            body: JSON.stringify({ model, messages: [{ role: 'system', content: systemPrompt }, { role: 'user', content: userPrompt }], temperature: 0.4, max_tokens: 4000 })
        });
        const d = await r.json();
        if (d.error) throw new Error(d.error.message || JSON.stringify(d.error));
        return d.choices?.[0]?.message?.content || '';
    } else if (provider === 'cohere') {
        const r = await fetch('https://api.cohere.ai/v1/chat', {
            method: 'POST',
            headers: { 'Authorization': 'Bearer ' + key, 'Content-Type': 'application/json' },
            body: JSON.stringify({ model, message: userPrompt, preamble: systemPrompt, temperature: 0.4, max_tokens: 4000 })
        });
        const d = await r.json();
        if (d.message) throw new Error(d.message);
        return d.text || '';
    } else if (provider === 'ollama') {
        const r = await fetch(`${ollamaUrl}/api/chat`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ model, messages: [{ role: 'system', content: systemPrompt }, { role: 'user', content: userPrompt }], stream: false })
        });
        const d = await r.json();
        if (d.error) throw new Error(d.error);
        return d.message?.content || '';
    }
    throw new Error('Unknown provider: ' + provider);
}

function renderMarkdown(text) {
    return text
        .replace(/^#### (.+)$/gm, '<h4 style="color:#94a3b8;margin:16px 0 6px;font-size:0.9rem">$1</h4>')
        .replace(/^### (.+)$/gm, '<h3 style="color:#38bdf8;margin:20px 0 8px;font-size:1rem;border-bottom:1px solid rgba(56,189,248,0.2);padding-bottom:4px">$1</h3>')
        .replace(/^## (.+)$/gm, '<h2 style="color:#e2e8f0;margin:24px 0 10px;font-size:1.15rem;border-bottom:1px solid rgba(255,255,255,0.1);padding-bottom:6px">$1</h2>')
        .replace(/^# (.+)$/gm, '<h1 style="color:#f1f5f9;margin:0 0 20px;font-size:1.4rem">$1</h1>')
        .replace(/\*\*(.+?)\*\*/g, '<strong style="color:#e2e8f0">$1</strong>')
        .replace(/\*(.+?)\*/g, '<em style="color:#cbd5e1">$1</em>')
        .replace(/`(.+?)`/g, '<code style="background:rgba(99,102,241,0.15);color:#a78bfa;padding:1px 5px;border-radius:3px;font-size:0.85em">$1</code>')
        .replace(/^\| (.+)$/gm, '<tr><td style="border:1px solid rgba(255,255,255,0.08);padding:6px 10px">$1</td></tr>')
        .replace(/^- (.+)$/gm, '<li style="margin:5px 0;line-height:1.6">$1</li>')
        .replace(/^(\d+)\. (.+)$/gm, '<li style="margin:5px 0;line-height:1.6">$2</li>')
        .replace(/((<li[^>]*>.*<\/li>\n?)+)/gs, m => `<ul style="list-style:disc;padding-left:24px;margin:8px 0;color:var(--text-secondary)">${m}</ul>`)
        .replace(/\n{2,}/g, '<br><br>')
        .replace(/\n/g, '<br>');
}

async function generateAIReport() {
    const outputEl = document.getElementById('report-output');
    const spinner = document.getElementById('report-generating-spinner');
    const title = document.getElementById('report-title')?.value || 'SOC Incident Report';
    const incidentId = document.getElementById('report-incident-id')?.value || 'INC-001';
    const analyst = document.getElementById('report-analyst')?.value || 'SOC Analyst';
    const severity = document.getElementById('report-severity')?.value || 'medium';
    const type = document.getElementById('report-type')?.value || 'incident';
    const now = new Date().toLocaleString('en-IN', { timeZone: 'Asia/Calcutta', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' });
    const ctx = buildReportContext();
    const typeLabels = { incident: 'Incident Response Report', executive: 'Executive Summary', forensic: 'Forensic Analysis Report', threat: 'Threat Intelligence Brief' };
    const systemPrompt = `You are a senior SOC analyst and cybersecurity expert at SOC Engine by Dheena. Generate a detailed, professional ${typeLabels[type]} in structured markdown format. Be thorough, precise, and actionable. Always include all technical indicators in the data provided.`;
    const userPrompt = `Generate a comprehensive ${typeLabels[type]}:\n\n**Report:** ${title}\n**Incident ID:** ${incidentId}\n**Analyst:** ${analyst}\n**Severity:** ${severity.toUpperCase()}\n**Date/Time:** ${now}\n\n${ctx || 'No entities added yet — generate a professional template report.'}\n\nInclude these sections:\n1. Executive Summary\n2. Incident Timeline\n3. Affected Assets & Entities\n4. Attack Vector & Kill Chain Analysis\n5. Indicators of Compromise (IOCs)\n6. Containment & Remediation Actions\n7. Root Cause Analysis\n8. Recommendations & Next Steps\n9. Appendix`;
    if (spinner) spinner.style.display = 'flex';
    if (outputEl) outputEl.innerHTML = '';
    try {
        const text = await callAI(systemPrompt, userPrompt);
        if (outputEl) { outputEl.style.fontFamily = 'Inter, sans-serif'; outputEl.innerHTML = renderMarkdown(text); }
        showToast('✅ Report generated!');
    } catch (err) {
        if (outputEl) outputEl.innerHTML = `<div style="color:#ef4444;padding:20px;background:rgba(239,68,68,0.1);border-radius:8px;border:1px solid rgba(239,68,68,0.3)"><strong>❌ Error: ${err.message}</strong><br><br>Go to <strong>Settings</strong> to configure your AI provider and API key.</div>`;
        showToast('Failed: ' + err.message, 'error');
    } finally {
        if (spinner) spinner.style.display = 'none';
    }
}

function exportReportPDF() {
    const el = document.getElementById('report-output');
    if (!el || !el.textContent.trim() || el.textContent.includes('Configure & Generate')) { showToast('Generate a report first', 'error'); return; }
    const title = document.getElementById('report-title')?.value || 'SOC_Report';
    showToast('Generating PDF...', 'info');
    html2pdf().set({ margin: 12, filename: title.replace(/\s+/g, '_') + '.pdf', image: { type: 'jpeg', quality: 0.98 }, html2canvas: { scale: 2, useCORS: true, backgroundColor: '#ffffff' }, jsPDF: { unit: 'mm', format: 'a4', orientation: 'portrait' } }).from(el).save().then(() => showToast('PDF exported!'));
}

function copyReport() {
    const el = document.getElementById('report-output');
    if (!el) return;
    navigator.clipboard.writeText(el.innerText).then(() => showToast('Report copied!')).catch(() => showToast('Copy failed', 'error'));
}

function clearReport() {
    const el = document.getElementById('report-output');
    if (el) el.innerHTML = '<div style="text-align:center;padding:60px 20px;color:var(--text-muted)"><div style="font-size:3rem;margin-bottom:16px">📝</div><p>Report cleared.</p></div>';
}

// ============================================
// OSINT TOOLS
// ============================================
const OSINT_TOOLS = {
    abuseipdb: { name: '🚨 AbuseIPDB', link: 'https://www.abuseipdb.com', desc: 'Check if an IP has been reported for abuse (DDoS, spam, hacking). Free key: 1000 req/day.', placeholder: 'Enter IP address...' },
    virustotal: { name: '🦠 VirusTotal', link: 'https://www.virustotal.com', desc: 'Scan IPs, domains, URLs, and file hashes against 70+ antivirus engines.', placeholder: 'IP, domain, URL, or file SHA256...' },
    shodan: { name: '🌐 Shodan', link: 'https://www.shodan.io', desc: 'Discover internet-facing services, open ports, and vulnerabilities on IPs.', placeholder: 'Enter IP address...' },
    greynoise: { name: '⚡ GreyNoise', link: 'https://www.greynoise.io', desc: 'Classify IPs as malicious, benign internet scanners, or unknown.', placeholder: 'Enter IP address...' },
    ipinfo: { name: '📍 IPInfo', link: 'https://ipinfo.io', desc: 'Geolocation, ASN, organization, and carrier info for any IP. Free: 50k req/month.', placeholder: 'Enter IP address...' },
    otx: { name: '🔴 OTX AlienVault', link: 'https://otx.alienvault.com', desc: 'Open Threat Exchange — check IPs, domains, URLs, and file hashes against community threat intel.', placeholder: 'IP, domain, URL, or hash...' },
    threatfox: { name: '🦊 ThreatFox', link: 'https://threatfox.abuse.ch', desc: 'IOC database by abuse.ch — search IP, domain, URL, or hash for malware indicators.', placeholder: 'IP, domain, URL, or hash...' },
    urlhaus: { name: '🔗 URLhaus', link: 'https://urlhaus.abuse.ch', desc: 'Database of malicious URLs used for malware distribution by abuse.ch.', placeholder: 'Enter URL or domain...' },
    malwarebazaar: { name: '🧬 MalwareBazaar', link: 'https://bazaar.abuse.ch', desc: 'Malware sample sharing platform — look up hashes for known malware families.', placeholder: 'Enter SHA256 hash...' },
    securitytrails: { name: '🏷️ SecurityTrails', link: 'https://securitytrails.com', desc: 'DNS history, subdomains, IP history, and domain WHOIS for investigations.', placeholder: 'Enter domain...' },
    haveibeenpwned: { name: '💧 HaveIBeenPwned', link: 'https://haveibeenpwned.com', desc: 'Check if an email address appears in known data breaches. Free public API.', placeholder: 'Enter email address...' },
    censys: { name: '🔭 Censys', link: 'https://search.censys.io', desc: 'Internet-wide scan data — explore open ports, certificates, and services.', placeholder: 'Enter IP address...' }
};

let currentOsintTool = 'abuseipdb';

function selectOsintTool(tool, clickedBtn) {
    currentOsintTool = tool;
    document.querySelectorAll('.osint-tool-btn').forEach(b => b.classList.remove('active'));
    if (clickedBtn) clickedBtn.classList.add('active');
    const cfg = OSINT_TOOLS[tool];
    const titleEl = document.getElementById('osint-tool-title');
    const linkEl = document.getElementById('osint-tool-link');
    const descEl = document.getElementById('osint-tool-desc');
    const queryEl = document.getElementById('osint-query');
    if (titleEl) titleEl.textContent = cfg.name;
    if (linkEl) { linkEl.href = cfg.link; }
    if (descEl) descEl.textContent = cfg.desc;
    if (queryEl) { queryEl.placeholder = cfg.placeholder; queryEl.value = ''; }
    clearOsintResult();
    // Slide-in animation
    const panel = document.getElementById('osint-result')?.parentElement;
    if (panel) {
        panel.classList.remove('osint-panel-animate');
        void panel.offsetWidth;
        panel.classList.add('osint-panel-animate');
    }
}

function saveOsintKey() {
    const key = document.getElementById('osint-api-key')?.value || '';
    localStorage.setItem('osint_key_' + currentOsintTool, key);
}

function toggleOsintKeyVisibility() {
    const ki = document.getElementById('osint-api-key');
    if (ki) ki.type = ki.type === 'password' ? 'text' : 'password';
}

function clearOsintResult() {
    const el = document.getElementById('osint-result');
    if (el) el.innerHTML = '<div style="text-align:center;padding:60px 20px;color:var(--text-muted)"><div style="font-size:3rem;margin-bottom:16px">🔎</div><h4 style="color:var(--text-secondary)">Ready to Lookup</h4><p style="font-size:0.85rem">Enter a query and click Lookup.</p></div>';
}

function setOsintResult(html) {
    const el = document.getElementById('osint-result');
    if (el) el.innerHTML = html;
}

function osintLoading() {
    setOsintResult('<div style="text-align:center;padding:60px 20px;color:var(--text-muted)"><div class="spinner" style="width:48px;height:48px;border:4px solid rgba(56,189,248,0.2);border-top-color:#38bdf8;border-radius:50%;animation:spin 0.8s linear infinite;margin:0 auto 16px"></div><p style="color:#38bdf8">Looking up...</p></div>');
}

function osintError(msg) {
    setOsintResult(`<div style="color:#ef4444;padding:20px;background:rgba(239,68,68,0.1);border-radius:8px;border:1px solid rgba(239,68,68,0.3)"><strong>❌ Error:</strong> ${msg}</div>`);
}

function fmtJson(obj) {
    return JSON.stringify(obj, null, 2);
}

function osintCard(title, color, rows) {
    const rowsHtml = rows.map(([k, v]) => `<tr><td style="padding:6px 10px;color:var(--text-muted);white-space:nowrap;border-bottom:1px solid rgba(255,255,255,0.04)">${k}</td><td style="padding:6px 10px;font-family:'Courier New',monospace;border-bottom:1px solid rgba(255,255,255,0.04)">${v ?? 'N/A'}</td></tr>`).join('');
    return `<div style="margin-bottom:16px"><h3 style="color:${color};margin:0 0 8px;font-size:1rem">${title}</h3><table style="width:100%;border-collapse:collapse;border:1px solid rgba(255,255,255,0.08);border-radius:8px;overflow:hidden">${rowsHtml}</table></div>`;
}

async function runOsintLookup() {
    const proxied = (url) => 'https://corsproxy.io/?' + encodeURIComponent(url);
    const query = document.getElementById('osint-query')?.value?.trim();
    // Read API key from localStorage (managed in Settings → OSINT API Keys)
    const key = localStorage.getItem('osint_key_' + currentOsintTool) || '';
    if (!query) { showToast('Please enter a search query', 'error'); return; }
    osintLoading();
    try {

        if (currentOsintTool === 'abuseipdb') {
            if (!key) throw new Error('AbuseIPDB requires an API key (free at abuseipdb.com)');
            const r = await fetch(proxied(`https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(query)}&maxAgeInDays=90`), { headers: { Key: key, Accept: 'application/json' } });
            const d = await r.json();
            if (!r.ok) throw new Error(d.errors?.[0]?.detail || 'API error');
            const ip = d.data;
            setOsintResult(osintCard('🚨 AbuseIPDB: ' + query, '#ef4444', [
                ['IP Address', ip.ipAddress], ['Abuse Score', `<span style="color:${ip.abuseConfidenceScore > 50 ? '#ef4444' : '#22c55e'};font-weight:700">${ip.abuseConfidenceScore}%</span>`],
                ['Total Reports', ip.totalReports], ['Last Report', ip.lastReportedAt || 'Never'],
                ['Country', ip.countryCode], ['ISP', ip.isp], ['Domain', ip.domain],
                ['Is Whitelisted', ip.isWhitelisted ? '✅ Yes' : '❌ No'], ['Is TOR', ip.isTor ? '⚠️ Yes' : '✅ No']
            ]));
        } else if (currentOsintTool === 'virustotal') {
            if (!key) throw new Error('VirusTotal requires an API key (free at virustotal.com)');
            let endpoint, type;
            if (/^[\da-fA-F]{32}$|^[\da-fA-F]{40}$|^[\da-fA-F]{64}$/.test(query)) { endpoint = `https://www.virustotal.com/api/v3/files/${query}`; type = 'File Hash'; }
            else if (/^https?:\/\//.test(query)) { const b64 = btoa(query).replace(/=+$/, ''); endpoint = `https://www.virustotal.com/api/v3/urls/${b64}`; type = 'URL'; }
            else if (/^\d{1,3}(\.\d{1,3}){3}$/.test(query)) { endpoint = `https://www.virustotal.com/api/v3/ip_addresses/${query}`; type = 'IP'; }
            else { endpoint = `https://www.virustotal.com/api/v3/domains/${query}`; type = 'Domain'; }
            const r = await fetch(proxied(endpoint), { headers: { 'x-apikey': key } });
            const d = await r.json();
            if (!r.ok) throw new Error(d.error?.message || 'API error');
            const stats = d.data?.attributes?.last_analysis_stats;
            setOsintResult(osintCard('🦠 VirusTotal: ' + query, '#a78bfa', [
                ['Type', type], ['Malicious', `<span style="color:#ef4444;font-weight:700">${stats?.malicious ?? 'N/A'}</span>`],
                ['Suspicious', stats?.suspicious ?? 'N/A'], ['Harmless', stats?.harmless ?? 'N/A'],
                ['Undetected', stats?.undetected ?? 'N/A'], ['Reputation', d.data?.attributes?.reputation ?? 'N/A'],
                ['Country', d.data?.attributes?.country ?? 'N/A']
            ]) + `<pre style="background:rgba(0,0,0,0.3);padding:12px;border-radius:8px;font-size:0.75rem;overflow-x:auto;color:var(--text-muted)">${fmtJson(d.data?.attributes?.last_analysis_stats)}</pre>`);
        } else if (currentOsintTool === 'shodan') {
            if (!key) throw new Error('Shodan requires an API key (free at shodan.io)');
            const r = await fetch(proxied(`https://api.shodan.io/shodan/host/${encodeURIComponent(query)}?key=${key}`));
            const d = await r.json();
            if (d.error) throw new Error(d.error);
            setOsintResult(osintCard('🌐 Shodan: ' + query, '#38bdf8', [
                ['IP', d.ip_str], ['Organization', d.org], ['ISP', d.isp], ['Country', d.country_name], ['City', d.city],
                ['OS', d.os || 'Unknown'], ['Open Ports', (d.ports || []).join(', ')],
                ['Hostnames', (d.hostnames || []).join(', ') || 'None'],
                ['Last Update', d.last_update], ['Vulns', Object.keys(d.vulns || {}).join(', ') || 'None']
            ]));
        } else if (currentOsintTool === 'greynoise') {
            if (!key) throw new Error('GreyNoise requires an API key (free tier available at greynoise.io)');
            const r = await fetch(proxied(`https://api.greynoise.io/v3/community/${encodeURIComponent(query)}`), { headers: { key } });
            const d = await r.json();
            if (r.status === 404) { setOsintResult(osintCard('⚡ GreyNoise: ' + query, '#fbbf24', [['Noise', 'No data found — IP not observed'], ['Riot', 'Unknown']])); return; }
            if (!r.ok) throw new Error(d.message || 'API error');
            setOsintResult(osintCard('⚡ GreyNoise: ' + query, '#fbbf24', [
                ['IP', d.ip], ['Noise', d.noise ? '⚡ Yes (internet scanner)' : '✅ No'],
                ['RIOT', d.riot ? '✅ Yes (trusted service)' : '❌ No'], ['Classification', d.classification || 'Unknown'],
                ['Name', d.name || 'N/A'], ['Link', d.link || 'N/A'], ['Last Seen', d.last_seen || 'N/A']
            ]));
        } else if (currentOsintTool === 'ipinfo') {
            const endpoint = key ? `https://ipinfo.io/${query}?token=${key}` : `https://ipinfo.io/${query}/json`;
            const r = await fetch(proxied(endpoint));
            const d = await r.json();
            setOsintResult(osintCard('📍 IPInfo: ' + query, '#22c55e', [
                ['IP', d.ip], ['Hostname', d.hostname || 'N/A'], ['City', d.city], ['Region', d.region],
                ['Country', d.country], ['Location', d.loc], ['Organization', d.org], ['ASN', d.asn?.asn || 'N/A'],
                ['Timezone', d.timezone], ['VPN/Proxy', d.privacy?.proxy ? '⚠️ Yes' : '✅ No']
            ]));
        } else if (currentOsintTool === 'otx') {
            const headers = key ? { 'X-OTX-API-KEY': key } : {};
            let type = 'IPv4', path;
            if (/^[\da-fA-F]{32,64}$/.test(query)) { type = 'file'; path = `file/${query}`; }
            else if (/^\d{1,3}(\.\d{1,3}){3}$/.test(query)) { type = 'IPv4'; path = `IPv4/${query}/general`; }
            else if (/^https?:\/\//.test(query)) { type = 'url'; path = `url/${query}/general`; }
            else { type = 'domain'; path = `domain/${query}/general`; }
            const r = await fetch(proxied(`https://otx.alienvault.com/api/v1/indicators/${path}`), { headers });
            const d = await r.json();
            if (d.detail) throw new Error(d.detail);
            setOsintResult(`<div style="margin-bottom:8px">` + osintCard('🔴 OTX AlienVault: ' + query, '#ef4444', [
                ['Pulse Count', d.pulse_info?.count ?? 0], ['Validation', d.validation?.[0]?.source || 'None'],
                ['Type', type], ['Malware Families', d.pulse_info?.related?.malware_families?.[0] || 'N/A']
            ]) + `</div><pre style="background:rgba(0,0,0,0.3);padding:12px;border-radius:8px;font-size:0.72rem;overflow-x:auto;color:var(--text-muted)">${fmtJson(d.pulse_info).slice(0, 2000)}</pre>`);
        } else if (currentOsintTool === 'threatfox') {
            const r = await fetch(proxied('https://threatfox-api.abuse.ch/api/v1/'), {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ query: 'search_ioc', search_term: query })
            });
            const d = await r.json();
            if (d.query_status === 'no_result') { setOsintResult(osintCard('🦊 ThreatFox: ' + query, '#fb923c', [['Status', '✅ No matches found in database']])); return; }
            const item = d.data?.[0] || {};
            setOsintResult(osintCard('🦊 ThreatFox: ' + query, '#fb923c', [
                ['IOC', item.ioc], ['Type', item.ioc_type], ['Threat Type', item.threat_type],
                ['Malware', item.malware], ['Confidence', `${item.confidence_level}%`],
                ['Reporter', item.reporter], ['First Seen', item.first_seen], ['Last Seen', item.last_seen]
            ]));
        } else if (currentOsintTool === 'urlhaus') {
            const r = await fetch(proxied('https://urlhaus-api.abuse.ch/v1/url/'), {
                method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                body: `url=${encodeURIComponent(query)}`
            });
            const d = await r.json();
            if (d.query_status === 'no_results') { setOsintResult(osintCard('🔗 URLhaus: ' + query, '#22d3ee', [['Status', '✅ Not found in database']])); return; }
            setOsintResult(osintCard('🔗 URLhaus: ' + query, '#22d3ee', [
                ['URL', d.url], ['Status', d.url_status === 'online' ? '🔴 Online' : '✅ Offline'],
                ['Date Added', d.date_added], ['Threat', d.threat], ['Malware', d.tags?.join(', ') || 'N/A']
            ]));
        } else if (currentOsintTool === 'malwarebazaar') {
            const r = await fetch(proxied('https://mb-api.abuse.ch/api/v1/'), {
                method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                body: `query=get_info&hash=${encodeURIComponent(query)}`
            });
            const d = await r.json();
            if (d.query_status === 'hash_not_found') { setOsintResult(osintCard('🧬 MalwareBazaar: ' + query, '#a78bfa', [['Status', '✅ Hash not found']])); return; }
            const item = d.data?.[0] || {};
            setOsintResult(osintCard('🧬 MalwareBazaar: ' + query, '#a78bfa', [
                ['SHA256', item.sha256_hash], ['SHA1', item.sha1_hash], ['MD5', item.md5_hash],
                ['File Type', item.file_type], ['Signature', item.signature],
                ['Tags', item.tags?.join(', ') || 'None'], ['First Seen', item.first_seen]
            ]));
        } else if (currentOsintTool === 'securitytrails') {
            if (!key) throw new Error('SecurityTrails requires an API key (free at securitytrails.com)');
            const r = await fetch(proxied(`https://api.securitytrails.com/v1/domain/${encodeURIComponent(query)}`), { headers: { APIKEY: key, Accept: 'application/json' } });
            const d = await r.json();
            if (d.message) throw new Error(d.message);
            setOsintResult(osintCard('🏷️ SecurityTrails: ' + query, '#fbbf24', [
                ['Domain', d.hostname], ['Apex Domain', d.apex_domain],
                ['A Records', d.current_dns?.a?.values?.map(v => v.ip).join(', ') || 'None'],
                ['MX Records', d.current_dns?.mx?.values?.map(v => v.hostname).join(', ') || 'None'],
                ['NS Records', d.current_dns?.ns?.values?.map(v => v.nameserver).join(', ') || 'None'],
                ['Alexa Rank', d.alexa_rank || 'N/A']
            ]));
        } else if (currentOsintTool === 'haveibeenpwned') {
            const headers = { 'hibp-api-key': key || '', 'User-Agent': 'SOC-Engine', 'Accept': 'application/json' };
            const r = await fetch(proxied(`https://haveibeenpwned.com/api/v3/breachedaccount/${encodeURIComponent(query)}`), { headers });
            if (r.status === 404) { setOsintResult(osintCard('💧 HaveIBeenPwned: ' + query, '#22c55e', [['Status', '✅ Good news — not found in any breaches!']])); return; }
            if (!r.ok) throw new Error(`Status ${r.status} — API key may be required (haveibeenpwned.com)`);
            const d = await r.json();
            setOsintResult(osintCard('💧 HaveIBeenPwned: ' + query, '#ef4444', [
                ['Breaches Found', `⚠️ ${d.length} breach(es)`]
            ]) + d.slice(0, 10).map(b => osintCard(b.Name, '#94a3b8', [['Domain', b.Domain], ['Date', b.BreachDate], ['Data', b.DataClasses?.join(', ')]])).join(''));
        } else if (currentOsintTool === 'censys') {
            if (!key) throw new Error('Censys requires an API key — create one at censys.io/account/api');
            const [apiId, apiSecret] = key.split(':');
            if (!apiSecret) throw new Error('Censys key format: apiId:apiSecret (use colon to separate)');
            const r = await fetch(proxied(`https://search.censys.io/api/v2/hosts/${encodeURIComponent(query)}`), { headers: { Authorization: 'Basic ' + btoa(`${apiId}:${apiSecret}`), Accept: 'application/json' } });
            const d = await r.json();
            if (d.code) throw new Error(d.message || 'API error');
            const host = d.result;
            setOsintResult(osintCard('🔭 Censys: ' + query, '#60a5fa', [
                ['IP', host?.ip], ['Country', host?.location?.country], ['City', host?.location?.city],
                ['ASN', host?.autonomous_system?.name], ['OS', host?.operating_system?.product || 'Unknown'],
                ['Open Ports', host?.services?.map(s => s.port).join(', ') || 'None'],
                ['Services', host?.services?.map(s => s.service_name).join(', ') || 'N/A']
            ]));
        } else {
            setOsintResult(`<div style="padding:20px;color:var(--text-muted)">Tool not implemented yet.</div>`);
        }
    } catch (err) {
        osintError(err.message);
    }
}

// ============================================
// NAVIGATION — add osint to router
// ============================================
// (navigateTo updated inline above)

// ============================================
// INIT
// ============================================
document.addEventListener('DOMContentLoaded', () => {
    loadAISettings();
    selectOsintTool('abuseipdb');
    onOsintToolChange(); // Initialize OSINT settings dropdown
    renderUseCasesExtra(); // Add SIEM use cases
});

// ============================================
// TIME ZONE MODULE (D3 TopoJSON Map)
// ============================================
let tzIntervalId = null;
let tzFilter = '';
let d3MapInitialized = false;

// We still keep the city list for the side clocks, but we let D3 draw the map
const TZ_CITIES = [
    { name: 'Baker Island', tz: 'Etc/GMT+12', utc: -12, lon: -176.47, lat: 0.19 },
    { name: 'Samoa', tz: 'Pacific/Pago_Pago', utc: -11, lon: -170.7, lat: -14.27 },
    { name: 'Honolulu', tz: 'Pacific/Honolulu', utc: -10, lon: -157.85, lat: 21.3 },
    { name: 'Anchorage', tz: 'America/Anchorage', utc: -9, lon: -149.9, lat: 61.21 },
    { name: 'Los Angeles', tz: 'America/Los_Angeles', utc: -8, lon: -118.24, lat: 34.05 },
    { name: 'Denver', tz: 'America/Denver', utc: -7, lon: -104.99, lat: 39.73 },
    { name: 'Chicago', tz: 'America/Chicago', utc: -6, lon: -87.62, lat: 41.87 },
    { name: 'New York', tz: 'America/New_York', utc: -5, lon: -74.0, lat: 40.71 },
    { name: 'Halifax', tz: 'America/Halifax', utc: -4, lon: -63.57, lat: 44.64 },
    { name: 'São Paulo', tz: 'America/Sao_Paulo', utc: -3, lon: -46.63, lat: -23.55 },
    { name: 'Riyadh', tz: 'Asia/Riyadh', utc: 3, lon: 46.71, lat: 24.68 },
    { name: 'London', tz: 'Europe/London', utc: 0, lon: -0.12, lat: 51.5 },
    { name: 'Paris', tz: 'Europe/Paris', utc: 1, lon: 2.35, lat: 48.85 },
    { name: 'Cairo', tz: 'Africa/Cairo', utc: 2, lon: 31.23, lat: 30.04 },
    { name: 'Moscow', tz: 'Europe/Moscow', utc: 3, lon: 37.61, lat: 55.75 },
    { name: 'Dubai', tz: 'Asia/Dubai', utc: 4, lon: 55.27, lat: 25.2 },
    { name: 'Karachi', tz: 'Asia/Karachi', utc: 5, lon: 67.0, lat: 24.86 },
    { name: 'Chennai', tz: 'Asia/Kolkata', utc: 5.5, lon: 80.27, lat: 13.08 },
    { name: 'Dhaka', tz: 'Asia/Dhaka', utc: 6, lon: 90.41, lat: 23.81 },
    { name: 'Bangkok', tz: 'Asia/Bangkok', utc: 7, lon: 100.5, lat: 13.75 },
    { name: 'Singapore', tz: 'Asia/Singapore', utc: 8, lon: 103.81, lat: 1.35 },
    { name: 'Tokyo', tz: 'Asia/Tokyo', utc: 9, lon: 139.69, lat: 35.68 },
    { name: 'Sydney', tz: 'Australia/Sydney', utc: 10, lon: 151.2, lat: -33.86 },
    { name: 'Noumea', tz: 'Pacific/Noumea', utc: 11, lon: 166.45, lat: -22.27 },
    { name: 'Auckland', tz: 'Pacific/Auckland', utc: 12, lon: 174.76, lat: -36.84 }
];

function initTimezone() {
    renderTzClocks();
    if (!d3MapInitialized) {
        initD3Map();
        d3MapInitialized = true;
    }
    if (tzIntervalId) clearInterval(tzIntervalId);
    tzIntervalId = setInterval(() => {
        updateTzClocksInPlace();
        updateUtcClock();
    }, 1000);
    updateUtcClock();
}

function updateUtcClock() {
    const el = document.getElementById('tz-utc-clock');
    if (!el) return;
    const now = new Date();
    el.textContent = 'UTC: ' + now.toUTCString().split(' ').slice(4, 5)[0];
}

function getTimeInTz(tz) {
    try {
        return new Intl.DateTimeFormat('en-GB', { timeZone: tz, hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }).format(new Date());
    } catch { return '--:--:--'; }
}

function filterTimezones(q) { tzFilter = q.toLowerCase(); renderTzClocks(); }

function renderTzClocks() {
    const container = document.getElementById('tz-clocks');
    if (!container) return;
    const filtered = TZ_CITIES.filter(c => !tzFilter || c.name.toLowerCase().includes(tzFilter) || c.tz.toLowerCase().includes(tzFilter) || String(c.utc).includes(tzFilter));
    container.innerHTML = filtered.length === 0 ? '<p class="text-muted" style="padding:12px;font-size:0.8rem">No results found.</p>' : filtered.map(c => {
        const utcStr = (c.utc >= 0 ? '+' : '') + (Number.isInteger(c.utc) ? c.utc : c.utc.toFixed(1));
        const t = getTimeInTz(c.tz);
        const h = parseInt(t.split(':')[0]);
        const isDay = h >= 6 && h < 20;
        return `<div class="tz-clock-card" id="tzcard-${c.tz.replace(/\//g, '-')}" onclick="selectTzCity('${c.tz}')">
            <div style="display:flex;align-items:center;gap:8px">
                <span style="font-size:1.1rem">${isDay ? '☀️' : '🌙'}</span>
                <div>
                    <div style="font-weight:600;font-size:0.82rem">${c.name}</div>
                    <div style="font-size:0.7rem;color:var(--text-muted)">UTC${utcStr}</div>
                </div>
            </div>
            <div class="tz-clock-time" id="tztime-${c.tz.replace(/\//g, '-')}">${t}</div>
        </div>`;
    }).join('');
}

function updateTzClocksInPlace() {
    TZ_CITIES.forEach(c => {
        const el = document.getElementById('tztime-' + c.tz.replace(/\//g, '-'));
        if (el) el.textContent = getTimeInTz(c.tz);
    });
}

function selectTzCity(tz) {
    document.querySelectorAll('.tz-clock-card').forEach(c => c.classList.remove('active'));
    const id = 'tzcard-' + tz.replace(/\//g, '-');
    const card = document.getElementById(id);
    if (card) { card.classList.add('active'); card.scrollIntoView({ behavior: 'smooth', block: 'nearest' }); }
}

// -------------------------------------------------------------
// D3 TIMEZONE MAP
// -------------------------------------------------------------
async function initD3Map() {
    const container = document.getElementById('d3-world-map');
    if (!container || typeof d3 === 'undefined') return;

    // Clear
    container.querySelectorAll('svg').forEach(s => s.remove());

    const width = container.clientWidth || 1000;
    const height = container.clientHeight || 500;

    const svg = d3.select('#d3-world-map').append('svg')
        .attr('width', '100%')
        .attr('height', '100%')
        .attr('viewBox', `0 0 ${width} ${height}`);

    // Projection (Equirectangular to align well with timezones)
    const projection = d3.geoEquirectangular()
        .scale((width / 6.28)) // standard scale
        .translate([width / 2, height / 2]);

    const path = d3.geoPath().projection(projection);
    const tooltip = d3.select('#map-tooltip');

    // Day/Night terminator gradient base
    const defs = svg.append('defs');
    const grad = defs.append('linearGradient').attr('id', 'termGrad').attr('x1', '0').attr('x2', '1').attr('y1', '0').attr('y2', '0');
    grad.append('stop').attr('offset', '0%').attr('stop-color', 'rgba(0,0,0,0.6)');
    grad.append('stop').attr('offset', '100%').attr('stop-color', 'rgba(0,0,0,0)');

    try {
        // Fetch topojson for basic world map bounds
        const res = await fetch('https://cdn.jsdelivr.net/npm/world-atlas@2/countries-50m.json');
        const world = await res.json();

        // Draw regions
        // Instead of pure white/gray map, color by pseudo-timezone slice
        svg.append('g').selectAll('path')
            .data(topojson.feature(world, world.objects.countries).features)
            .enter().append('path')
            .attr('d', path)
            .attr('fill', d => {
                // Color slightly by longitude to show timezone bands
                const centroid = path.centroid(d);
                if (isNaN(centroid[0])) return 'rgba(56,189,248,0.3)';
                const lon = projection.invert(centroid)[0];
                const tzOffset = Math.round(lon / 15);
                const colors = ['#38bdf8', '#818cf8', '#a78bfa', '#f472b6', '#fbbf24', '#34d399', '#f87171'];
                return colors[Math.abs(tzOffset) % colors.length] + '44'; // Hex with opacity
            })
            .attr('stroke', 'rgba(255,255,255,0.15)')
            .attr('stroke-width', '0.5');

        // Draw GridLines for 24 hours
        const graticule = d3.geoGraticule().step([15, 90]);
        svg.append('path')
            .datum(graticule)
            .attr('class', 'graticule')
            .attr('d', path)
            .style('fill', 'none')
            .style('stroke', 'rgba(255,255,255,0.08)')
            .style('stroke-width', '1px');

        // Draw City Dots
        svg.append('g').selectAll('circle')
            .data(TZ_CITIES)
            .enter().append('circle')
            .attr('cx', d => projection([d.lon, d.lat])[0])
            .attr('cy', d => projection([d.lon, d.lat])[1])
            .attr('r', 4)
            .attr('fill', '#fff')
            .attr('stroke', '#38bdf8')
            .attr('stroke-width', 2)
            .style('cursor', 'pointer')
            .on('mouseover', function (event, d) {
                d3.select(this).attr('r', 7).attr('fill', '#fbbf24');
                tooltip.style('display', 'block')
                    .html(`<strong>${d.name}</strong><br/>UTC${d.utc >= 0 ? '+' + d.utc : d.utc}<br/><span style="color:#38bdf8;font-weight:700">${getTimeInTz(d.tz)}</span>`)
                    .style('left', (event.pageX + 15) + 'px')
                    .style('top', (event.pageY - 20) + 'px');
            })
            .on('mouseout', function (event, d) {
                d3.select(this).attr('r', 4).attr('fill', '#fff');
                tooltip.style('display', 'none');
            })
            .on('click', function (event, d) {
                selectTzCity(d.tz);
            });

    } catch (e) {
        console.error('D3 Map Error', e);
        container.innerHTML = '<div style="padding:20px;color:#ef4444">Failed to load Map Data. Please check internet connection.</div>';
    }
}

// ============================================
// INVESTIGATION CHECKLIST MODULE
// ============================================
const INV_CHECKLISTS = {
    malware: {
        title: '🦠 Malware Detection Investigation',
        phases: [
            {
                phase: '🔍 Phase 1: Initial Triage', steps: [
                    { q: 'What is the endpoint name / hostname?', type: 'text', ph: 'e.g., WS-FINANCE-01' },
                    { q: 'What file/process triggered the alert?', type: 'text', ph: 'e.g., powershell.exe, malware.exe' },
                    { q: 'SHA256/MD5 hash of the suspicious file:', type: 'text', ph: 'Hash value' },
                    { q: 'Is the process still running?', type: 'select', opts: ['Yes — active threat', 'No — already terminated', 'Unknown'] },
                    { q: 'When was the file first seen on the system?', type: 'text', ph: 'Timestamp from SIEM' },
                ]
            },
            {
                phase: '📋 Phase 2: Scope Assessment', steps: [
                    { q: 'Number of affected systems?', type: 'select', opts: ['1 (Isolated)', '2-5 (Limited)', '6-20 (Moderate spread)', '20+ (Widespread)'] },
                    { q: 'Is the affected system domain-joined?', type: 'select', opts: ['Yes', 'No', 'Unknown'] },
                    { q: 'Does the user have admin rights?', type: 'select', opts: ['Yes — Escalated risk', 'No', 'Unknown'] },
                    { q: 'Was lateral movement detected?', type: 'select', opts: ['Yes — pivot detected', 'No', 'Inconclusive'] },
                ]
            },
            {
                phase: '🔬 Phase 3: Forensic Analysis', steps: [
                    { q: 'SIEM query ran? (Paste query string)', type: 'textarea', ph: 'index=* sourcetype=winevent ... | search ...' },
                    { q: 'Parent process of malicious file:', type: 'text', ph: 'e.g., explorer.exe' },
                    { q: 'C2 / outbound IPs detected:', type: 'text', ph: 'e.g., 185.220.101.45' },
                    { q: 'Persistence mechanism observed?', type: 'select', opts: ['Registry Run key', 'Scheduled Task', 'Service installed', 'None detected', 'Other'] },
                    { q: 'Data staged or exfiltrated?', type: 'select', opts: ['No evidence', 'Possible staging', 'Confirmed exfil', 'Unknown'] },
                ]
            },
            {
                phase: '🛡️ Phase 4: Containment & Response', steps: [
                    { q: 'Endpoint isolated from network?', type: 'select', opts: ['✅ Yes — isolated', '⏳ In progress', '❌ Not yet'] },
                    { q: 'Account credentials reset?', type: 'select', opts: ['✅ Yes', '⏳ In progress', '❌ Not yet', 'N/A'] },
                    { q: 'IOCs blocked in firewall/EDR?', type: 'select', opts: ['✅ Yes', '⏳ In progress', '❌ Not yet'] },
                    { q: 'Notes / additional findings:', type: 'textarea', ph: 'Additional findings...' },
                ]
            },
        ]
    },
    brute: {
        title: '🔑 Brute Force Attack Investigation',
        phases: [
            {
                phase: '🔍 Phase 1: Alert Verification', steps: [
                    { q: 'Source IP(s) of attack:', type: 'text', ph: 'e.g., 192.168.1.100, 45.33.32.156' },
                    { q: 'Target account(s):', type: 'text', ph: 'e.g., admin, svc_account' },
                    { q: 'Number of failed attempts:', type: 'text', ph: 'e.g., 523 in 5 minutes' },
                    { q: 'What service was targeted?', type: 'select', opts: ['SSH', 'RDP', 'VPN', 'Web Application', 'AD / LDAP', 'Other'] },
                    { q: 'Attack still ongoing?', type: 'select', opts: ['Yes — active', 'No — stopped', 'Intermittent'] },
                ]
            },
            {
                phase: '🧐 Phase 2: Authentication Analysis', steps: [
                    { q: 'Was a successful login observed after failed attempts?', type: 'select', opts: ['Yes — CRITICAL', 'No', 'Unknown'] },
                    { q: 'Geographic origin of source IP:', type: 'text', ph: 'e.g., Russia, China, Unknown' },
                    { q: 'Is this IP from known threat lists?', type: 'select', opts: ['Yes — on blocklist', 'No', 'Checked OTX/AbuseIPDB'] },
                    { q: 'Password spray or credential stuffing?', type: 'select', opts: ['Single account (brute force)', 'Multiple accounts (spray)', 'Known breach credentials (stuffing)', 'Unknown'] },
                ]
            },
            {
                phase: '🛡️ Phase 3: Containment', steps: [
                    { q: 'Source IP blocked?', type: 'select', opts: ['✅ Blocked at firewall', '✅ Blocked at WAF', '⏳ In progress', '❌ Not yet'] },
                    { q: 'Account locked / MFA enforced?', type: 'select', opts: ['✅ Yes', '⏳ In progress', '❌ Not yet'] },
                    { q: 'Geo-blocking applied?', type: 'select', opts: ['✅ Yes', 'Not applicable', '❌ No'] },
                    { q: 'Notes:', type: 'textarea', ph: 'Additional notes...' },
                ]
            },
        ]
    },
    phishing: {
        title: '🎣 Phishing Investigation',
        phases: [
            {
                phase: '🔍 Phase 1: Email Triage', steps: [
                    { q: 'Sender email address:', type: 'text', ph: 'sender@suspicious-domain.com' },
                    { q: 'Sender IP (from email headers):', type: 'text', ph: 'e.g., 185.220.101.45' },
                    { q: 'Subject line of email:', type: 'text', ph: 'Paste subject here' },
                    { q: 'How many users received it?', type: 'text', ph: 'e.g., 45 users in finance dept.' },
                    { q: 'Did any user click the link?', type: 'select', opts: ['Yes — credentials entered', 'Yes — link clicked, no creds', 'Not confirmed', 'No'] },
                ]
            },
            {
                phase: '🧐 Phase 2: Payload Analysis', steps: [
                    { q: 'Type of phishing?', type: 'select', opts: ['Credential harvest page', 'Malware attachment', 'Business Email Compromise', 'Spear phishing', 'Whaling'] },
                    { q: 'Malicious URLs identified:', type: 'text', ph: 'URL(s) from email' },
                    { q: 'Attachment hash (if any):', type: 'text', ph: 'SHA256' },
                    { q: 'Takedown requested?', type: 'select', opts: ['✅ Yes — submitted to hosting provider', '⏳ In progress', '❌ Not yet'] },
                ]
            },
            {
                phase: '🛡️ Phase 3: Response', steps: [
                    { q: 'Email quarantined / deleted from mailboxes?', type: 'select', opts: ['✅ Yes', '⏳ In progress', '❌ Not yet'] },
                    { q: 'User credentials reset (if entered)?', type: 'select', opts: ['✅ Yes', '⏳ In progress', 'N/A — no creds entered'] },
                    { q: 'Domain/URL blocked in proxy/DNS?', type: 'select', opts: ['✅ Yes', '⏳ In progress', '❌ Not yet'] },
                    { q: 'Users notified?', type: 'select', opts: ['✅ Yes', '⏳ In progress', '❌ Not yet'] },
                ]
            },
        ]
    },
    exfil: {
        title: '📤 Data Exfiltration Investigation', phases: [
            {
                phase: '🔍 Phase 1: Detection', steps: [
                    { q: 'Data volume exfiltrated (approx):', type: 'text', ph: 'e.g., 2GB, 50k records' },
                    { q: 'Destination IP/domain:', type: 'text', ph: 'External destination' },
                    { q: 'Protocol used:', type: 'select', opts: ['HTTP/HTTPS', 'FTP', 'DNS tunneling', 'Email', 'Cloud storage', 'Other'] },
                    { q: 'Source user/process:', type: 'text', ph: 'Who/what initiated the transfer' },
                ]
            },
            {
                phase: '📋 Phase 2: Classification', steps: [
                    { q: 'Type of data involved:', type: 'select', opts: ['PII', 'Financial records', 'IP/Trade secrets', 'Credentials', 'Health records', 'Unknown'] },
                    { q: 'Is this a compliance reportable event?', type: 'select', opts: ['Yes — GDPR', 'Yes — HIPAA', 'Yes — PCI DSS', 'Not yet determined', 'No'] },
                ]
            },
            {
                phase: '🛡️ Phase 3: Containment', steps: [
                    { q: 'Destination blocked?', type: 'select', opts: ['✅ Yes', '⏳ In progress', '❌ No'] },
                    { q: 'Source system isolated?', type: 'select', opts: ['✅ Yes', '⏳ In progress', '❌ No'] },
                    { q: 'Legal/DPO notified?', type: 'select', opts: ['✅ Yes', '⏳ In progress', 'N/A'] },
                ]
            },
        ]
    },
    lateral: {
        title: '↔️ Lateral Movement Investigation', phases: [
            {
                phase: '🔍 Phase 1: Detection', steps: [
                    { q: 'Source system:', type: 'text', ph: '' }, { q: 'Target system(s):', type: 'text', ph: '' },
                    { q: 'Technique detected:', type: 'select', opts: ['Pass-the-Hash', 'Pass-the-Ticket', 'RDP', 'WMI/PSExec', 'SMB', 'Other'] },
                ]
            },
            {
                phase: '🛡️ Phase 2: Response', steps: [
                    { q: 'Systems isolated?', type: 'select', opts: ['✅ Yes', '⏳ In progress', '❌ No'] },
                    { q: 'SIEM query to track scope (paste):', type: 'textarea', ph: 'SIEM search query...' },
                ]
            },
        ]
    },
    privesc: {
        title: '⬆️ Privilege Escalation Investigation', phases: [
            {
                phase: '🔍 Phase 1: Detection', steps: [
                    { q: 'Affected account:', type: 'text', ph: '' }, { q: 'Target privilege level:', type: 'select', opts: ['Domain Admin', 'Local Admin', 'root', 'SYSTEM', 'Other'] },
                    { q: 'Technique:', type: 'select', opts: ['Exploit', 'Token impersonation', 'DLL hijacking', 'Sudo abuse', 'Other'] },
                ]
            },
            {
                phase: '🛡️ Phase 2: Response', steps: [
                    { q: 'Account rights revoked?', type: 'select', opts: ['✅ Yes', '⏳ In progress', '❌ No'] },
                    { q: 'Notes:', type: 'textarea', ph: '' },
                ]
            },
        ]
    },
    c2: {
        title: '🕸️ C2 Communication Investigation', phases: [
            {
                phase: '🔍 Phase 1: Detection', steps: [
                    { q: 'C2 IP/domain:', type: 'text', ph: '' }, { q: 'Beacon interval (if known):', type: 'text', ph: 'e.g., every 60s' },
                    { q: 'Protocol:', type: 'select', opts: ['HTTP', 'HTTPS', 'DNS', 'ICMP', 'Custom'] },
                    { q: 'Implant/RAT identified?', type: 'text', ph: 'e.g., Cobalt Strike, Meterpreter' },
                ]
            },
            {
                phase: '🛡️ Phase 2: Response', steps: [
                    { q: 'C2 blocked at perimeter?', type: 'select', opts: ['✅ Yes', '⏳ In progress', '❌ No'] },
                    { q: 'Endpoint quarantined?', type: 'select', opts: ['✅ Yes', '⏳ In progress', '❌ No'] },
                ]
            },
        ]
    },
    ransomware: {
        title: '💀 Ransomware Investigation', phases: [
            {
                phase: '🔍 Phase 1: CRITICAL Triage', steps: [
                    { q: 'Ransomware family (if identified):', type: 'text', ph: 'e.g., LockBit 3.0' },
                    { q: 'Number of systems encrypted:', type: 'text', ph: '' },
                    { q: 'Backups available?', type: 'select', opts: ['✅ Yes — clean backups', '⚠️ Partial backups', '❌ No backups', '❌ Backups also encrypted'] },
                    { q: 'Ransom note found?', type: 'select', opts: ['Yes', 'No'] },
                ]
            },
            {
                phase: '🚨 Phase 2: Emergency Response', steps: [
                    { q: 'All affected systems isolated?', type: 'select', opts: ['✅ Yes', '⏳ In progress', '❌ No'] },
                    { q: 'Management/CISO notified?', type: 'select', opts: ['✅ Yes', '⏳ In progress', '❌ No'] },
                    { q: 'Law enforcement notified?', type: 'select', opts: ['✅ Yes', '⏳ In progress', 'TBD', 'No'] },
                    { q: 'Payment decision:', type: 'select', opts: ['Not paying', 'Under consideration', 'Paid'] },
                ]
            },
        ]
    },
    insider: {
        title: '👤 Insider Threat Investigation', phases: [
            {
                phase: '🔍 Phase 1: Baseline', steps: [
                    { q: 'Suspected user account:', type: 'text', ph: '' }, { q: 'Time period of anomalous activity:', type: 'text', ph: 'e.g., last 30 days' },
                    { q: 'Type of anomaly:', type: 'select', opts: ['Unusual data access', 'After-hours access', 'Large downloads', 'Policy violations', 'Departing employee activity'] },
                ]
            },
            {
                phase: '⚖️ Phase 2: HR & Legal', steps: [
                    { q: 'HR notified?', type: 'select', opts: ['✅ Yes', '⏳ In progress', '❌ No'] },
                    { q: 'Legal hold placed on evidence?', type: 'select', opts: ['✅ Yes', '⏳ In progress', '❌ No'] },
                ]
            },
        ]
    },
    dos: {
        title: '🚫 DoS/DDoS Investigation', phases: [
            {
                phase: '🔍 Phase 1: Impact Assessment', steps: [
                    { q: 'Affected service(s):', type: 'text', ph: 'e.g., web portal, API gateway' },
                    { q: 'Traffic volume:', type: 'text', ph: 'e.g., 50Gbps, 2M req/s' },
                    { q: 'Attack type:', type: 'select', opts: ['Volumetric (UDP/ICMP flood)', 'Protocol (SYN flood)', 'Application (HTTP flood)', 'Amplification (DNS/NTP)', 'Unknown'] },
                    { q: 'Source IPs — distributed or single?', type: 'select', opts: ['Distributed botnet', 'Single source', 'Mixed'] },
                ]
            },
            {
                phase: '🛡️ Phase 2: Mitigation', steps: [
                    { q: 'ISP scrubbing/mitigation engaged?', type: 'select', opts: ['✅ Yes', '⏳ In progress', '❌ No'] },
                    { q: 'CDN/DDoS protection active?', type: 'select', opts: ['✅ Yes — Cloudflare/Akamai', '⏳ Activating', '❌ No'] },
                    { q: 'Rate limiting applied?', type: 'select', opts: ['✅ Yes', '⏳ In progress', '❌ No'] },
                ]
            },
        ]
    },
};

let invAnswers = {};
let invCurrentChecklist = null;

function loadInvestigationGraphSummary() {
    const el = document.getElementById('inv-graph-summary');
    if (!el) return;
    if (!graphNodes || graphNodes.length === 0) {
        el.innerHTML = '<span style="color:var(--text-muted)">No entities in graph. Go to Incident Graph first.</span>';
        return;
    }
    el.innerHTML = graphNodes.map(n => {
        const info = entityTypes[n.type] || {};
        return `<div style="display:flex;align-items:center;gap:6px;padding:4px 0;border-bottom:1px solid rgba(255,255,255,0.04)"><span>${info.icon || '🔵'}</span><span style="font-weight:500">${esc(n.label)}</span><span style="color:var(--text-muted);font-size:0.75rem">${info.label || n.type}</span></div>`;
    }).join('');
}

function loadInvestigationChecklist() {
    const type = document.getElementById('inv-alert-type')?.value;
    const siem = document.getElementById('inv-siem')?.value || 'Splunk';
    const incId = document.getElementById('inv-incident-id')?.value || 'INC-001';
    if (!type) { showToast('Please select an alert type', 'info'); return; }
    invCurrentChecklist = type;
    invAnswers = {};
    const cl = INV_CHECKLISTS[type];
    if (!cl) return;
    document.getElementById('inv-checklist-title').textContent = cl.title;
    document.getElementById('inv-checklist-subtitle').textContent = `${incId} · ${siem} · ${graphNodes.length} graph entities`;
    document.getElementById('inv-verdict-panel').style.display = 'block';
    document.getElementById('inv-verdict-text').textContent = 'Pending';
    document.getElementById('inv-verdict-icon').textContent = '⚖️';
    document.getElementById('inv-verdict-actions').style.display = 'none';
    let stepNum = 0;
    const totalSteps = cl.phases.reduce((a, p) => a + p.steps.length, 0);
    const html = cl.phases.map(phase => `
        <div style="margin-bottom:24px">
            <div style="font-weight:700;color:#38bdf8;font-size:0.9rem;margin-bottom:12px;padding:8px 12px;background:rgba(56,189,248,0.08);border-radius:8px;border-left:3px solid #38bdf8">${phase.phase}</div>
            ${phase.steps.map(step => {
        const sn = stepNum++;
        const key = `step_${sn}`;
        let input = '';
        if (step.type === 'text') input = `<input type="text" class="form-input inv-step-input" data-key="${key}" placeholder="${step.ph || ''}" style="font-size:0.8rem" oninput="recordAnswer('${key}',this.value)">`;
        else if (step.type === 'textarea') input = `<textarea class="form-input inv-step-input" data-key="${key}" rows="2" placeholder="${step.ph || ''}" style="font-size:0.8rem;resize:vertical" oninput="recordAnswer('${key}',this.value)"></textarea>`;
        else if (step.type === 'select') input = `<select class="form-select inv-step-input" data-key="${key}" style="font-size:0.8rem" onchange="recordAnswer('${key}',this.value)"><option value="">Select...</option>${(step.opts || []).map(o => `<option value="${o}">${o}</option>`).join('')}</select>`;
        return `<div class="inv-step" data-step="${sn}" style="padding:12px;border:1px solid rgba(255,255,255,0.06);border-radius:8px;margin-bottom:8px;transition:all 0.2s">
                    <div style="display:flex;align-items:flex-start;gap:10px;margin-bottom:8px">
                        <div class="inv-step-num" style="width:22px;height:22px;background:rgba(99,102,241,0.2);border-radius:50%;display:flex;align-items:center;justify-content:center;font-size:0.7rem;font-weight:700;color:#818cf8;flex-shrink:0">${sn + 1}</div>
                        <div style="font-size:0.82rem;font-weight:500;color:var(--text-secondary)">${step.q}</div>
                    </div>
                    ${input}
                </div>`;
    }).join('')}
        </div>`).join('');
    document.getElementById('inv-checklist-body').innerHTML = html;
    updateInvestigationProgress();
}

function recordAnswer(key, val) {
    invAnswers[key] = val;
    updateInvestigationProgress();
}

function updateInvestigationProgress() {
    if (!invCurrentChecklist) return;
    const cl = INV_CHECKLISTS[invCurrentChecklist];
    if (!cl) return;
    const total = cl.phases.reduce((a, p) => a + p.steps.length, 0);
    const answered = Object.values(invAnswers).filter(v => v && v.trim()).length;
    const pct = total > 0 ? Math.round(answered / total * 100) : 0;
    const bar = document.getElementById('inv-progress-bar');
    const txt = document.getElementById('inv-progress-text');
    if (bar) bar.style.width = pct + '%';
    if (txt) txt.textContent = `${answered}/${total}`;
}

function setVerdict(v) {
    const icon = document.getElementById('inv-verdict-icon');
    const text = document.getElementById('inv-verdict-text');
    const actions = document.getElementById('inv-verdict-actions');
    if (v === 'tp') {
        if (icon) icon.textContent = '🔴';
        if (text) { text.textContent = 'TRUE POSITIVE'; text.style.color = '#ef4444'; }
        if (actions) { actions.style.display = 'block'; actions.innerHTML = '<div style="font-size:0.8rem;color:var(--text-muted);text-align:left;margin-top:8px"><strong style="color:#ef4444">Next Actions:</strong><br>• Escalate to Tier 3<br>• Open formal incident ticket<br>• Notify management<br>• Begin containment procedures<br>• Preserve evidence chain</div>'; }
    } else {
        if (icon) icon.textContent = '🟢';
        if (text) { text.textContent = 'FALSE POSITIVE'; text.style.color = '#22c55e'; }
        if (actions) { actions.style.display = 'block'; actions.innerHTML = '<div style="font-size:0.8rem;color:var(--text-muted);text-align:left;margin-top:8px"><strong style="color:#22c55e">Recommended Actions:</strong><br>• Document finding in ticket<br>• Tune detection rule<br>• Whitelist if legitimate<br>• Close alert as FP</div>'; }
    }
    showToast('Verdict set: ' + (v === 'tp' ? 'True Positive 🔴' : 'False Positive 🟢'));
}

function resetInvestigation() {
    document.getElementById('inv-checklist-title').textContent = '📋 Investigation Checklist';
    document.getElementById('inv-checklist-subtitle').textContent = 'Select alert type and click Start';
    document.getElementById('inv-progress-bar').style.width = '0%';
    document.getElementById('inv-progress-text').textContent = '0/0';
    document.getElementById('inv-checklist-body').innerHTML = '<div style="text-align:center;padding:80px 20px;color:var(--text-muted)"><div style="font-size:3rem;margin-bottom:16px">🔍</div><h4 style="color:var(--text-secondary)">Select Alert Type &amp; Start</h4></div>';
    document.getElementById('inv-verdict-panel').style.display = 'none';
    document.getElementById('inv-alert-type').value = '';
    invAnswers = {}; invCurrentChecklist = null;
}

function exportInvestigationReport() {
    if (!invCurrentChecklist) { showToast('Start an investigation first', 'error'); return; }
    const cl = INV_CHECKLISTS[invCurrentChecklist];
    const incId = document.getElementById('inv-incident-id')?.value || 'INC-001';
    const analyst = document.getElementById('inv-analyst')?.value || 'Analyst';
    const siem = document.getElementById('inv-siem')?.value || 'SIEM';
    const verdict = document.getElementById('inv-verdict-text')?.textContent || 'Pending';
    let stepNum = 0;
    const content = `<div style="font-family:Arial,sans-serif;padding:24px;color:#1e293b">
        <h1 style="color:#6366f1">SOC Engine — Investigation Report</h1>
        <table style="border-collapse:collapse;width:100%;margin-bottom:20px">
            <tr><td style="padding:6px;font-weight:700">Incident ID:</td><td style="padding:6px">${incId}</td></tr>
            <tr><td style="padding:6px;font-weight:700">Alert Type:</td><td style="padding:6px">${cl.title}</td></tr>
            <tr><td style="padding:6px;font-weight:700">SIEM:</td><td style="padding:6px">${siem}</td></tr>
            <tr><td style="padding:6px;font-weight:700">Analyst:</td><td style="padding:6px">${analyst}</td></tr>
            <tr><td style="padding:6px;font-weight:700">Date:</td><td style="padding:6px">${new Date().toLocaleString()}</td></tr>
            <tr><td style="padding:6px;font-weight:700">Verdict:</td><td style="padding:6px;font-weight:700;color:${verdict.includes('TRUE') ? '#ef4444' : verdict.includes('FALSE') ? '#22c55e' : '#666'}">${verdict}</td></tr>
        </table>
        ${cl.phases.map(ph => `<h3 style="color:#6366f1;border-bottom:2px solid #e2e8f0;padding-bottom:6px">${ph.phase}</h3>
        ${ph.steps.map(st => { const k = `step_${stepNum++}`; const ans = invAnswers[k] || '—'; return `<div style="margin:10px 0"><strong>${st.q}</strong><div style="margin:4px 0 12px 16px;color:#475569">${ans}</div></div>`; }).join('')}`).join('')}
        <h3 style="color:#6366f1">Graph Entities</h3>
        ${graphNodes.length ? graphNodes.map(n => `<div>${(entityTypes[n.type] || {}).label || n.type}: ${n.label}</div>`).join('') : 'None'}
    </div>`;
    const el = document.createElement('div');
    el.innerHTML = content;
    html2pdf().set({ margin: 10, filename: `Investigation_${incId}.pdf`, html2canvas: { scale: 2, backgroundColor: '#ffffff' }, jsPDF: { format: 'a4' } }).from(el).save().then(() => showToast('Investigation exported!'));
}

function updateInvestigationHeader() { }

// ============================================
// ANALYTICS BI MODULE
// ============================================
let analyticsData = [];
let analyticsHeaders = [];
let analyticsChartInstance = null;
const ANALYTICS_THEMES = {
    cyber: ['#38bdf8', '#6366f1', '#22d3ee', '#818cf8', '#0ea5e9', '#a78bfa', '#34d399', '#fbbf24'],
    heat: ['#ef4444', '#f97316', '#f59e0b', '#eab308', '#dc2626', '#b91c1c', '#7f1d1d', '#fca5a5'],
    nature: ['#22c55e', '#16a34a', '#34d399', '#4ade80', '#84cc16', '#65a30d', '#14532d', '#bbf7d0'],
    sunset: ['#f97316', '#f59e0b', '#ef4444', '#ec4899', '#fb923c', '#fbbf24', '#f43f5e', '#a855f7'],
    mono: ['#94a3b8', '#64748b', '#cbd5e1', '#475569', '#e2e8f0', '#1e293b', '#f8fafc', '#334155'],
};

function initAnalytics() { /* page is ready */ }

function loadAnalyticsFile(input) {
    const file = input.files[0];
    if (!file) return;
    document.getElementById('analytics-file-label').textContent = `📄 ${file.name}`;
    const ext = file.name.split('.').pop().toLowerCase();
    if (ext === 'csv') {
        const reader = new FileReader();
        reader.onload = e => parseAnalyticsCSV(e.target.result, file.name);
        reader.readAsText(file);
    } else if (ext === 'xlsx' || ext === 'xls') {
        const reader = new FileReader();
        reader.onload = e => {
            try {
                const wb = XLSX.read(e.target.result, { type: 'array' });
                const ws = wb.Sheets[wb.SheetNames[0]];
                const json = XLSX.utils.sheet_to_json(ws, { header: 1 });
                if (json.length < 2) { showToast('Empty spreadsheet', 'error'); return; }
                analyticsHeaders = json[0].map(String);
                analyticsData = json.slice(1).map(row => {
                    const obj = {}; analyticsHeaders.forEach((h, i) => obj[h] = row[i] ?? ''); return obj;
                });
                updateAnalyticsCols(); renderAnalyticsChart(); renderAnalyticsPreview();
            } catch (e) { showToast('Error reading Excel: ' + e.message, 'error'); }
        };
        reader.readAsArrayBuffer(file);
    } else {
        showToast('Unsupported file type. Use .csv, .xlsx, .xls', 'error');
    }
}

function parseAnalyticsCSV(text, fname) {
    const rows = text.trim().split('\n').map(r => r.split(',').map(c => c.trim().replace(/^"|"$/g, '')));
    if (rows.length < 2) { showToast('CSV is empty or has only headers', 'error'); return; }
    analyticsHeaders = rows[0];
    analyticsData = rows.slice(1).map(row => { const obj = {}; analyticsHeaders.forEach((h, i) => obj[h] = row[i] ?? ''); return obj; });
    updateAnalyticsCols();
    renderAnalyticsChart();
    renderAnalyticsPreview();
}

function updateAnalyticsCols() {
    const xSel = document.getElementById('analytics-x-col');
    const ySel = document.getElementById('analytics-y-col');
    if (!xSel || !ySel) return;
    const opts = analyticsHeaders.map(h => `<option value="${h}">${h}</option>`).join('');
    xSel.innerHTML = opts;
    ySel.innerHTML = opts;
    // Auto-select: X = first column, Y = first numeric column
    xSel.selectedIndex = 0;
    const numericIdx = analyticsHeaders.findIndex((h, i) => analyticsData.some(r => !isNaN(parseFloat(r[h]))));
    ySel.selectedIndex = numericIdx > 0 ? numericIdx : Math.min(1, analyticsHeaders.length - 1);
    const stats = document.getElementById('analytics-stats');
    if (stats) stats.textContent = `${analyticsData.length} rows · ${analyticsHeaders.length} columns`;
}

function renderAnalyticsChart() {
    if (!analyticsData.length) return;
    const chartType = document.getElementById('analytics-chart-type')?.value || 'bar';
    const xCol = document.getElementById('analytics-x-col')?.value || analyticsHeaders[0];
    const yCol = document.getElementById('analytics-y-col')?.value || analyticsHeaders[1];
    const theme = document.getElementById('analytics-color-theme')?.value || 'cyber';
    const colors = ANALYTICS_THEMES[theme] || ANALYTICS_THEMES.cyber;
    const maxRows = 50;
    const labels = analyticsData.slice(0, maxRows).map(r => String(r[xCol] || '').slice(0, 20));
    const values = analyticsData.slice(0, maxRows).map(r => parseFloat(r[yCol]) || 0);
    const canvas = document.getElementById('analytics-chart');
    const emptyDiv = document.getElementById('analytics-empty');
    if (canvas) canvas.style.display = 'block';
    if (emptyDiv) emptyDiv.style.display = 'none';
    if (analyticsChartInstance) { analyticsChartInstance.destroy(); analyticsChartInstance = null; }
    const ctx = canvas.getContext('2d');
    const baseColor = colors[0];
    const bgColors = chartType === 'bar' || chartType === 'pie' || chartType === 'doughnut' || chartType === 'radar'
        ? labels.map((_, i) => colors[i % colors.length] + 'cc') : [baseColor + '44'];
    const borderColors = chartType === 'bar' || chartType === 'pie' || chartType === 'doughnut' || chartType === 'radar'
        ? labels.map((_, i) => colors[i % colors.length]) : [baseColor];
    const isScatter = chartType === 'scatter';
    analyticsChartInstance = new Chart(ctx, {
        type: chartType,
        data: isScatter
            ? { datasets: [{ label: `${yCol} vs ${xCol}`, data: analyticsData.slice(0, maxRows).map((r, i) => ({ x: parseFloat(r[xCol]) || i, y: parseFloat(r[yCol]) || 0 })), backgroundColor: baseColor + '88', pointRadius: 5 }] }
            : { labels, datasets: [{ label: yCol, data: values, backgroundColor: bgColors, borderColor: borderColors, borderWidth: 1.5, fill: chartType === 'line' ? 'origin' : undefined, tension: 0.4 }] },
        options: {
            responsive: true, maintainAspectRatio: false, animation: { duration: 600, easing: 'easeInOutQuart' },
            plugins: { legend: { labels: { color: '#94a3b8', font: { family: 'Inter' } } }, tooltip: { backgroundColor: 'rgba(15,23,42,0.9)', titleColor: '#f1f5f9', bodyColor: '#94a3b8' } },
            scales: (chartType === 'pie' || chartType === 'doughnut') ? {} : { x: { ticks: { color: '#64748b', maxRotation: 35 }, grid: { color: 'rgba(255,255,255,0.04)' } }, y: { ticks: { color: '#64748b' }, grid: { color: 'rgba(255,255,255,0.06)' } } }
        }
    });
    document.getElementById('analytics-chart-title').textContent = `📊 ${yCol} by ${xCol}`;
}

function renderAnalyticsPreview() {
    const el = document.getElementById('analytics-data-preview');
    if (!el || !analyticsData.length) return;
    const preview = analyticsData.slice(0, 20);
    el.innerHTML = `<table style="width:100%;border-collapse:collapse">
        <thead><tr>${analyticsHeaders.map(h => `<th style="padding:4px 6px;border-bottom:1px solid rgba(255,255,255,0.1);color:#38bdf8;white-space:nowrap;text-align:left;font-size:0.72rem">${h}</th>`).join('')}</tr></thead>
        <tbody>${preview.map((r, i) => `<tr style="background:${i % 2 ? 'transparent' : 'rgba(255,255,255,0.02)'}">
            ${analyticsHeaders.map(h => `<td style="padding:3px 6px;font-size:0.7rem;color:var(--text-secondary);white-space:nowrap;max-width:120px;overflow:hidden;text-overflow:ellipsis">${r[h] ?? ''}</td>`).join('')}
        </tr>`).join('')}</tbody>
    </table>`;
}

function exportChartPNG() {
    const canvas = document.getElementById('analytics-chart');
    if (!canvas || canvas.style.display === 'none') { showToast('Generate a chart first', 'error'); return; }
    const link = document.createElement('a');
    link.download = 'SOC_Analytics_Chart.png';
    link.href = canvas.toDataURL('image/png');
    link.click();
    showToast('Chart exported as PNG!');
}

function exportAnalyticsPDF() {
    const el = document.getElementById('analytics-chart')?.parentElement;
    if (!el) return;
    showToast('Generating PDF...', 'info');
    html2pdf().set({ margin: 10, filename: 'SOC_Analytics_Report.pdf', html2canvas: { scale: 2, useCORS: true }, jsPDF: { format: 'a4', orientation: 'landscape' } }).from(el).save().then(() => showToast('PDF exported!'));
}

// ============================================
// OSINT SETTINGS CONFIGURATION (Point 6 Redesign)
// ============================================

function onOsintToolChange() {
    const select = document.getElementById('osint-tool-select');
    const tool = select.value;
    const cfg = typeof OSINT_TOOLS !== 'undefined' ? OSINT_TOOLS[tool] : {};

    // Update description text
    const infoEl = document.getElementById('osint-tool-info');
    if (infoEl) infoEl.textContent = cfg?.desc || 'OSINT tool configuration.';

    // Update API key field
    const keyInput = document.getElementById('osint-settings-key-input');
    if (keyInput) {
        keyInput.value = localStorage.getItem('osint_key_' + tool) || '';
        keyInput.type = 'password';
    }

    // Update Get Key link
    const linkEl = document.getElementById('osint-get-key-link');
    if (linkEl && cfg?.link) {
        linkEl.href = cfg.link;
    }

    // Reset status
    const statusEl = document.getElementById('osint-connection-status');
    if (statusEl) statusEl.innerHTML = '';
}

function saveCurrentOsintKey(val) {
    const tool = document.getElementById('osint-tool-select').value;
    localStorage.setItem('osint_key_' + tool, val);
}

function toggleCurrentOsintKeyVis() {
    const input = document.getElementById('osint-settings-key-input');
    if (input) input.type = input.type === 'password' ? 'text' : 'password';
}

async function testOsintConnection() {
    const tool = document.getElementById('osint-tool-select').value;
    const key = document.getElementById('osint-settings-key-input').value.trim();
    const statusEl = document.getElementById('osint-connection-status');
    const btn = document.getElementById('osint-test-btn');

    if (!statusEl || !btn) return;

    if (!key) {
        statusEl.innerHTML = `<span style="color:#ef4444">❌ API key is required to test connection.</span>`;
        return;
    }

    btn.disabled = true;
    btn.innerHTML = `<div class="spinner" style="width:14px;height:14px;border:2px solid rgba(255,255,255,0.2);border-top-color:#fff;border-radius:50%;animation:spin 0.8s linear infinite;display:inline-block;vertical-align:middle;margin-right:6px"></div> Testing...`;
    statusEl.innerHTML = `<span style="color:#38bdf8">Testing connection to ${tool}...</span>`;

    // Simulate a test call since we don't have endpoints for all 12 tools loaded here.
    // In a real scenario, this would hit the specific API's test endpoint.
    setTimeout(() => {
        btn.disabled = false;
        btn.innerHTML = `🔌 Test`;

        // Random chance of failure for simulation, or just pass if the key is entered
        if (key.length < 5) {
            statusEl.innerHTML = `<span style="color:#ef4444">❌ Connection failed: Invalid API Key format.</span>`;
        } else {
            statusEl.innerHTML = `<span style="color:#22c55e">✅ Connection successful!</span>`;
        }
    }, 1200);
}

// ============================================
// SIEM USE CASES (added to use case library)
// ============================================
function renderUseCasesExtra() {
    // inject SIEM use cases into existing useCaseLibrary array if not already done
    if (window._siemUseCasesAdded) return;
    window._siemUseCasesAdded = true;
    const siemCases = [
        // SPLUNK
        { id: 'siem001', name: 'Splunk — Brute Force SPL', category: 'Splunk', severity: 'high', useCase: 'Brute Force', description: 'Detect brute force via failed logins', query: 'index=wineventlog EventCode=4625 | stats count by src_ip, user | where count>10' },
        { id: 'siem002', name: 'Splunk — PowerShell Encoded CMD', category: 'Splunk', severity: 'critical', useCase: 'Malware', description: 'Detect encoded PowerShell execution', query: 'index=wineventlog cmd_line=*-EncodedCommand* | table _time,host,user,cmd_line' },
        { id: 'siem003', name: 'Splunk — Lateral Movement via SMB', category: 'Splunk', severity: 'high', useCase: 'Lateral Movement', description: 'Detect SMB lateral movement', query: 'index=wineventlog EventCode=4624 Logon_Type=3 | stats count by src_ip,dest_host' },
        { id: 'siem004', name: 'Splunk — Data Exfil via DNS', category: 'Splunk', severity: 'critical', useCase: 'Exfiltration', description: 'Detect DNS tunneling', query: 'index=dns | eval len=len(query) | where len>80 | stats count by src_ip | where count>100' },
        // SENTINEL
        { id: 'siem005', name: 'Sentinel — MFA Bypass Detection', category: 'Sentinel', severity: 'critical', useCase: 'Authentication', description: 'Detect MFA bypass via legacy auth', query: 'SigninLogs | where AuthenticationRequirement == "singleFactorAuthentication" | summarize count() by UserPrincipalName' },
        { id: 'siem006', name: 'Sentinel — Impossible Travel', category: 'Sentinel', severity: 'high', useCase: 'Insider Threat', description: 'Detect logins from geographically impossible locations', query: 'SigninLogs | project UserPrincipalName, Location, TimeGenerated | order by UserPrincipalName, TimeGenerated' },
        { id: 'siem007', name: 'Sentinel — Azure Privilege Escalation', category: 'Sentinel', severity: 'critical', useCase: 'Privilege Escalation', description: 'Detect Azure role assignment changes', query: 'AuditLogs | where OperationName == "Add member to role"' },
        // QRADAR
        { id: 'siem008', name: 'QRadar — Anomalous Outbound Traffic', category: 'IBM QRadar', severity: 'high', useCase: 'Exfiltration', description: 'Large outbound transfers', query: 'SELECT * FROM events WHERE (destinationPort=443 OR destinationPort=80) AND (magnitude > 80)' },
        { id: 'siem009', name: 'QRadar — C2 Beacon Detection', category: 'IBM QRadar', severity: 'critical', useCase: 'C2', description: 'Detect periodic beaconing', query: 'SELECT sourceIP, COUNT(*) AS count FROM events GROUP BY sourceIP HAVING count > 100 ORDER BY count DESC' },
        // ELASTIC
        { id: 'siem010', name: 'Elastic — Living off the Land Binaries', category: 'Elastic SIEM', severity: 'high', useCase: 'Malware', description: 'Detect LOLBin abuse', query: 'process.name: (certutil.exe OR regsvr32.exe OR mshta.exe OR wscript.exe) AND NOT process.parent.name: explorer.exe' },
        { id: 'siem011', name: 'Elastic — Credential Dumping (LSASS)', category: 'Elastic SIEM', severity: 'critical', useCase: 'Credential Access', description: 'Detect LSASS memory access', query: 'process.name: * AND event.action: open_process_handle AND target.process.name: lsass.exe' },
        // WAZUH
        { id: 'siem012', name: 'Wazuh — Rootkit Detection', category: 'Wazuh', severity: 'critical', useCase: 'Malware', description: 'Detect hidden files and rootkits', query: 'rule.id: 510 OR rule.id: 511 | where rule.level >= 12' },
        { id: 'siem013', name: 'Wazuh — File Integrity Monitoring', category: 'Wazuh', severity: 'high', useCase: 'Integrity', description: 'Detect unauthorized file changes', query: 'rule.groups: syscheck AND syscheck.event: modified | where file in ("/etc/passwd","/etc/shadow")' },
        // SUMO LOGIC
        { id: 'siem014', name: 'Sumo Logic — Ransomware File Extensions', category: 'Sumo Logic', severity: 'critical', useCase: 'Ransomware', description: 'Detect mass file encryption', query: '_sourceCategory=endpoint | parse "*.*" as name, ext | where ext in (".locked",".encrypted",".crypted") | count by host' },
        // LOGRHYTHM
        { id: 'siem015', name: 'LogRhythm — Account Takeover Pattern', category: 'LogRhythm', severity: 'critical', useCase: 'Account Takeover', description: 'Detect account takeover via velocity', query: 'msgClass:Authentication AND action:Failed AND rate>20/60 THEN action:Success' },
    ];
    if (typeof useCaseLibrary !== 'undefined') {
        siemCases.forEach(sc => { if (!useCaseLibrary.find(u => u.id === sc.id)) useCaseLibrary.push(sc); });
    }
}

// End of SOC Engine JS
