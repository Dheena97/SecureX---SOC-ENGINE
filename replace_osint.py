import re

with open("index.html", "r", encoding="utf-8") as f:
    text = f.read()

start_marker = "          <!-- OSINT API Keys -->"
end_marker = "      <!-- ===== REPORT MAKER PAGE ===== -->"

start_idx = text.find(start_marker)
end_idx = text.find(end_marker)

if start_idx != -1 and end_idx != -1:
    new_html = """          <!-- OSINT API Keys -->
          <div class="glass-card">
            <div class="card-header">
              <h3>🔎 OSINT Tool Configuration</h3>
              <span class="badge badge-info" style="font-size:0.7rem">Stored locally — never sent to any server</span>
            </div>
            <div class="card-body" style="display:flex;flex-direction:column;gap:var(--space-lg)">

              <div style="display:grid;grid-template-columns:1fr 1fr;gap:var(--space-lg)">
                <div class="form-group" style="margin:0">
                  <label class="form-label">OSINT Tool</label>
                  <select class="form-select" id="osint-tool-select" onchange="onOsintToolChange()">
                    <optgroup label="🌐 IP & Network">
                      <option value="abuseipdb">🚨 AbuseIPDB — IP abuse reports</option>
                      <option value="virustotal">🦠 VirusTotal — File & URL scanning</option>
                      <option value="shodan">🌐 Shodan — Device/port scanning</option>
                      <option value="greynoise">⚡ GreyNoise — Internet scanner intel</option>
                      <option value="ipinfo">📍 IPInfo — IP geolocation & ASN</option>
                    </optgroup>
                    <optgroup label="🕵️ Threat Intelligence">
                      <option value="otx">🔴 OTX AlienVault — Threat sharing</option>
                      <option value="threatfox">🦊 ThreatFox — IOC database (free)</option>
                      <option value="urlhaus">🔗 URLhaus — Malicious URLs (free)</option>
                      <option value="malwarebazaar">🧬 MalwareBazaar — Malware samples (free)</option>
                    </optgroup>
                    <optgroup label="🔍 Domain & User">
                      <option value="securitytrails">🏷️ SecurityTrails — DNS/domain history</option>
                      <option value="haveibeenpwned">💧 HaveIBeenPwned — Breach lookups</option>
                      <option value="censys">🔭 Censys — Internet asset scanning</option>
                    </optgroup>
                  </select>
                </div>
                <div class="form-group" style="margin:0">
                  <label class="form-label">Tool Description</label>
                  <div id="osint-tool-info" style="font-size:0.83rem;color:var(--text-muted);padding:10px 14px;background:rgba(255,255,255,0.03);border:1px solid var(--border-secondary);border-radius:8px;min-height:42px;line-height:1.6">
                    Check if an IP has been reported for abuse (DDoS, spam, hacking). Free key: 1000 req/day.
                  </div>
                </div>
              </div>

              <div class="form-group" style="margin:0">
                <label class="form-label">API Key <span class="text-muted" style="font-weight:400;font-size:0.75rem">(required for most tools — free tiers available)</span></label>
                <div style="display:flex;gap:8px">
                  <input type="password" class="form-input" id="osint-settings-key-input" placeholder="Paste your API key here..." style="flex:1" oninput="saveCurrentOsintKey(this.value)">
                  <button class="btn btn-secondary" onclick="toggleCurrentOsintKeyVis()" title="Show/Hide Key">👁️</button>
                  <button class="btn btn-primary" onclick="testOsintConnection()" id="osint-test-btn">🔌 Test</button>
                </div>
                <div id="osint-connection-status" class="text-sm" style="margin-top:8px;min-height:20px"></div>
              </div>

              <div style="display:flex;align-items:center;gap:12px">
                <a id="osint-get-key-link" href="https://www.abuseipdb.com/api" target="_blank" class="btn btn-secondary" style="text-decoration:none">🔑 Get API Key</a>
                <span class="text-sm text-muted">Keys auto-saved per tool — switch tool to manage each one individually.</span>
              </div>

            </div>
          </div>

        </div>
      </section>

"""
    
    # Text from end of OSINT to end of file
    after_text = text[end_idx:]
    
    with open("index.html", "w", encoding="utf-8") as f:
        f.write(text[:start_idx] + new_html + after_text)
    print("Replaced successfully")
else:
    print("Markers not found")
