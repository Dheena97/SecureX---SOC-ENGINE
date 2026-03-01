import re

with open("app.js", "r", encoding="utf-8") as f:
    text = f.read()

# Replace the TIME ZONE MODULE
start_marker = "// ============================================\n// TIME ZONE MODULE\n// ============================================"
end_marker = "// ============================================\n// INVESTIGATION CHECKLIST MODULE\n// ============================================"

start_idx = text.find(start_marker)
end_idx = text.find(end_marker)

if start_idx != -1 and end_idx != -1:
    new_js = """// ============================================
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
        return `<div class="tz-clock-card" id="tzcard-${c.tz.replace(/\\//g, '-')}" onclick="selectTzCity('${c.tz}')">
            <div style="display:flex;align-items:center;gap:8px">
                <span style="font-size:1.1rem">${isDay ? '☀️' : '🌙'}</span>
                <div>
                    <div style="font-weight:600;font-size:0.82rem">${c.name}</div>
                    <div style="font-size:0.7rem;color:var(--text-muted)">UTC${utcStr}</div>
                </div>
            </div>
            <div class="tz-clock-time" id="tztime-${c.tz.replace(/\\//g, '-')}">${t}</div>
        </div>`;
    }).join('');
}

function updateTzClocksInPlace() {
    TZ_CITIES.forEach(c => {
        const el = document.getElementById('tztime-' + c.tz.replace(/\\//g, '-'));
        if (el) el.textContent = getTimeInTz(c.tz);
    });
}

function selectTzCity(tz) {
    document.querySelectorAll('.tz-clock-card').forEach(c => c.classList.remove('active'));
    const id = 'tzcard-' + tz.replace(/\\//g, '-');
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
                if(isNaN(centroid[0])) return 'rgba(56,189,248,0.3)';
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
            .on('mouseover', function(event, d) {
                d3.select(this).attr('r', 7).attr('fill', '#fbbf24');
                tooltip.style('display', 'block')
                    .html(`<strong>${d.name}</strong><br/>UTC${d.utc >= 0 ? '+'+d.utc : d.utc}<br/><span style="color:#38bdf8;font-weight:700">${getTimeInTz(d.tz)}</span>`)
                    .style('left', (event.pageX + 15) + 'px')
                    .style('top', (event.pageY - 20) + 'px');
            })
            .on('mouseout', function(event, d) {
                d3.select(this).attr('r', 4).attr('fill', '#fff');
                tooltip.style('display', 'none');
            })
            .on('click', function(event, d) {
                selectTzCity(d.tz);
            });
            
    } catch(e) {
        console.error('D3 Map Error', e);
        container.innerHTML = '<div style="padding:20px;color:#ef4444">Failed to load Map Data. Please check internet connection.</div>';
    }
}

"""
    new_text = text[:start_idx] + new_js + text[end_idx:]
    with open("app.js", "w", encoding="utf-8") as f:
        f.write(new_text)
    print("Replaced Timezone JS with D3 version successfully")
else:
    print("Could not find timezone module markers")
