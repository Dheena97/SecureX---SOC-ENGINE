import re

with open("index.html", "r", encoding="utf-8") as f:
    text = f.read()

# 1. Insert D3 and TopoJSON in head
head_end = text.find("</head>")
if head_end != -1:
    scripts = """  <script src="https://d3js.org/d3.v7.min.js"></script>
  <script src="https://unpkg.com/topojson-client@3"></script>
"""
    if "d3.v7.min.js" not in text:
        text = text[:head_end] + scripts + text[head_end:]

# 2. Replace the SVG map with an interactive container
map_start_marker = '<svg viewBox="0 0 1000 500" style="width:100%;height:100%;opacity:0.9" id="world-map-svg">'
map_start_idx = text.find(map_start_marker)
if map_start_idx != -1:
    map_end_idx = text.find("</svg>", map_start_idx) + 6
    
    new_map_html = """              <!-- Interactive D3 Timezone Map -->
              <div id="d3-world-map" style="width:100%;height:100%;border-radius:8px;overflow:hidden;background:rgba(15,23,42,0.5);position:relative;">
                <!-- D3 appends SVG here -->
                <div id="map-tooltip" style="position:absolute;display:none;background:rgba(15,23,42,0.9);box-shadow:0 8px 32px rgba(0,0,0,0.5);border:1px solid rgba(255,255,255,0.1);padding:10px 14px;border-radius:8px;color:#fff;font-size:0.8rem;pointer-events:none;z-index:10;backdrop-filter:blur(8px);"></div>
              </div>"""
    
    text = text[:map_start_idx] + new_map_html + text[map_end_idx:]

with open("index.html", "w", encoding="utf-8") as f:
    f.write(text)
print("Updated index.html map container")
