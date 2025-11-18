#!/bin/bash

echo "🚀 Setting up Advanced Penetration Testing Platform..."

# Check if we're using Docker or Podman
if command -v docker &> /dev/null; then
    CONTAINER_CMD="docker"
    echo "📦 Using Docker"
elif command -v podman &> /dev/null; then
    CONTAINER_CMD="podman"
    echo "📦 Using Podman"
else
    echo "❌ Neither Docker nor Podman found. Installing Docker..."
    curl -fsSL https://get.docker.com -o get-docker.sh
    sudo sh get-docker.sh
    sudo usermod -aG docker $USER
    CONTAINER_CMD="docker"
fi

# Install Python dependencies using system packages
echo "📦 Installing Python dependencies using system packages..."
sudo apt update
sudo apt install -y python3-nmap python3-flask python3-requests python3-pip

# Install additional packages using pip with --break-system-packages
echo "📦 Installing additional Python packages..."
pip3 install --break-system-packages flask requests

# Create directory structure
echo "📁 Creating directory structure..."
mkdir -p {reports,logs,labs,templates,static}

# Create a simple HTML template
echo "📄 Creating web dashboard template..."
cat > templates/dashboard.html << 'EOF'
<!DOCTYPE html>
<html>
<head>
    <title>Pentest Dashboard</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; }
        .container { max-width: 1200px; margin: 0 auto; }
        .card { background: white; padding: 20px; margin: 10px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }
        .risk-high { color: red; font-weight: bold; }
        .risk-medium { color: orange; }
        .risk-low { color: green; }
    </style>
</head>
<body>
    <div class="container">
        <h1>🔒 Penetration Testing Dashboard</h1>
        
        <div class="card">
            <h2>Quick Scan</h2>
            <input type="text" id="target" placeholder="Enter IP or hostname">
            <button onclick="startScan()">Start Scan</button>
        </div>
        
        <div class="card">
            <h2>Scan Results</h2>
            <div id="results"></div>
        </div>
        
        <div class="card">
            <canvas id="riskChart" width="400" height="200"></canvas>
        </div>
    </div>

    <script>
        async function startScan() {
            const target = document.getElementById('target').value;
            const resultsDiv = document.getElementById('results');
            resultsDiv.innerHTML = '<p>Scanning... Please wait.</p>';
            
            try {
                const response = await fetch(`/api/scan/${target}`);
                const data = await response.json();
                displayResults(data);
            } catch (error) {
                resultsDiv.innerHTML = '<p>Error: ' + error + '</p>';
            }
        }
        
        function displayResults(data) {
            const resultsDiv = document.getElementById('results');
            let html = '<h3>Scan Results</h3>';
            
            if (data.pentest_report) {
                const summary = data.pentest_report.executive_summary;
                html += `<p><strong>Risk Score:</strong> <span class="risk-${summary.risk_level.toLowerCase()}">${summary.overall_risk_score}/10</span></p>`;
                html += `<p><strong>Critical Vulnerabilities:</strong> ${summary.critical_vulnerabilities}</p>`;
            }
            
            resultsDiv.innerHTML = html;
        }
    </script>
</body>
</html>
EOF

echo "✅ Setup complete!"
echo ""
echo "🎯 Usage Examples:"
echo "   Basic pentest: python3 advanced_pentest_tool_fixed.py 10.10.84.254"
echo "   Web dashboard: python3 advanced_pentest_tool_fixed.py --web-dashboard"
echo ""
echo "🔥 Happy Hacking!"
