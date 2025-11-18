#!/bin/bash

echo "🚀 Setting up Advanced Penetration Testing Platform..."

# Check if Docker is installed
if ! command -v docker &> /dev/null; then
    echo "📦 Installing Docker..."
    curl -fsSL https://get.docker.com -o get-docker.sh
    sudo sh get-docker.sh
    sudo usermod -aG docker $USER
fi

# Install Python dependencies
echo "📦 Installing Python dependencies..."
pip3 install python-nmap flask requests docker

# Create directory structure
echo "📁 Creating directory structure..."
mkdir -p {reports,logs,labs,templates}

# Download vulnerable lab images
echo "🐳 Pulling vulnerable lab images..."
docker pull vulnerables/web-dvwa
docker pull tleemcjr/metasploitable2

# Make scripts executable
chmod +x advanced_pentest_tool.py vulnerable_lab.py

echo "✅ Setup complete!"
echo ""
echo "🎯 Usage Examples:"
echo "   Basic pentest: python3 advanced_pentest_tool.py 10.10.84.254"
echo "   Web dashboard: python3 advanced_pentest_tool.py --web-dashboard"
echo "   Setup lab:     python3 vulnerable_lab.py --setup dvwa"
echo ""
echo "🔥 Happy Hacking!"
