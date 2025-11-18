#!/usr/bin/env python3
"""
Vulnerable Lab Setup for Penetration Testing Practice
"""

import docker
import subprocess
import os

class VulnerableLabManager:
    def __init__(self):
        self.client = docker.from_env()
        self.scenarios = {
            'dvwa': {
                'image': 'vulnerables/web-dvwa',
                'ports': {'80': '8080'},
                'description': 'Damn Vulnerable Web Application'
            },
            'metasploitable': {
                'image': 'tleemcjr/metasploitable2',
                'ports': {'21': '21', '22': '22', '80': '80', '443': '443', '445': '445'},
                'description': 'Metasploitable 2 - Multi-service vulnerable system'
            },
            'bwapp': {
                'image': 'raesene/bwapp',
                'ports': {'80': '8081'},
                'description': 'bWAPP - Buggy Web Application'
            }
        }
    
    def setup_lab_environment(self, scenario):
        """Setup vulnerable lab environment"""
        if scenario not in self.scenarios:
            print(f"❌ Unknown scenario: {scenario}")
            return False
        
        config = self.scenarios[scenario]
        print(f"🎯 Setting up {scenario}: {config['description']}")
        
        try:
            # Pull and run container
            self.client.containers.run(
                config['image'],
                ports=config['ports'],
                detach=True,
                name=f"pentest-{scenario}"
            )
            print(f"✅ {scenario} lab setup complete!")
            print(f"📋 Access instructions will be displayed once ready...")
            return True
        except Exception as e:
            print(f"❌ Failed to setup {scenario}: {e}")
            return False
    
    def list_scenarios(self):
        """List available vulnerable scenarios"""
        print("Available Vulnerable Labs:")
        for name, config in self.scenarios.items():
            print(f"  🔥 {name}: {config['description']}")
            print(f"     Ports: {config['ports']}")

if __name__ == "__main__":
    lab = VulnerableLabManager()
    
    import argparse
    parser = argparse.ArgumentParser(description='Vulnerable Lab Manager')
    parser.add_argument('--list', action='store_true', help='List available scenarios')
    parser.add_argument('--setup', help='Setup specific scenario')
    
    args = parser.parse_args()
    
    if args.list:
        lab.list_scenarios()
    elif args.setup:
        lab.setup_lab_environment(args.setup)
    else:
        print("Use --list to see available scenarios or --setup to deploy one")
