#!/usr/bin/env python3
"""
Comprehensive Cyber Attack Identification System with Full Nmap Commands
Author: Security Analyst
Version: 3.1 - Fixed Version
"""

import nmap
import json
import time
import threading
import socket
import subprocess
import sys
import os
import argparse
from datetime import datetime
from collections import defaultdict, deque
import logging
import csv

class ComprehensiveNmapScanner:
    def __init__(self):
        self.nm = nmap.PortScanner()
        self.scan_results = defaultdict(dict)
        self.nmap_commands = NmapCommands()
        
        # Setup logging
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler('nmap_security_monitor.log'),
                logging.StreamHandler(sys.stdout)
            ]
        )
        self.logger = logging.getLogger(__name__)

    def execute_nmap_scan(self, target, scan_type="comprehensive", options=None):
        """Execute Nmap scan with specified type and options"""
        try:
            if scan_type == "comprehensive":
                return self.comprehensive_scan(target)
            elif scan_type == "stealth":
                return self.stealth_scan(target)
            elif scan_type == "udp":
                return self.udp_scan(target)
            elif scan_type == "vulnerability":
                return self.vulnerability_scan(target)
            elif scan_type == "os_detection":
                return self.os_detection_scan(target)
            elif scan_type == "service_detection":
                return self.service_detection_scan(target)
            elif scan_type == "malware":
                return self.malware_detection_scan(target)
            elif scan_type == "firewall":
                return self.firewall_evasion_scan(target)
            elif scan_type == "custom":
                return self.custom_scan(target, options)
            else:
                return self.quick_scan(target)
                
        except Exception as e:
            self.logger.error(f"Scan error: {str(e)}")
            return {"error": str(e)}

    def comprehensive_scan(self, target):
        """Comprehensive security assessment using multiple Nmap techniques"""
        self.logger.info(f"Starting comprehensive scan of {target}")
        
        results = {
            'target': target,
            'timestamp': datetime.now().isoformat(),
            'scan_phases': {},
            'findings': [],
            'threat_level': 'LOW'
        }

        # Phase 1: Host Discovery
        results['scan_phases']['host_discovery'] = self.host_discovery(target)
        
        # Phase 2: TCP Port Scanning
        results['scan_phases']['tcp_scan'] = self.tcp_comprehensive_scan(target)
        
        # Phase 3: UDP Port Scanning
        results['scan_phases']['udp_scan'] = self.udp_scan_common(target)
        
        # Phase 4: Service Detection
        results['scan_phases']['service_detection'] = self.service_detection_scan(target)
        
        # Phase 5: OS Detection
        results['scan_phases']['os_detection'] = self.os_detection_scan(target)
        
        # Phase 6: Vulnerability Scanning
        results['scan_phases']['vulnerability_scan'] = self.vulnerability_scan(target)
        
        # Phase 7: NSE Script Scanning
        results['scan_phases']['nse_scan'] = self.nse_comprehensive_scan(target)
        
        # Analyze all results
        results.update(self.analyze_comprehensive_results(results))
        
        return results

    def host_discovery(self, target):
        """Multiple host discovery techniques"""
        discovery_results = {}
        
        # Ping sweep
        self.logger.info("[*] Performing ping sweep...")
        self.nm.scan(hosts=target, arguments='-sn')
        discovery_results['ping_sweep'] = {
            'hosts_up': list(self.nm.all_hosts()),
            'command': 'nmap -sn ' + target
        }
        
        # TCP SYN ping
        self.logger.info("[*] Performing TCP SYN ping...")
        self.nm.scan(hosts=target, arguments='-PS22,80,443 -sn')
        discovery_results['tcp_syn_ping'] = {
            'hosts_up': list(self.nm.all_hosts()),
            'command': 'nmap -PS22,80,443 -sn ' + target
        }
        
        # UDP ping
        self.logger.info("[*] Performing UDP ping...")
        self.nm.scan(hosts=target, arguments='-PU53,161 -sn')
        discovery_results['udp_ping'] = {
            'hosts_up': list(self.nm.all_hosts()),
            'command': 'nmap -PU53,161 -sn ' + target
        }
        
        return discovery_results

    def tcp_comprehensive_scan(self, target):
        """Comprehensive TCP scanning techniques"""
        tcp_results = {}
        
        # SYN Scan (Stealth)
        self.logger.info("[*] Performing TCP SYN Scan...")
        self.nm.scan(target, '1-1000', arguments='-sS -T4')
        tcp_results['syn_scan'] = self._get_scan_results(target, 'nmap -sS -T4 ' + target)
        
        # Connect Scan
        self.logger.info("[*] Performing TCP Connect Scan...")
        self.nm.scan(target, '1-1000', arguments='-sT -T4')
        tcp_results['connect_scan'] = self._get_scan_results(target, 'nmap -sT -T4 ' + target)
        
        # ACK Scan (Firewall detection)
        self.logger.info("[*] Performing TCP ACK Scan...")
        self.nm.scan(target, '1-1000', arguments='-sA -T4')
        tcp_results['ack_scan'] = self._get_scan_results(target, 'nmap -sA -T4 ' + target)
        
        # Window Scan
        self.logger.info("[*] Performing TCP Window Scan...")
        self.nm.scan(target, '1-1000', arguments='-sW -T4')
        tcp_results['window_scan'] = self._get_scan_results(target, 'nmap -sW -T4 ' + target)
        
        # MAIMON Scan
        self.logger.info("[*] Performing TCP Maimon Scan...")
        self.nm.scan(target, '1-1000', arguments='-sM -T4')
        tcp_results['maimon_scan'] = self._get_scan_results(target, 'nmap -sM -T4 ' + target)
        
        return tcp_results

    def udp_scan_common(self, target):
        """UDP scanning for common services"""
        udp_results = {}
        
        # Common UDP ports scan
        self.logger.info("[*] Performing UDP Scan...")
        udp_ports = '53,67,68,69,123,135,137,138,139,161,162,445,514,520,631,1434,1900,4500,49152'
        self.nm.scan(target, udp_ports, arguments='-sU -T4')
        udp_results['udp_scan'] = self._get_scan_results(target, f'nmap -sU -p {udp_ports} -T4 ' + target)
        
        return udp_results

    def service_detection_scan(self, target):
        """Comprehensive service version detection"""
        service_results = {}
        
        # Version detection
        self.logger.info("[*] Performing Service Version Detection...")
        self.nm.scan(target, arguments='-sV -T4 --version-intensity 5')
        service_results['version_detection'] = self._get_scan_results(target, 'nmap -sV -T4 --version-intensity 5 ' + target)
        
        # Light version detection
        self.nm.scan(target, arguments='-sV -T4 --version-intensity 1')
        service_results['light_version_detection'] = self._get_scan_results(target, 'nmap -sV -T4 --version-intensity 1 ' + target)
        
        # All version detection
        self.nm.scan(target, arguments='-sV -T4 --version-all')
        service_results['all_version_detection'] = self._get_scan_results(target, 'nmap -sV -T4 --version-all ' + target)
        
        return service_results

    def os_detection_scan(self, target):
        """OS detection and fingerprinting"""
        os_results = {}
        
        # OS detection
        self.logger.info("[*] Performing OS Detection...")
        self.nm.scan(target, arguments='-O -T4')
        os_results['os_detection'] = self._get_scan_results(target, 'nmap -O -T4 ' + target)
        
        # Aggressive OS detection
        self.nm.scan(target, arguments='-O --osscan-guess -T4')
        os_results['aggressive_os_detection'] = self._get_scan_results(target, 'nmap -O --osscan-guess -T4 ' + target)
        
        return os_results

    def vulnerability_scan(self, target):
        """Vulnerability assessment using NSE scripts"""
        vuln_results = {}
        
        # Vulnerability scripts
        self.logger.info("[*] Performing Vulnerability Scan...")
        self.nm.scan(target, arguments='--script vuln -T4')
        vuln_results['vulnerability_scan'] = self._get_scan_results(target, 'nmap --script vuln -T4 ' + target)
        
        # Safe scripts
        self.nm.scan(target, arguments='--script safe -T4')
        vuln_results['safe_scripts'] = self._get_scan_results(target, 'nmap --script safe -T4 ' + target)
        
        # Exploit scripts
        self.nm.scan(target, arguments='--script exploit -T4')
        vuln_results['exploit_scripts'] = self._get_scan_results(target, 'nmap --script exploit -T4 ' + target)
        
        return vuln_results

    def nse_comprehensive_scan(self, target):
        """Comprehensive NSE script scanning"""
        nse_results = {}
        
        # Default scripts
        self.logger.info("[*] Performing Default NSE Scripts...")
        self.nm.scan(target, arguments='--script default -T4')
        nse_results['default_scripts'] = self._get_scan_results(target, 'nmap --script default -T4 ' + target)
        
        # Discovery scripts
        self.nm.scan(target, arguments='--script discovery -T4')
        nse_results['discovery_scripts'] = self._get_scan_results(target, 'nmap --script discovery -T4 ' + target)
        
        # Malware detection scripts
        self.nm.scan(target, arguments='--script malware -T4')
        nse_results['malware_scripts'] = self._get_scan_results(target, 'nmap --script malware -T4 ' + target)
        
        # Auth scripts
        self.nm.scan(target, arguments='--script auth -T4')
        nse_results['auth_scripts'] = self._get_scan_results(target, 'nmap --script auth -T4 ' + target)
        
        # Broadcast scripts
        self.nm.scan(target, arguments='--script broadcast -T4')
        nse_results['broadcast_scripts'] = self._get_scan_results(target, 'nmap --script broadcast -T4 ' + target)
        
        return nse_results

    def stealth_scan(self, target):
        """Stealth scanning techniques"""
        stealth_results = {}
        
        # SYN Stealth with timing
        self.logger.info("[*] Performing Stealth SYN Scan...")
        self.nm.scan(target, arguments='-sS -T2 -D RND:10')
        stealth_results['syn_stealth'] = self._get_scan_results(target, 'nmap -sS -T2 -D RND:10 ' + target)
        
        # FIN Scan
        self.nm.scan(target, arguments='-sF -T2')
        stealth_results['fin_scan'] = self._get_scan_results(target, 'nmap -sF -T2 ' + target)
        
        # NULL Scan
        self.nm.scan(target, arguments='-sN -T2')
        stealth_results['null_scan'] = self._get_scan_results(target, 'nmap -sN -T2 ' + target)
        
        # XMAS Scan
        self.nm.scan(target, arguments='-sX -T2')
        stealth_results['xmas_scan'] = self._get_scan_results(target, 'nmap -sX -T2 ' + target)
        
        return stealth_results

    def firewall_evasion_scan(self, target):
        """Firewall evasion techniques"""
        firewall_results = {}
        
        # Fragmentation
        self.logger.info("[*] Performing Fragmented Scan...")
        self.nm.scan(target, arguments='-sS -f -T2')
        firewall_results['fragmented_scan'] = self._get_scan_results(target, 'nmap -sS -f -T2 ' + target)
        
        # MTU
        self.nm.scan(target, arguments='-sS --mtu 24 -T2')
        firewall_results['mtu_scan'] = self._get_scan_results(target, 'nmap -sS --mtu 24 -T2 ' + target)
        
        # Decoy scanning
        self.nm.scan(target, arguments='-sS -D RND:5 -T2')
        firewall_results['decoy_scan'] = self._get_scan_results(target, 'nmap -sS -D RND:5 -T2 ' + target)
        
        # Source port manipulation
        self.nm.scan(target, arguments='-sS --source-port 53 -T2')
        firewall_results['source_port_scan'] = self._get_scan_results(target, 'nmap -sS --source-port 53 -T2 ' + target)
        
        # Data length
        self.nm.scan(target, arguments='-sS --data-length 100 -T2')
        firewall_results['data_length_scan'] = self._get_scan_results(target, 'nmap -sS --data-length 100 -T2 ' + target)
        
        return firewall_results

    def malware_detection_scan(self, target):
        """Malware and backdoor detection"""
        malware_results = {}
        
        # Malware NSE scripts
        self.logger.info("[*] Performing Malware Detection Scan...")
        self.nm.scan(target, arguments='--script malware -T4')
        malware_results['malware_nse'] = self._get_scan_results(target, 'nmap --script malware -T4 ' + target)
        
        # Known backdoor ports
        backdoor_ports = '4444,31337,12345,54321,9999,1337,1234,666,2000,6969'
        self.nm.scan(target, backdoor_ports, arguments='-sS -T4')
        malware_results['backdoor_ports'] = self._get_scan_results(target, f'nmap -sS -p {backdoor_ports} -T4 ' + target)
        
        return malware_results

    def quick_scan(self, target):
        """Quick security assessment - FIXED VERSION"""
        self.logger.info(f"Performing quick scan of {target}")
        
        self.nm.scan(target, arguments='-T5 -F -sV --version-intensity 1')
        
        # Analyze quick scan results for basic threats
        findings = self._analyze_quick_scan(target)
        
        return {
            'target': target,
            'timestamp': datetime.now().isoformat(),
            'scan_type': 'quick',
            'threat_level': self._calculate_quick_threat_level(findings),  # ADDED
            'findings': findings,  # ADDED
            'results': self._get_scan_results(target, 'nmap -T5 -F -sV --version-intensity 1 ' + target)
        }

    def _analyze_quick_scan(self, target):
        """Basic analysis for quick scan"""
        findings = []
        
        for host in self.nm.all_hosts():
            for proto in self.nm[host].all_protocols():
                for port in self.nm[host][proto]:
                    port_info = self.nm[host][proto][port]
                    if port_info['state'] == 'open':
                        # Check for common suspicious ports
                        suspicious_ports = [21, 23, 135, 139, 445, 3389, 4444, 31337]
                        if port in suspicious_ports:
                            findings.append({
                                'type': 'SUSPICIOUS_PORT',
                                'risk': 'MEDIUM',
                                'description': f'Suspicious port {port} open',
                                'details': f'Port {port} ({port_info.get("name", "unknown")}) is commonly targeted',
                                'host': host
                            })
        
        return findings

    def _calculate_quick_threat_level(self, findings):
        """Calculate threat level for quick scan"""
        if not findings:
            return 'LOW'
        
        risk_count = {'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
        for finding in findings:
            risk_count[finding.get('risk', 'LOW')] += 1
        
        if risk_count['HIGH'] > 0:
            return 'HIGH'
        elif risk_count['MEDIUM'] > 2:
            return 'MEDIUM'
        else:
            return 'LOW'

    def custom_scan(self, target, options):
        """Custom Nmap scan with user-provided options"""
        if not options:
            options = '-sS -sV -O -T4'
            
        self.logger.info(f"Performing custom scan: nmap {options} {target}")
        self.nm.scan(target, arguments=options)
        
        # Basic analysis for custom scan
        findings = self._analyze_custom_scan(target)
        
        return {
            'target': target,
            'timestamp': datetime.now().isoformat(),
            'scan_type': 'custom',
            'threat_level': self._calculate_quick_threat_level(findings),  # ADDED
            'findings': findings,  # ADDED
            'command': f'nmap {options} {target}',
            'results': self._get_scan_results(target, f'nmap {options} {target}')
        }

    def _analyze_custom_scan(self, target):
        """Basic analysis for custom scan"""
        findings = []
        # Simple analysis - can be enhanced based on specific scan options
        for host in self.nm.all_hosts():
            if self.nm[host].state() == 'up':
                findings.append({
                    'type': 'HOST_DISCOVERED',
                    'risk': 'LOW', 
                    'description': f'Host {host} is up',
                    'details': 'Host responded to scan',
                    'host': host
                })
        return findings

    def _get_scan_results(self, target, command):
        """Extract scan results in structured format"""
        results = {
            'command': command,
            'scan_timestamp': datetime.now().isoformat(),
            'hosts': {}
        }
        
        for host in self.nm.all_hosts():
            host_info = {
                'status': self.nm[host].state(),
                'hostnames': self.nm[host].hostnames(),
                'addresses': dict(self.nm[host].get('addresses', {})),
                'vendor': dict(self.nm[host].get('vendor', {})),
                'protocols': {}
            }
            
            for proto in self.nm[host].all_protocols():
                host_info['protocols'][proto] = {}
                for port in self.nm[host][proto]:
                    host_info['protocols'][proto][port] = dict(self.nm[host][proto][port])
            
            # Add OS information if available
            if 'osmatch' in self.nm[host]:
                host_info['os'] = []
                for os_match in self.nm[host]['osmatch']:
                    host_info['os'].append({
                        'name': os_match['name'],
                        'accuracy': os_match['accuracy'],
                        'osclass': os_match.get('osclass', [])
                    })
            
            # Add script results if available
            if 'script' in self.nm[host]:
                host_info['scripts'] = dict(self.nm[host]['script'])
            
            results['hosts'][host] = host_info
        
        return results

    def analyze_comprehensive_results(self, scan_data):
        """Analyze comprehensive scan results for security threats"""
        analysis = {
            'findings': [],
            'threat_level': 'LOW',
            'statistics': {},
            'recommendations': []
        }
        
        # Collect all open ports and services
        all_ports = []
        all_services = []
        
        for phase_name, phase_data in scan_data['scan_phases'].items():
            for scan_type, scan_results in phase_data.items():
                for host, host_info in scan_results.get('hosts', {}).items():
                    for proto, ports in host_info.get('protocols', {}).items():
                        for port, port_info in ports.items():
                            if port_info.get('state') == 'open':
                                service_info = {
                                    'host': host,
                                    'protocol': proto,
                                    'port': port,
                                    'service': port_info.get('name', 'unknown'),
                                    'version': port_info.get('version', 'unknown'),
                                    'phase': phase_name,
                                    'scan_type': scan_type
                                }
                                all_ports.append(service_info)
                                all_services.append(port_info.get('name', 'unknown'))
        
        analysis['statistics']['total_open_ports'] = len(all_ports)
        analysis['statistics']['unique_services'] = len(set(all_services))
        
        # Analyze for common vulnerabilities
        self._analyze_vulnerabilities(all_ports, analysis)
        
        # Analyze for malware indicators
        self._analyze_malware_indicators(all_ports, analysis)
        
        # Analyze for suspicious configurations
        self._analyze_suspicious_configurations(scan_data, analysis)
        
        # Calculate threat level
        analysis['threat_level'] = self._calculate_threat_level(analysis)
        
        # Generate recommendations
        analysis['recommendations'] = self._generate_recommendations(analysis)
        
        return analysis

    def _analyze_vulnerabilities(self, ports, analysis):
        """Analyze for common vulnerabilities"""
        vuln_patterns = [
            {'port': 21, 'service': 'ftp', 'check': 'anonymous', 'risk': 'HIGH', 'desc': 'Anonymous FTP access'},
            {'port': 23, 'service': 'telnet', 'risk': 'HIGH', 'desc': 'Unencrypted Telnet service'},
            {'port': 135, 'service': 'msrpc', 'risk': 'MEDIUM', 'desc': 'Microsoft RPC service exposed'},
            {'port': 139, 'service': 'netbios', 'risk': 'MEDIUM', 'desc': 'NetBIOS service exposed'},
            {'port': 445, 'service': 'microsoft-ds', 'risk': 'HIGH', 'desc': 'SMB service exposed'},
            {'port': 3389, 'service': 'rdp', 'risk': 'MEDIUM', 'desc': 'RDP service exposed to brute force'}
        ]
        
        for port_info in ports:
            for pattern in vuln_patterns:
                if (port_info['port'] == pattern['port'] or 
                    pattern['service'] in port_info['service'].lower()):
                    analysis['findings'].append({
                        'type': 'VULNERABILITY',
                        'risk': pattern['risk'],
                        'description': pattern['desc'],
                        'details': f"{port_info['service']} on port {port_info['port']}",
                        'host': port_info['host']
                    })

    def _analyze_malware_indicators(self, ports, analysis):
        """Analyze for malware and backdoor indicators"""
        malware_ports = [4444, 31337, 12345, 54321, 9999, 1337, 1234, 666, 2000, 6969]
        
        for port_info in ports:
            if port_info['port'] in malware_ports:
                analysis['findings'].append({
                    'type': 'MALWARE_INDICATOR',
                    'risk': 'HIGH',
                    'description': f'Known malware/backdoor port {port_info["port"]}',
                    'details': f"Port {port_info['port']} open running {port_info['service']}",
                    'host': port_info['host']
                })

    def _analyze_suspicious_configurations(self, scan_data, analysis):
        """Analyze for suspicious configurations"""
        # Check for default or weak configurations
        for phase_name, phase_data in scan_data['scan_phases'].items():
            if 'nse_scan' in phase_data:
                for scan_type, scan_results in phase_data['nse_scan'].items():
                    for host, host_info in scan_results.get('hosts', {}).items():
                        if 'scripts' in host_info:
                            for script_name, script_output in host_info['scripts'].items():
                                if any(keyword in str(script_output).lower() for keyword in 
                                      ['vulnerable', 'weak', 'default', 'insecure']):
                                    analysis['findings'].append({
                                        'type': 'WEAK_CONFIGURATION',
                                        'risk': 'MEDIUM',
                                        'description': f'Weak configuration detected by {script_name}',
                                        'details': script_output,
                                        'host': host
                                    })

    def _calculate_threat_level(self, analysis):
        """Calculate overall threat level"""
        risk_scores = {'LOW': 1, 'MEDIUM': 3, 'HIGH': 5}
        total_score = sum(risk_scores.get(finding['risk'], 1) for finding in analysis['findings'])
        
        if total_score >= 20:
            return 'CRITICAL'
        elif total_score >= 15:
            return 'HIGH'
        elif total_score >= 10:
            return 'MEDIUM'
        elif total_score >= 5:
            return 'LOW'
        else:
            return 'VERY_LOW'

    def _generate_recommendations(self, analysis):
        """Generate security recommendations"""
        recommendations = []
        
        high_risk_findings = [f for f in analysis['findings'] if f['risk'] in ['HIGH', 'CRITICAL']]
        if high_risk_findings:
            recommendations.append({
                'priority': 'CRITICAL',
                'action': 'IMMEDIATE_REMEDIATION',
                'description': f'Address {len(high_risk_findings)} high-risk findings immediately'
            })
        
        if analysis['statistics']['total_open_ports'] > 50:
            recommendations.append({
                'priority': 'HIGH',
                'action': 'PORT_REDUCTION',
                'description': f'Reduce number of open ports ({analysis["statistics"]["total_open_ports"]} found)'
            })
        
        malware_findings = [f for f in analysis['findings'] if f['type'] == 'MALWARE_INDICATOR']
        if malware_findings:
            recommendations.append({
                'priority': 'CRITICAL',
                'action': 'MALWARE_INVESTIGATION',
                'description': f'Investigate {len(malware_findings)} potential malware infections'
            })
        
        return recommendations

    def generate_report(self, scan_results, output_format='json'):
        """Generate comprehensive security report"""
        # Ensure all required keys exist with defaults
        threat_level = scan_results.get('threat_level', 'UNKNOWN')
        findings = scan_results.get('findings', [])
        recommendations = scan_results.get('recommendations', [])
        statistics = scan_results.get('statistics', {})
        
        report = {
            'security_assessment_report': {
                'generated_at': datetime.now().isoformat(),
                'target': scan_results['target'],
                'scan_duration': 'multiple_phases',
                'executive_summary': {
                    'overall_threat_level': threat_level,
                    'total_findings': len(findings),
                    'high_risk_findings': len([f for f in findings if f.get('risk') in ['HIGH', 'CRITICAL']]),
                    'recommendations_priority': recommendations[0].get('priority', 'LOW') if recommendations else 'LOW'
                },
                'detailed_findings': findings,
                'scan_statistics': statistics,
                'recommendations': recommendations,
                'scan_phases_executed': list(scan_results.get('scan_phases', {}).keys()) if 'scan_phases' in scan_results else ['quick_scan']
            }
        }
        
        # Save report
        filename = f"nmap_comprehensive_report_{scan_results['target']}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(filename, 'w') as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        
        self.logger.info(f"Comprehensive report saved to: {filename}")
        return report

# ... (NmapCommands class and main function remain the same as in your original file)
# The NmapCommands class and main function from your original file should be kept as they are

class NmapCommands:
    """Comprehensive Nmap command reference"""
    
    def __init__(self):
        self.command_categories = {
            'host_discovery': self.get_host_discovery_commands(),
            'port_scanning': self.get_port_scanning_commands(),
            'version_detection': self.get_version_detection_commands(),
            'os_detection': self.get_os_detection_commands(),
            'firewall_evasion': self.get_firewall_evasion_commands(),
            'stealth_scanning': self.get_stealth_scanning_commands(),
            'nse_scripts': self.get_nse_script_commands(),
            'output_options': self.get_output_commands(),
            'timing_options': self.get_timing_commands()
        }
    
    def get_host_discovery_commands(self):
        return {
            'ping_sweep': 'nmap -sn <target>',
            'tcp_syn_ping': 'nmap -PS<port1,port2> -sn <target>',
            'tcp_ack_ping': 'nmap -PA<port1,port2> -sn <target>',
            'udp_ping': 'nmap -PU<port1,port2> -sn <target>',
            'icmp_echo_ping': 'nmap -PE -sn <target>',
            'icmp_timestamp_ping': 'nmap -PP -sn <target>',
            'icmp_address_mask_ping': 'nmap -PM -sn <target>',
            'ip_protocol_ping': 'nmap -PO<protocol1,protocol2> -sn <target>',
            'arp_discovery': 'nmap -PR -sn <target>',
            'disable_dns': 'nmap -sn -n <target>',
            'traceroute': 'nmap -sn --traceroute <target>'
        }
    
    def get_port_scanning_commands(self):
        return {
            'tcp_syn_scan': 'nmap -sS <target>',
            'tcp_connect_scan': 'nmap -sT <target>',
            'udp_scan': 'nmap -sU <target>',
            'tcp_ack_scan': 'nmap -sA <target>',
            'tcp_window_scan': 'nmap -sW <target>',
            'tcp_maimon_scan': 'nmap -sM <target>',
            'tcp_fin_scan': 'nmap -sF <target>',
            'tcp_null_scan': 'nmap -sN <target>',
            'tcp_xmas_scan': 'nmap -sX <target>',
            'idle_scan': 'nmap -sI <zombie_host> <target>',
            'ftp_bounce_scan': 'nmap -b <ftp_relay> <target>',
            'protocol_scan': 'nmap -sO <target>',
            'scan_specific_ports': 'nmap -p <port1,port2-range> <target>',
            'scan_top_ports': 'nmap --top-ports <number> <target>',
            'scan_all_ports': 'nmap -p- <target>',
            'fast_scan': 'nmap -F <target>'
        }
    
    def get_version_detection_commands(self):
        return {
            'version_detection': 'nmap -sV <target>',
            'version_intensity_light': 'nmap -sV --version-intensity 1 <target>',
            'version_intensity_all': 'nmap -sV --version-all <target>',
            'version_trace': 'nmap -sV --version-trace <target>',
            'light_version_scan': 'nmap -sV --version-light <target>'
        }
    
    def get_os_detection_commands(self):
        return {
            'os_detection': 'nmap -O <target>',
            'aggressive_os_detection': 'nmap -O --osscan-guess <target>',
            'max_os_detection': 'nmap -O --max-os-tries 5 <target>',
            'os_scan_limit': 'nmap -O --osscan-limit <target>'
        }
    
    def get_firewall_evasion_commands(self):
        return {
            'fragmentation': 'nmap -f <target>',
            'mtu_fragmentation': 'nmap --mtu <value> <target>',
            'decoy_scan': 'nmap -D <decoy1,decoy2,ME> <target>',
            'source_ip_spoofing': 'nmap -S <spoofed_ip> <target>',
            'source_port_spoofing': 'nmap --source-port <port> <target>',
            'data_length': 'nmap --data-length <length> <target>',
            'random_data': 'nmap --data-string <string> <target>',
            'hex_data': 'nmap --data <hex_string> <target>',
            'ip_options': 'nmap --ip-options <options> <target>',
            'ttl_set': 'nmap --ttl <value> <target>',
            'spoof_mac': 'nmap --spoof-mac <mac|vendor|0> <target>',
            'bad_checksum': 'nmap --badsum <target>'
        }
    
    def get_stealth_scanning_commands(self):
        return {
            'slow_scan': 'nmap -T0 <target>',
            'sneaky_scan': 'nmap -T1 <target>',
            'polite_scan': 'nmap -T2 <target>',
            'normal_scan': 'nmap -T3 <target>',
            'aggressive_scan': 'nmap -T4 <target>',
            'insane_scan': 'nmap -T5 <target>',
            'idle_scan_zombie': 'nmap -sI <zombie_host> <target>',
            'ftp_bounce_stealth': 'nmap -b <ftp_server> <target>'
        }
    
    def get_nse_script_commands(self):
        return {
            'default_scripts': 'nmap -sC <target>',
            'specific_script': 'nmap --script <script_name> <target>',
            'script_category': 'nmap --script <category> <target>',
            'multiple_scripts': 'nmap --script <script1,script2> <target>',
            'script_args': 'nmap --script <script> --script-args <args> <target>',
            'vulnerability_scripts': 'nmap --script vuln <target>',
            'exploit_scripts': 'nmap --script exploit <target>',
            'malware_scripts': 'nmap --script malware <target>',
            'discovery_scripts': 'nmap --script discovery <target>',
            'auth_scripts': 'nmap --script auth <target>',
            'broadcast_scripts': 'nmap --script broadcast <target>',
            'brute_scripts': 'nmap --script brute <target>',
            'safe_scripts': 'nmap --script safe <target>',
            'all_scripts': 'nmap --script all <target>',
            'script_help': 'nmap --script-help <script>',
            'script_trace': 'nmap --script-trace <target>',
            'update_scripts': 'nmap --script-updatedb'
        }
    
    def get_output_commands(self):
        return {
            'normal_output': 'nmap -oN <file> <target>',
            'xml_output': 'nmap -oX <file> <target>',
            'grepable_output': 'nmap -oG <file> <target>',
            'all_formats': 'nmap -oA <basename> <target>',
            'append_output': 'nmap -oN <file> --append-output <target>',
            'verbose_output': 'nmap -v <target>',
            'debug_output': 'nmap -d <target>',
            'reason_output': 'nmap --reason <target>',
            'open_ports_only': 'nmap --open <target>',
            'packet_trace': 'nmap --packet-trace <target>',
            'iflist': 'nmap --iflist'
        }
    
    def get_timing_commands(self):
        return {
            'paranoid': 'nmap -T0 <target>',
            'sneaky': 'nmap -T1 <target>',
            'polite': 'nmap -T2 <target>',
            'normal': 'nmap -T3 <target>',
            'aggressive': 'nmap -T4 <target>',
            'insane': 'nmap -T5 <target>',
            'host_timeout': 'nmap --host-timeout <time> <target>',
            'scan_delay': 'nmap --scan-delay <time> <target>',
            'max_rtt_timeout': 'nmap --max-rtt-timeout <time> <target>',
            'min_rtt_timeout': 'nmap --min-rtt-timeout <time> <target>',
            'initial_rtt_timeout': 'nmap --initial-rtt-timeout <time> <target>',
            'max_retries': 'nmap --max-retries <number> <target>',
            'min_rate': 'nmap --min-rate <packets_per_second> <target>',
            'max_rate': 'nmap --max-rate <packets_per_second> <target>'
        }
    
    def get_all_commands(self):
        """Get all Nmap commands organized by category"""
        return self.command_categories
    
    def search_commands(self, keyword):
        """Search for commands by keyword"""
        results = {}
        for category, commands in self.command_categories.items():
            for name, command in commands.items():
                if keyword.lower() in name.lower() or keyword.lower() in command.lower():
                    if category not in results:
                        results[category] = {}
                    results[category][name] = command
        return results

def main():
    """Main execution function with command line interface"""
    parser = argparse.ArgumentParser(description='Comprehensive Nmap Security Scanner')
    parser.add_argument('target', help='Target IP, hostname, or network range')
    parser.add_argument('-t', '--scan-type', choices=[
        'comprehensive', 'stealth', 'udp', 'vulnerability', 'os_detection', 
        'service_detection', 'malware', 'firewall', 'quick', 'custom'
    ], default='comprehensive', help='Type of scan to perform')
    parser.add_argument('-o', '--options', help='Custom Nmap options for custom scan type')
    parser.add_argument('--list-commands', action='store_true', help='List all available Nmap commands')
    parser.add_argument('--search-commands', help='Search for specific Nmap commands')
    
    args = parser.parse_args()
    
    scanner = ComprehensiveNmapScanner()
    command_ref = NmapCommands()
    
    if args.list_commands:
        print("Nmap Command Reference")
        print("=" * 50)
        for category, commands in command_ref.get_all_commands().items():
            print(f"\n{category.upper().replace('_', ' ')}:")
            for name, cmd in commands.items():
                print(f"  {name}: {cmd}")
        return
    
    if args.search_commands:
        print(f"Search results for: {args.search_commands}")
        print("=" * 50)
        results = command_ref.search_commands(args.search_commands)
        for category, commands in results.items():
            print(f"\n{category.upper().replace('_', ' ')}:")
            for name, cmd in commands.items():
                print(f"  {name}: {cmd}")
        return
    
    print(f"🔍 Nmap Comprehensive Security Scanner v3.1")
    print(f"Target: {args.target}")
    print(f"Scan Type: {args.scan_type}")
    print("=" * 60)
    
    start_time = time.time()
    
    # Perform scan
    results = scanner.execute_nmap_scan(args.target, args.scan_type, args.options)
    
    scan_duration = time.time() - start_time
    
    # Generate report
    if 'error' not in results:
        report = scanner.generate_report(results)
        
        # Display summary
        print("\n" + "=" * 60)
        print("📊 SCAN COMPLETED")
        print("=" * 60)
        print(f"Duration: {scan_duration:.2f} seconds")
        print(f"Threat Level: {results.get('threat_level', 'UNKNOWN')}")
        print(f"Findings: {len(results.get('findings', []))}")
        
        if results.get('findings'):
            print("\n🔴 KEY FINDINGS:")
            for finding in results['findings'][:5]:
                print(f"  [{finding.get('risk', 'UNKNOWN')}] {finding.get('description', 'No description')}")
        
        if results.get('recommendations'):
            print("\n💡 RECOMMENDATIONS:")
            for rec in results['recommendations'][:3]:
                print(f"  [{rec.get('priority', 'MEDIUM')}] {rec.get('description', 'No description')}")
    
    else:
        print(f"❌ Scan failed: {results['error']}")

if __name__ == "__main__":
    # Check for Nmap installation
    try:
        subprocess.run(['nmap', '--version'], capture_output=True, check=True)
    except (subprocess.CalledProcessError, FileNotFoundError):
        print("Error: Nmap is not installed or not in PATH")
        print("Install Nmap from: https://nmap.org/download.html")
        sys.exit(1)
    
    main()
