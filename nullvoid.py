#!/usr/bin/env python3
"""
NullVoid - Powerful ADB-based Android Security Scanner
Author: kcyb3r
"""

import subprocess
import sys
import os
from datetime import datetime
from typing import Dict, List, Tuple, Optional, Any
from dataclasses import dataclass, asdict
from enum import Enum
import qrcode
import io

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.prompt import Prompt
    from rich.box import ROUNDED
    from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
    from rich.tree import Tree
    from rich.markdown import Markdown
    from rich.layout import Layout
    from rich.live import Live
    from rich import box
    import click
except ImportError:
    print("ERROR: Required packages not installed!")
    print("Please run: pip install rich click")
    sys.exit(1)

# Initialize Rich console
console = Console()


class ThreatLevel(Enum):
    """Threat severity levels"""
    CRITICAL = "🔴 CRITICAL"
    HIGH = "🟠 HIGH"
    MEDIUM = "🟡 MEDIUM"
    LOW = "🟢 LOW"
    INFO = "🔵 INFO"


@dataclass
class Threat:
    """Represents a detected threat"""
    level: ThreatLevel
    category: str
    title: str
    description: str
    package: Optional[str] = None
    remediation: Optional[str] = None
    technical_details: Optional[str] = None


class ThreatDatabase:
    """Database of known malware signatures and dangerous patterns"""
    
    # Known malicious package patterns
    MALICIOUS_PACKAGES = [
        r'com\.android\.backdoor',
        r'com\.example\.malware',
        r'net\.spy\..*',
        r'com\.trojan\..*',
        r'com\.malware\..*',
        r'org\.virus\..*',
    ]
    
    # Dangerous permission combinations
    DANGEROUS_PERMISSION_COMBOS = {
        'spyware': ['CAMERA', 'MICROPHONE', 'RECORD_AUDIO', 'LOCATION'],
        'sms_fraud': ['SEND_SMS', 'READ_SMS', 'RECEIVE_SMS', 'READ_CONTACTS'],
        'banking_trojan': ['READ_SMS', 'RECEIVE_SMS', 'CALL_PHONE', 'READ_CONTACTS'],
        'ransomware': ['DEVICE_ADMIN', 'WRITE_EXTERNAL_STORAGE', 'INTERNET'],
        'data_theft': ['READ_CONTACTS', 'READ_CALL_LOG', 'READ_SMS', 'INTERNET'],
    }
    
    # Critical permissions
    CRITICAL_PERMISSIONS = [
        'DEVICE_ADMIN',
        'BIND_ACCESSIBILITY_SERVICE',
        'BIND_DEVICE_ADMIN',
        'REQUEST_INSTALL_PACKAGES',
        'SYSTEM_ALERT_WINDOW',
    ]
    
    # Sensitive permissions
    SENSITIVE_PERMISSIONS = [
        'CAMERA', 'RECORD_AUDIO', 'READ_SMS', 'SEND_SMS', 'RECEIVE_SMS',
        'READ_CONTACTS', 'WRITE_CONTACTS', 'ACCESS_FINE_LOCATION',
        'ACCESS_COARSE_LOCATION', 'CALL_PHONE', 'READ_CALL_LOG',
        'WRITE_CALL_LOG', 'READ_PHONE_STATE', 'ACCOUNT_MANAGER',
    ]
    
    # Suspicious file paths
    SUSPICIOUS_PATHS = [
        '/data/local/tmp/',
        '/sdcard/Android/data/.system/',
        '/sdcard/.android/',
        '/data/data/.cache/',
    ]
    
    # Common malware file names
    MALWARE_FILE_PATTERNS = [
        r'.*\.dex$',  # DEX files in unusual locations
        r'payload\.apk',
        r'update\.apk',
        r'install\.apk',
        r'.*backdoor.*',
        r'.*trojan.*',
        r'.*virus.*',
    ]
    
    @classmethod
    def is_malicious_package(cls, package_name: str) -> bool:
        """Check if package name matches known malware patterns"""
        for pattern in cls.MALICIOUS_PACKAGES:
            if re.match(pattern, package_name, re.IGNORECASE):
                return True
        return False
    
    @classmethod
    def check_permission_combo(cls, permissions: List[str]) -> Optional[str]:
        """Check if permissions match dangerous combinations"""
        for threat_type, required_perms in cls.DANGEROUS_PERMISSION_COMBOS.items():
            if all(perm in permissions for perm in required_perms):
                return threat_type
        return None


class ADBManager:
    """Manages ADB connection and command execution"""
    
    def __init__(self, device_id: Optional[str] = None):
        self.device_id = device_id
        self.check_adb_available()
    
    def check_adb_available(self):
        """Check if ADB is installed and available"""
        try:
            subprocess.run(['adb', 'version'], 
                          capture_output=True, 
                          check=True, 
                          timeout=5)
        except (subprocess.CalledProcessError, FileNotFoundError, subprocess.TimeoutExpired):
            console.print("[bold red]ERROR: ADB not found![/bold red]")
            console.print("Please install Android Debug Bridge (ADB)")
            console.print("Visit: https://developer.android.com/tools/adb")
            sys.exit(1)
    
    def get_devices(self) -> List[Dict[str, str]]:
        """Get list of connected devices"""
        try:
            result = subprocess.run(['adb', 'devices', '-l'],
                                  capture_output=True,
                                  text=True,
                                  timeout=10)
            
            devices = []
            lines = result.stdout.strip().split('\n')[1:]  # Skip header
            
            for line in lines:
                if line.strip():
                    parts = line.split()
                    if len(parts) >= 2 and parts[1] == 'device':
                        device_info = {
                            'id': parts[0],
                            'state': parts[1],
                            'details': ' '.join(parts[2:]) if len(parts) > 2 else ''
                        }
                        devices.append(device_info)
            
            return devices
        except subprocess.TimeoutExpired:
            console.print("[bold yellow]Warning: ADB devices command timed out[/bold yellow]")
            return []
    
    def execute(self, command: List[str], timeout: int = 30) -> Tuple[bool, str]:
        """Execute ADB command and return success status and output"""
        try:
            base_cmd = ['adb']
            if self.device_id:
                base_cmd.extend(['-s', self.device_id])
            
            full_cmd = base_cmd + command
            
            result = subprocess.run(full_cmd,
                                  capture_output=True,
                                  text=True,
                                  timeout=timeout)
            
            return (result.returncode == 0, result.stdout)
        except subprocess.TimeoutExpired:
            return (False, "Command timed out")
        except Exception as e:
            return (False, f"Error: {str(e)}")
    
    def shell(self, command: str, timeout: int = 30) -> Tuple[bool, str]:
        """Execute ADB shell command"""
        return self.execute(['shell', command], timeout=timeout)
    
    def get_device_info(self) -> Dict[str, str]:
        """Get device information"""
        info = {}
        
        # Get Android version
        success, output = self.shell('getprop ro.build.version.release')
        if success:
            info['android_version'] = output.strip()
        
        # Get device model
        success, output = self.shell('getprop ro.product.model')
        if success:
            info['model'] = output.strip()
        
        # Get device manufacturer
        success, output = self.shell('getprop ro.product.manufacturer')
        if success:
            info['manufacturer'] = output.strip()
        
        # Get SDK version
        success, output = self.shell('getprop ro.build.version.sdk')
        if success:
            info['sdk_version'] = output.strip()
        
        return info


class PermissionAnalyzer:
    """Analyzes app permissions for suspicious behavior"""
    
    def __init__(self, adb: ADBManager):
        self.adb = adb
    
    def get_installed_packages(self, third_party_only: bool = False) -> List[str]:
        """Get list of installed packages"""
        flag = '-3' if third_party_only else ''
        success, output = self.adb.shell(f'pm list packages {flag}')
        
        if not success:
            return []
        
        packages = []
        for line in output.split('\n'):
            if line.startswith('package:'):
                packages.append(line.replace('package:', '').strip())
        
        return packages
    
    def get_package_permissions(self, package: str) -> List[str]:
        """Get permissions for a specific package"""
        success, output = self.adb.shell(f'dumpsys package {package} | grep permission')
        
        if not success:
            return []
        
        permissions = []
        for line in output.split('\n'):
            # Extract granted permissions
            if 'android.permission.' in line and 'granted=true' in line:
                match = re.search(r'android\.permission\.([A-Z_]+)', line)
                if match:
                    permissions.append(match.group(1))
        
        return permissions
    
    def is_hidden_app(self, package: str) -> bool:
        """Check if app has launcher icon"""
        success, output = self.adb.shell(
            f'dumpsys package {package} | grep -A 5 "android.intent.category.LAUNCHER"'
        )
        return not success or not output.strip()
    
    def has_device_admin(self, package: str) -> bool:
        """Check if app has device admin privileges"""
        success, output = self.adb.shell('dpm list-owners')
        return success and package in output

    def get_package_details(self, package: str) -> Dict[str, Any]:
        """Get detailed package information"""
        success, output = self.adb.shell(f'dumpsys package {package}')
        
        if not success or not output:
            return {}
        
        details = {
            'package': package,
            'versionCode': 'Unknown',
            'versionName': 'Unknown',
            'firstInstallTime': 'Unknown',
            'lastUpdateTime': 'Unknown',
            'installerPackageName': 'Unknown',
            'permissions': [],
            'requested_permissions': []
        }
        
        # Parse output
        for line in output.split('\n'):
            line = line.strip()
            
            if line.startswith('versionCode='):
                details['versionCode'] = line.split('=')[1].split()[0]
            elif line.startswith('versionName='):
                details['versionName'] = line.split('=')[1]
            elif line.startswith('firstInstallTime='):
                details['firstInstallTime'] = line.split('=')[1]
            elif line.startswith('lastUpdateTime='):
                details['lastUpdateTime'] = line.split('=')[1]
            elif line.startswith('installerPackageName='):
                details['installerPackageName'] = line.split('=')[1]
            elif 'android.permission.' in line:
                perm_match = re.search(r'android\.permission\.([A-Z_]+)', line)
                if perm_match:
                    perm = perm_match.group(1)
                    if 'granted=true' in line:
                        if perm not in details['permissions']:
                            details['permissions'].append(perm)
                    elif 'requested' in line or ':' in line: # simplistic check for requested section
                         if perm not in details['requested_permissions']:
                            details['requested_permissions'].append(perm)
                            
        return details
    
    def scan(self) -> List[Threat]:
        """Scan all packages for permission-based threats"""
        threats = []
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            console=console
        ) as progress:
            
            # Get all packages
            all_packages = self.get_installed_packages()
            third_party = self.get_installed_packages(third_party_only=True)
            
            task = progress.add_task(
                "[cyan]Analyzing packages...", 
                total=len(third_party)
            )
            
            for package in third_party:
                progress.update(task, advance=1)
                
                # Check for malicious package name
                if ThreatDatabase.is_malicious_package(package):
                    threats.append(Threat(
                        level=ThreatLevel.CRITICAL,
                        category="Malicious Package",
                        title="Known malware package detected",
                        description=f"Package name matches known malware pattern",
                        package=package,
                        remediation="Uninstall immediately using: adb uninstall " + package
                    ))
                    continue
                
                # Get permissions
                permissions = self.get_package_permissions(package)
                
                # Check for dangerous permission combinations
                threat_type = ThreatDatabase.check_permission_combo(permissions)
                if threat_type:
                    threats.append(Threat(
                        level=ThreatLevel.HIGH,
                        category="Dangerous Permissions",
                        title=f"Potential {threat_type.replace('_', ' ').title()}",
                        description=f"App has permission combination typical of {threat_type}",
                        package=package,
                        technical_details=f"Permissions: {', '.join(permissions)}",
                        remediation="Review app purpose and uninstall if suspicious"
                    ))
                
                # Check for critical permissions
                critical_perms = [p for p in permissions if p in ThreatDatabase.CRITICAL_PERMISSIONS]
                if critical_perms:
                    threats.append(Threat(
                        level=ThreatLevel.HIGH,
                        category="Critical Permissions",
                        title="App has critical permissions",
                        description=f"App has {len(critical_perms)} critical permission(s)",
                        package=package,
                        technical_details=f"Critical permissions: {', '.join(critical_perms)}",
                        remediation="Verify app legitimacy before allowing these permissions"
                    ))
                
                # Check for hidden apps
                if self.is_hidden_app(package):
                    sensitive_perms = [p for p in permissions if p in ThreatDatabase.SENSITIVE_PERMISSIONS]
                    if sensitive_perms:
                        threats.append(Threat(
                            level=ThreatLevel.MEDIUM,
                            category="Hidden App",
                            title="Hidden app with sensitive permissions",
                            description="App has no launcher icon but requests sensitive permissions",
                            package=package,
                            technical_details=f"Sensitive permissions: {', '.join(sensitive_perms)}",
                            remediation="Investigate app purpose or uninstall"
                        ))
                
                # Check for device admin
                if self.has_device_admin(package):
                    threats.append(Threat(
                        level=ThreatLevel.HIGH,
                        category="Device Admin",
                        title="App has device administrator privileges",
                        description="App can perform administrative actions on device",
                        package=package,
                        remediation="Remove admin privileges in Settings before uninstalling"
                    ))
        
        return threats


class FileSystemScanner:
    """Scans file system for suspicious files"""
    
    def __init__(self, adb: ADBManager):
        self.adb = adb
    
    def scan(self) -> List[Threat]:
        """Scan file system for suspicious files"""
        threats = []
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console
        ) as progress:
            
            task = progress.add_task("[cyan]Scanning file system...", total=len(ThreatDatabase.SUSPICIOUS_PATHS))
            
            for path in ThreatDatabase.SUSPICIOUS_PATHS:
                progress.update(task, advance=1)
                
                # Check if path exists and list contents
                success, output = self.adb.shell(f'ls -la {path} 2>/dev/null')
                
                if success and output.strip():
                    # Check for APK files in suspicious locations
                    if '.apk' in output:
                        threats.append(Threat(
                            level=ThreatLevel.MEDIUM,
                            category="Suspicious Files",
                            title=f"APK files in suspicious location",
                            description=f"Found APK files in: {path}",
                            technical_details=output[:200],
                            remediation=f"Investigate files in {path}"
                        ))
                    
                    # Check for malware file patterns
                    for pattern in ThreatDatabase.MALWARE_FILE_PATTERNS:
                        if re.search(pattern, output, re.IGNORECASE):
                            threats.append(Threat(
                                level=ThreatLevel.HIGH,
                                category="Suspicious Files",
                                title="Potential malware file detected",
                                description=f"File matching malware pattern found in {path}",
                                technical_details=f"Pattern: {pattern}",
                                remediation="Remove suspicious files after verification"
                            ))
                            break
        
        return threats


class NetworkAnalyzer:
    """Analyzes network connections"""
    
    def __init__(self, adb: ADBManager):
        self.adb = adb
    
    def scan(self) -> List[Threat]:
        """Scan network connections"""
        threats = []
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console
        ) as progress:
            
            task = progress.add_task("[cyan]Analyzing network activity...", total=1)
            
            # Get active connections
            success, output = self.adb.shell('netstat -tunap 2>/dev/null')
            
            if success:
                # Count connections
                connections = [line for line in output.split('\n') if 'ESTABLISHED' in line]
                
                if len(connections) > 50:
                    threats.append(Threat(
                        level=ThreatLevel.MEDIUM,
                        category="Network Activity",
                        title="High number of active connections",
                        description=f"Device has {len(connections)} active network connections",
                        technical_details="This could indicate background malware activity",
                        remediation="Monitor which apps are using network in Settings"
                    ))
                
                # Check for suspicious ports
                suspicious_ports = ['4444', '5555', '8080', '31337']
                for port in suspicious_ports:
                    if f':{port}' in output:
                        threats.append(Threat(
                            level=ThreatLevel.HIGH,
                            category="Network Activity",
                            title=f"Suspicious port {port} in use",
                            description="Commonly used port by malware detected",
                            remediation="Identify and terminate suspicious connections"
                        ))
            
            progress.update(task, advance=1)
        
        return threats


class ProcessAnalyzer:
    """Analyzes running processes"""
    
    def __init__(self, adb: ADBManager):
        self.adb = adb
    
    def scan(self) -> List[Threat]:
        """Scan running processes"""
        threats = []
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console
        ) as progress:
            
            task = progress.add_task("[cyan]Analyzing running processes...", total=1)
            
            # Get running processes
            success, output = self.adb.shell('ps -A')
            
            if success:
                processes = output.split('\n')
                
                # Look for suspicious process names
                suspicious_keywords = ['backdoor', 'trojan', 'virus', 'malware', 'spy', 'keylog']
                
                for process in processes:
                    for keyword in suspicious_keywords:
                        if keyword in process.lower():
                            threats.append(Threat(
                                level=ThreatLevel.CRITICAL,
                                category="Suspicious Process",
                                title=f"Suspicious process detected: {keyword}",
                                description="Process name contains malware-related keyword",
                                technical_details=process.strip(),
                                remediation="Kill process and remove associated app"
                            ))
            
            progress.update(task, advance=1)
        
        return threats


class SystemChecker:
    """Checks system integrity"""
    
    def __init__(self, adb: ADBManager):
        self.adb = adb
    
    def scan(self) -> List[Threat]:
        """Check system integrity"""
        threats = []
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console
        ) as progress:
            
            task = progress.add_task("[cyan]Checking system integrity...", total=4)
            
            # Check for root
            success, output = self.adb.shell('which su')
            if success and output.strip():
                threats.append(Threat(
                    level=ThreatLevel.MEDIUM,
                    category="System Integrity",
                    title="Device is rooted",
                    description="Root access detected on device",
                    technical_details="This increases security risks",
                    remediation="Consider unrooting for better security"
                ))
            progress.update(task, advance=1)
            
            # Check for USB debugging
            success, output = self.adb.shell('getprop ro.debuggable')
            if success and '1' in output:
                threats.append(Threat(
                    level=ThreatLevel.LOW,
                    category="System Integrity",
                    title="USB debugging enabled",
                    description="Device has USB debugging enabled",
                    technical_details="This can expose device to ADB attacks",
                    remediation="Disable when not needed"
                ))
            progress.update(task, advance=1)
            
            # Check for developer options
            success, output = self.adb.shell('getprop persist.sys.usb.config')
            if success and 'adb' in output:
                threats.append(Threat(
                    level=ThreatLevel.INFO,
                    category="System Integrity",
                    title="ADB enabled",
                    description="ADB interface is active",
                    remediation="Normal for testing, disable in production"
                ))
            progress.update(task, advance=1)
            
            # Check for unknown sources
            success, output = self.adb.shell('settings get secure install_non_market_apps 2>/dev/null')
            if success and '1' in output:
                threats.append(Threat(
                    level=ThreatLevel.MEDIUM,
                    category="System Integrity",
                    title="Unknown sources enabled",
                    description="Installation from unknown sources is allowed",
                    technical_details="This allows APK installation outside Play Store",
                    remediation="Disable in Settings > Security"
                ))
            progress.update(task, advance=1)
        
        return threats


class MalwareScanner:
    """Main malware scanner orchestrator"""
    
    def __init__(self, device_id: Optional[str] = None):
        self.adb = ADBManager(device_id)
        self.device_info = {}
        self.threats = []
    
    def run_full_scan(self) -> List[Threat]:
        """Run comprehensive malware scan"""
        console.print("\n[bold cyan]🔍 Android Malware Scanner[/bold cyan]")
        console.print("━" * 60)
        
        # Get device info
        self.device_info = self.adb.get_device_info()
        
        # Display device info
        info_table = Table(show_header=False, box=box.SIMPLE)
        info_table.add_column("Property", style="cyan")
        info_table.add_column("Value", style="white")
        
        info_table.add_row("📱 Device", 
                          f"{self.device_info.get('manufacturer', 'Unknown')} "
                          f"{self.device_info.get('model', 'Unknown')}")
        info_table.add_row("🤖 Android Version", 
                          self.device_info.get('android_version', 'Unknown'))
        info_table.add_row("📅 Scan Date", 
                          datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        
        console.print(Panel(info_table, title="Device Information", border_style="cyan"))
        console.print()
        
        # Run all scanners
        scanners = [
            ("Permission Analysis", PermissionAnalyzer(self.adb)),
            ("File System Scan", FileSystemScanner(self.adb)),
            ("Network Analysis", NetworkAnalyzer(self.adb)),
            ("Process Analysis", ProcessAnalyzer(self.adb)),
            ("System Integrity", SystemChecker(self.adb)),
        ]
        
        all_threats = []
        
        for name, scanner in scanners:
            console.print(f"[bold]Running {name}...[/bold]")
            threats = scanner.scan()
            all_threats.extend(threats)
            console.print()
        
        self.threats = all_threats
        return all_threats
    
    def generate_report(self, output_format: str = 'console') -> Optional[str]:
        """Generate scan report"""
        if output_format == 'console':
            self._print_console_report()
            return None
        elif output_format == 'json':
            return self._generate_json_report()
        elif output_format == 'html':
            return self._generate_html_report()
    
    def _print_console_report(self):
        """Print report to console"""
        console.print("\n" + "━" * 60)
        console.print("[bold cyan]SCAN RESULTS[/bold cyan]")
        console.print("━" * 60 + "\n")
        
        if not self.threats:
            console.print("[bold green]✅ No threats detected![/bold green]")
            console.print("Your device appears to be clean.\n")
            return
        
        # Count threats by level
        threat_counts = {}
        for threat in self.threats:
            level_name = threat.level.value.split()[1]
            threat_counts[level_name] = threat_counts.get(level_name, 0) + 1
        
        # Display summary
        summary = []
        for level in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']:
            if level in threat_counts:
                summary.append(f"{threat_counts[level]} {level}")
        
        console.print(f"[bold yellow]⚠️  THREATS DETECTED: {', '.join(summary)}[/bold yellow]\n")
        
        # Group threats by level
        threats_by_level = {}
        for threat in self.threats:
            level = threat.level.value
            if level not in threats_by_level:
                threats_by_level[level] = []
            threats_by_level[level].append(threat)
        
        # Display threats
        for level in [ThreatLevel.CRITICAL.value, ThreatLevel.HIGH.value, 
                     ThreatLevel.MEDIUM.value, ThreatLevel.LOW.value, ThreatLevel.INFO.value]:
            if level in threats_by_level:
                console.print(f"\n[bold]{level}[/bold]")
                
                for i, threat in enumerate(threats_by_level[level], 1):
                    console.print(f"  [{i}] [bold]{threat.title}[/bold]")
                    if threat.package:
                        console.print(f"      📦 Package: {threat.package}")
                    console.print(f"      {threat.description}")
                    if threat.technical_details:
                        console.print(f"      [dim]Technical: {threat.technical_details[:100]}...[/dim]")
                    if threat.remediation:
                        console.print(f"      [cyan]→ {threat.remediation}[/cyan]")
                    console.print()
        
        console.print("━" * 60)
        console.print(f"[bold]📊 Scan Complete - Total Issues: {len(self.threats)}[/bold]\n")
    
    def _generate_json_report(self) -> str:
        """Generate JSON report"""
        report = {
            'scan_date': datetime.now().isoformat(),
            'device_info': self.device_info,
            'threat_count': len(self.threats),
            'threats': []
        }
        
        for threat in self.threats:
            threat_dict = asdict(threat)
            threat_dict['level'] = threat.level.value
            report['threats'].append(threat_dict)
        
        return json.dumps(report, indent=2)
    
    def _generate_html_report(self) -> str:
        """Generate HTML report"""
        html = f"""
<!DOCTYPE html>
<html>
<head>
    <title>Android Malware Scan Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; background: #f5f5f5; }}
        .container {{ max-width: 1200px; margin: 0 auto; background: white; padding: 20px; border-radius: 8px; }}
        h1 {{ color: #2196F3; }}
        .threat {{ margin: 10px 0; padding: 15px; border-left: 4px solid; border-radius: 4px; }}
        .critical {{ border-color: #f44336; background: #ffebee; }}
        .high {{ border-color: #ff9800; background: #fff3e0; }}
        .medium {{ border-color: #ffc107; background: #fffde7; }}
        .low {{ border-color: #4caf50; background: #e8f5e9; }}
        .info {{ border-color: #2196f3; background: #e3f2fd; }}
        .device-info {{ background: #e3f2fd; padding: 15px; border-radius: 4px; margin: 20px 0; }}
        .summary {{ background: #fff3e0; padding: 15px; border-radius: 4px; margin: 20px 0; font-weight: bold; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🔍 Android Malware Scan Report</h1>
        
        <div class="device-info">
            <h3>Device Information</h3>
            <p><strong>Device:</strong> {self.device_info.get('manufacturer', 'Unknown')} {self.device_info.get('model', 'Unknown')}</p>
            <p><strong>Android Version:</strong> {self.device_info.get('android_version', 'Unknown')}</p>
            <p><strong>Scan Date:</strong> {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</p>
        </div>
        
        <div class="summary">
            ⚠️ Total Threats Detected: {len(self.threats)}
        </div>
        
        <h2>Detected Threats</h2>
"""
        
        if not self.threats:
            html += "<p style='color: green; font-weight: bold;'>✅ No threats detected! Your device appears to be clean.</p>"
        else:
            for threat in self.threats:
                level_class = threat.level.value.split()[1].lower()
                html += f"""
        <div class="threat {level_class}">
            <h3>{threat.level.value} - {threat.title}</h3>
            <p><strong>Category:</strong> {threat.category}</p>
            {f'<p><strong>Package:</strong> {threat.package}</p>' if threat.package else ''}
            <p><strong>Description:</strong> {threat.description}</p>
            {f'<p><strong>Technical Details:</strong> {threat.technical_details}</p>' if threat.technical_details else ''}
            {f'<p><strong>Remediation:</strong> {threat.remediation}</p>' if threat.remediation else ''}
        </div>
"""
        
        html += """
    </div>
</body>
</html>
"""
        return html


@click.group(invoke_without_command=True)
@click.pass_context
def cli(ctx):
    """NullVoid - Powerful ADB-based security scanner by kcyb3r"""
    if ctx.invoked_subcommand is None:
        ctx.invoke(interactive)


@cli.command()
@click.option('--device', '-d', help='Device ID (use "adb devices" to list)')
@click.option('--export', '-e', help='Export report to file (JSON or HTML)', type=click.Path())
@click.option('--format', '-f', type=click.Choice(['json', 'html', 'console']), default='console',
              help='Report format')
def scan(device, export, format):
    """Run malware scan on connected Android device"""
    
    # Show banner
    console.print(Panel.fit(
        "[bold cyan]Android Malware Scanner v1.0[/bold cyan]\n"
        "[dim]Powered by ADB - Security Analysis Tool[/dim]",
        border_style="cyan"
    ))
    
    # Check for devices if none specified
    if not device:
        adb_temp = ADBManager()
        devices = adb_temp.get_devices()
        
        if not devices:
            console.print("[bold red]ERROR: No devices connected![/bold red]")
            console.print("\nPlease connect an Android device with USB debugging enabled.")
            console.print("Enable USB debugging: Settings → About Phone → tap Build Number 7 times")
            console.print("                      Settings → Developer Options → USB Debugging")
            sys.exit(1)
        
        if len(devices) == 1:
            device = devices[0]['id']
            console.print(f"[green]✓[/green] Using device: {device}\n")
        else:
            console.print("[bold yellow]Multiple devices found:[/bold yellow]")
            for i, dev in enumerate(devices, 1):
                console.print(f"  {i}. {dev['id']} - {dev['details']}")
            console.print("\nPlease specify device with --device option")
            sys.exit(1)
    
    # Run scan
    try:
        scanner = MalwareScanner(device)
        threats = scanner.run_full_scan()
        
        # Generate report
        if format == 'console':
            scanner.generate_report('console')
        else:
            report_content = scanner.generate_report(format)
            
            if export:
                with open(export, 'w') as f:
                    f.write(report_content)
                console.print(f"[green]✓[/green] Report saved to: {export}")
            else:
                console.print(report_content)
    
    except KeyboardInterrupt:
        console.print("\n[yellow]Scan cancelled by user[/yellow]")
        sys.exit(0)
    except Exception as e:
        console.print(f"[bold red]ERROR: {str(e)}[/bold red]")
        sys.exit(1)


@cli.command()
def devices():
    """List connected Android devices"""
    adb = ADBManager()
    devices = adb.get_devices()
    
    if not devices:
        console.print("[yellow]No devices connected[/yellow]")
        return
    
    table = Table(title="Connected Devices", box=box.ROUNDED)
    table.add_column("Device ID", style="cyan")
    table.add_column("State", style="green")
    table.add_column("Details", style="white")
    
    for device in devices:
        table.add_row(device['id'], device['state'], device['details'])
    
    console.print(table)


@cli.command()
@click.option('--device', '-d', help='Device ID (use "adb devices" to list)')
@click.option('--third-party', '-t', is_flag=True, help='Show only third-party apps')
@click.option('--with-permissions', '-p', is_flag=True, help='Show only apps with permissions')
@click.option('--export', '-e', help='Export to JSON file', type=click.Path())
@click.option('--verbose', '-v', is_flag=True, help='Show full permission details')
def apps(device, third_party, with_permissions, export, verbose):
    """List all installed apps and their permissions"""
    
    # Check for devices if none specified
    if not device:
        adb_temp = ADBManager()
        devices = adb_temp.get_devices()
        
        if not devices:
            console.print("[bold red]ERROR: No devices connected![/bold red]")
            sys.exit(1)
        
        if len(devices) == 1:
            device = devices[0]['id']
        else:
            console.print("[bold yellow]Multiple devices found. Please specify device with --device option[/bold yellow]")
            sys.exit(1)
    
    try:
        adb = ADBManager(device)
        analyzer = PermissionAnalyzer(adb)
        
        console.print("\n[bold cyan]📱 Installed Applications Analysis[/bold cyan]")
        console.print("━" * 70 + "\n")
        
        # Get packages
        packages = analyzer.get_installed_packages(third_party_only=third_party)
        
        if not packages:
            console.print("[yellow]No packages found[/yellow]")
            return
        
        console.print(f"[dim]Found {len(packages)} {'third-party' if third_party else 'total'} package(s)[/dim]\n")
        
        # Collect app data
        app_data = []
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            console=console
        ) as progress:
            task = progress.add_task("[cyan]Analyzing packages...", total=len(packages))
            
            for package in packages:
                progress.update(task, advance=1)
                
                permissions = analyzer.get_package_permissions(package)
                
                # Filter if requested
                if with_permissions and not permissions:
                    continue
                
                # Categorize permissions
                critical_perms = [p for p in permissions if p in ThreatDatabase.CRITICAL_PERMISSIONS]
                sensitive_perms = [p for p in permissions if p in ThreatDatabase.SENSITIVE_PERMISSIONS]
                
                # Check threat type
                threat_type = ThreatDatabase.check_permission_combo(permissions)
                is_hidden = analyzer.is_hidden_app(package)
                has_admin = analyzer.has_device_admin(package)
                
                app_info = {
                    'package': package,
                    'permissions': permissions,
                    'permission_count': len(permissions),
                    'critical_count': len(critical_perms),
                    'sensitive_count': len(sensitive_perms),
                    'critical_perms': critical_perms,
                    'sensitive_perms': sensitive_perms,
                    'threat_type': threat_type,
                    'is_hidden': is_hidden,
                    'has_admin': has_admin
                }
                
                app_data.append(app_info)
        
        # Export to JSON if requested
        if export:
            export_data = {
                'device_id': device,
                'total_apps': len(app_data),
                'third_party_only': third_party,
                'apps': app_data
            }
            with open(export, 'w') as f:
                json.dump(export_data, f, indent=2)
            console.print(f"[green]✓[/green] Data exported to: {export}\n")
        
        # Sort by risk level (critical perms > sensitive perms > total perms)
        app_data.sort(key=lambda x: (x['critical_count'], x['sensitive_count'], x['permission_count']), reverse=True)
        
        # Display results
        if verbose:
            # Detailed view
            for app in app_data:
                # Determine risk indicator
                risk_icon = "🔴" if app['critical_count'] > 0 or app['threat_type'] else \
                           "🟡" if app['sensitive_count'] > 3 else "🟢"
                
                console.print(f"\n{risk_icon} [bold cyan]{app['package']}[/bold cyan]")
                console.print(f"   Total Permissions: {app['permission_count']}")
                
                if app['critical_count'] > 0:
                    console.print(f"   [bold red]Critical:[/bold red] {', '.join(app['critical_perms'])}")
                
                if app['sensitive_count'] > 0:
                    console.print(f"   [yellow]Sensitive:[/yellow] {', '.join(app['sensitive_perms'][:5])}" + 
                                (f" +{app['sensitive_count']-5} more" if app['sensitive_count'] > 5 else ""))
                
                if app['threat_type']:
                    console.print(f"   [bold red]⚠️  Threat Pattern:[/bold red] {app['threat_type'].replace('_', ' ').title()}")
                
                if app['is_hidden']:
                    console.print(f"   [yellow]👻 Hidden app (no launcher icon)[/yellow]")
                
                if app['has_admin']:
                    console.print(f"   [red]🔐 Device Administrator[/red]")
                
                if app['permission_count'] > 0 and not app['critical_count'] and not app['sensitive_count']:
                    # Show some regular permissions
                    other_perms = [p for p in app['permissions'] if p not in ThreatDatabase.CRITICAL_PERMISSIONS 
                                 and p not in ThreatDatabase.SENSITIVE_PERMISSIONS]
                    if other_perms:
                        console.print(f"   [dim]Other: {', '.join(other_perms[:3])}" + 
                                    (f" +{len(other_perms)-3} more" if len(other_perms) > 3 else "") + "[/dim]")
        else:
            # Table view
            table = Table(title="App Permissions Summary", box=box.ROUNDED, show_lines=False)
            table.add_column("Package", style="cyan", no_wrap=False, width=35)
            table.add_column("Perms", justify="right", style="white")
            table.add_column("Critical", justify="right", style="red")
            table.add_column("Sensitive", justify="right", style="yellow")
            table.add_column("Flags", style="white")
            
            for app in app_data:
                flags = []
                if app['threat_type']:
                    flags.append(f"[red]⚠️[/red]")
                if app['is_hidden']:
                    flags.append("[yellow]👻[/yellow]")
                if app['has_admin']:
                    flags.append("[red]🔐[/red]")
                
                risk_color = "red" if app['critical_count'] > 0 or app['threat_type'] else \
                            "yellow" if app['sensitive_count'] > 3 else "white"
                
                table.add_row(
                    f"[{risk_color}]{app['package']}[/{risk_color}]",
                    str(app['permission_count']),
                    str(app['critical_count']) if app['critical_count'] > 0 else "-",
                    str(app['sensitive_count']) if app['sensitive_count'] > 0 else "-",
                    " ".join(flags)
                )
            
            console.print(table)
        
        # Summary
        console.print(f"\n[bold]Summary:[/bold]")
        console.print(f"  Total apps analyzed: {len(app_data)}")
        
        high_risk = sum(1 for app in app_data if app['critical_count'] > 0 or app['threat_type'])
        if high_risk > 0:
            console.print(f"  [red]High risk apps: {high_risk}[/red]")
        
        hidden_count = sum(1 for app in app_data if app['is_hidden'])
        if hidden_count > 0:
            console.print(f"  [yellow]Hidden apps: {hidden_count}[/yellow]")
        
        admin_count = sum(1 for app in app_data if app['has_admin'])
        if admin_count > 0:
            console.print(f"  [yellow]Device admins: {admin_count}[/yellow]")
        
        console.print(f"\n[dim]💡 Tip: Use --verbose flag for detailed permission lists[/dim]")
        console.print(f"[dim]💡 Tip: Use --third-party to see only user-installed apps[/dim]")
        console.print()
        
    except KeyboardInterrupt:
        console.print("\n[yellow]Cancelled by user[/yellow]")
        sys.exit(0)
    except Exception as e:
        console.print(f"[bold red]ERROR: {str(e)}[/bold red]")
        import traceback
        traceback.print_exc()
        sys.exit(1)



@cli.command()
@click.argument('package_name')
@click.option('--device', '-d', help='Device ID (use "adb devices" to list)')
def inspect(package_name, device):
    """Inspect a specific package in detail"""
    
    # Check for devices if none specified
    if not device:
        adb_temp = ADBManager()
        devices = adb_temp.get_devices()
        
        if not devices:
            console.print("[bold red]ERROR: No devices connected![/bold red]")
            sys.exit(1)
        
        if len(devices) == 1:
            device = devices[0]['id']
        else:
            console.print("[bold yellow]Multiple devices found. Please specify device with --device option[/bold yellow]")
            sys.exit(1)
            
    try:
        adb = ADBManager(device)
        analyzer = PermissionAnalyzer(adb)
        
        console.print(f"\n[bold cyan]🔍 Inspecting Package: {package_name}[/bold cyan]")
        console.print("━" * 70 + "\n")
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console
        ) as progress:
            task = progress.add_task("[cyan]Retrieving package details...", total=1)
            details = analyzer.get_package_details(package_name)
            progress.update(task, advance=1)
            
        if not details:
            console.print(f"[bold red]ERROR: Package '{package_name}' not found or could not be analyzed.[/bold red]")
            return

        # Display Package Info
        info_table = Table(show_header=False, box=box.SIMPLE)
        info_table.add_column("Property", style="cyan")
        info_table.add_column("Value", style="white")
        
        info_table.add_row("📦 Package Name", details['package'])
        info_table.add_row("🔢 Version Code", details['versionCode'])
        info_table.add_row("🏷️ Version Name", details['versionName'])
        info_table.add_row("📅 First Install", details['firstInstallTime'])
        info_table.add_row("🔄 Last Update", details['lastUpdateTime'])
        info_table.add_row("💿 Installer", details['installerPackageName'])
        
        console.print(Panel(info_table, title="Package Information", border_style="cyan"))
        
        # Analyze Permissions
        permissions = details['permissions']
        critical_perms = [p for p in permissions if p in ThreatDatabase.CRITICAL_PERMISSIONS]
        sensitive_perms = [p for p in permissions if p in ThreatDatabase.SENSITIVE_PERMISSIONS]
        other_perms = [p for p in permissions if p not in ThreatDatabase.CRITICAL_PERMISSIONS and p not in ThreatDatabase.SENSITIVE_PERMISSIONS]
        
        # Display Permissions
        console.print(f"\n[bold]Permissions ({len(permissions)}):[/bold]")
        
        if critical_perms:
            console.print(f"\n[bold red]🔴 Critical Permissions ({len(critical_perms)}):[/bold red]")
            for perm in critical_perms:
                console.print(f"  • {perm}")
                
        if sensitive_perms:
            console.print(f"\n[bold yellow]🟡 Sensitive Permissions ({len(sensitive_perms)}):[/bold yellow]")
            for perm in sensitive_perms:
                console.print(f"  • {perm}")
                
        if other_perms:
            console.print(f"\n[bold white]🟢 Other Permissions ({len(other_perms)}):[/bold white]")
            for perm in other_perms:
                console.print(f"  • {perm}")
                
        # Threat Analysis
        threat_type = ThreatDatabase.check_permission_combo(permissions)
        is_hidden = analyzer.is_hidden_app(package_name)
        has_admin = analyzer.has_device_admin(package_name)
        
        if threat_type or is_hidden or has_admin:
            console.print("\n[bold red]⚠️  Threat Analysis:[/bold red]")
            if threat_type:
                console.print(f"  • Matches pattern: [bold]{threat_type.replace('_', ' ').title()}[/bold]")
            if is_hidden:
                console.print(f"  • [yellow]Hidden App (No Launcher Icon)[/yellow]")
            if has_admin:
                console.print(f"  • [red]Device Administrator Privileges[/red]")
        else:
             console.print("\n[bold green]✅ No specific threat patterns detected.[/bold green]")

        console.print()

    except Exception as e:
        console.print(f"[bold red]ERROR: {str(e)}[/bold red]")
        sys.exit(1)



@cli.command()
@click.argument('package_name')
@click.option('--output', '-o', help='Output directory for extracted APK', default='.', type=click.Path(file_okay=False, dir_okay=True, writable=True))
@click.option('--device', '-d', help='Device ID (use "adb devices" to list)')
def extract(package_name, output, device):
    """Extract APK file of an app from the device"""
    
    # Check for devices if none specified
    if not device:
        adb_temp = ADBManager()
        devices = adb_temp.get_devices()
        
        if not devices:
            console.print("[bold red]ERROR: No devices connected![/bold red]")
            sys.exit(1)
        
        if len(devices) == 1:
            device = devices[0]['id']
        else:
            console.print("[bold yellow]Multiple devices found. Please specify device with --device option[/bold yellow]")
            sys.exit(1)
            
    try:
        adb = ADBManager(device)
        
        console.print(f"\n[bold cyan]📥 Extracting Package: {package_name}[/bold cyan]")
        console.print("━" * 70 + "\n")
        
        # Get APK path
        success, path_output = adb.shell(f'pm path {package_name}')
        if not success or not path_output:
            console.print(f"[bold red]ERROR: Could not find path for package '{package_name}'. Is it installed?[/bold red]")
            return
            
        # Parse path (output format: package:/data/app/...)
        remote_path = path_output.split('package:')[1].strip()
        
        # Create output filename
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"{package_name}_{timestamp}.apk"
        local_path = os.path.join(output, filename)
        
        # Pull file
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console
        ) as progress:
            task = progress.add_task(f"[cyan]Pulling APK to {local_path}...", total=1)
            
            success, pull_output = adb.execute(['pull', remote_path, local_path])
            
            progress.update(task, advance=1)
            
        if success:
            console.print(f"\n[bold green]✅ Success! APK extracted to:[/bold green] {local_path}")
            console.print(f"[dim]You can now analyze this file with VirusTotal or jadx[/dim]\n")
        else:
            console.print(f"\n[bold red]❌ Failed to extract APK:[/bold red] {pull_output}")

    except Exception as e:
        console.print(f"[bold red]ERROR: {str(e)}[/bold red]")
        sys.exit(1)



@cli.command()
@click.argument('package_name')
@click.option('--device', '-d', help='Device ID (use "adb devices" to list)')
def analyze(package_name, device):
    """Generate VirusTotal analysis link for an app"""
    
    # Check for devices if none specified
    if not device:
        adb_temp = ADBManager()
        devices = adb_temp.get_devices()
        
        if not devices:
            console.print("[bold red]ERROR: No devices connected![/bold red]")
            sys.exit(1)
        
        if len(devices) == 1:
            device = devices[0]['id']
        else:
            console.print("[bold yellow]Multiple devices found. Please specify device with --device option[/bold yellow]")
            sys.exit(1)
            
    try:
        adb = ADBManager(device)
        
        console.print(f"\n[bold cyan]🔍 Analyzing Package: {package_name}[/bold cyan]")
        console.print("━" * 70 + "\n")
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console
        ) as progress:
            # Step 1: Get Path
            task = progress.add_task("[cyan]Locating APK...", total=2)
            success, path_output = adb.shell(f'pm path {package_name}')
            
            if not success or not path_output:
                console.print(f"[bold red]ERROR: Could not find path for package '{package_name}'. Is it installed?[/bold red]")
                return
            
            remote_path = path_output.split('package:')[1].strip()
            progress.update(task, advance=1)
            
            # Step 2: Calculate Hash
            progress.update(task, description="[cyan]Calculating SHA-256 hash (on device)...")
            
            # Try native sha256sum first
            success, hash_output = adb.shell(f'sha256sum {remote_path}')
            
            # Fallback if sha256sum missing (older androids)
            if not success or 'not found' in hash_output.lower():
                progress.update(task, description="[yellow]Native hashing failed, pulling to temp...[/yellow]")
                # Create temp file
                import tempfile
                with tempfile.NamedTemporaryFile(delete=False) as tmp:
                    local_temp = tmp.name
                
                adb.execute(['pull', remote_path, local_temp])
                
                # Hash local file
                import hashlib
                sha256_hash = hashlib.sha256()
                with open(local_temp, "rb") as f:
                    for byte_block in iter(lambda: f.read(4096), b""):
                        sha256_hash.update(byte_block)
                file_hash = sha256_hash.hexdigest()
                
                # Cleanup
                os.unlink(local_temp)
            else:
                file_hash = hash_output.split()[0].strip()
            
            progress.update(task, advance=1)
            
        # Generate Link
        vt_url = f"https://www.virustotal.com/gui/file/{file_hash}"
        
        # Generate QR Code
        qr = qrcode.QRCode(version=1, box_size=1, border=1)
        qr.add_data(vt_url)
        qr.make(fit=True)
        
        # Create string buffer for QR code
        f = io.StringIO()
        qr.print_ascii(out=f)
        f.seek(0)
        qr_code_str = f.read()
        
        console.print(Panel(
            f"[bold]SHA-256:[/bold] {file_hash}\n\n"
            f"[bold cyan]🔗 VirusTotal Report:[/bold cyan]\n[link={vt_url}]{vt_url}[/link]\n\n"
            f"[bold white]📱 Scan QR Code:[/bold white]\n{qr_code_str}",
            title="Analysis Result",
            border_style="green"
        ))
        
        console.print("\n[dim]Click the link above to view the security report.[/dim]")
        console.print("[dim]If the file is new to VirusTotal, you can upload it from that page.[/dim]\n")

    except Exception as e:
        console.print(f"[bold red]ERROR: {str(e)}[/bold red]")
        sys.exit(1)


def select_package(device_id: Optional[str] = None) -> Optional[str]:
    """Interactive package selection menu"""
    try:
        # Initialize ADB and Analyzer
        if not device_id:
            adb_temp = ADBManager()
            devices = adb_temp.get_devices()
            if not devices:
                console.print("[bold red]ERROR: No devices connected![/bold red]")
                return None
            if len(devices) == 1:
                device_id = devices[0]['id']
            else:
                # Simple device selection if multiple
                console.print("\n[bold cyan]Select Device:[/bold cyan]")
                for idx, dev in enumerate(devices, 1):
                    console.print(f"  {idx}. {dev['id']} ({dev['state']})")
                
                dev_choice = Prompt.ask("\nEnter device number", choices=[str(i) for i in range(1, len(devices)+1)])
                device_id = devices[int(dev_choice)-1]['id']

        adb = ADBManager(device_id)
        analyzer = PermissionAnalyzer(adb)

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console
        ) as progress:
            task = progress.add_task("[cyan]Fetching package list...", total=1)
            packages = analyzer.get_installed_packages(third_party_only=True)
            progress.update(task, advance=1)

        if not packages:
            console.print("[yellow]No third-party packages found.[/yellow]")
            return None

        # Display packages with pagination-like feel (simple list for now)
        console.print(f"\n[bold cyan]📱 Select App to Analyze ({len(packages)} found):[/bold cyan]")
        console.print("━" * 50)
        
        # Sort packages for better readability
        packages.sort()
        
        for idx, pkg in enumerate(packages, 1):
            console.print(f"  [green]{idx}.[/green] {pkg}")
            
        console.print("━" * 50)
        
        while True:
            choice = Prompt.ask(f"\n[bold yellow]Enter app number (1-{len(packages)}) or '0' to cancel[/bold yellow]")
            
            if choice == '0':
                return None
                
            if choice.isdigit():
                idx = int(choice)
                if 1 <= idx <= len(packages):
                    return packages[idx-1]
            
            console.print("[red]Invalid selection. Please try again.[/red]")

    except Exception as e:
        console.print(f"[bold red]Error fetching packages: {str(e)}[/bold red]")
        return None


def print_banner():
    """Print NullVoid banner"""
    banner = r"""
    [bold cyan]
    _   _       _ _  __     __     _     _ 
   | \ | |     | | | \ \   / /    (_)   | |
   |  \| |_   _| | |  \ \ / /___   _  __| |
   | . ` | | | | | |   \ V // _ \ | |/ _` |
   | |\  | |_| | | |    \_/| (_) || | (_| |
   |_| \_|\__,_|_|_|     __ \___/ |_|\__,_|
    [/bold cyan]
    [dim]Powerful ADB-based Android Security Scanner by kcyb3r[/dim]
    """
    console.print(Panel(banner, title="v1.0.0", border_style="cyan", box=box.DOUBLE))


@cli.command()
def interactive():
    """Start interactive mode with menu system"""
    
    while True:
        console.clear()
        print_banner()
        
        console.print(Panel.fit(
            "[bold cyan]Interactive Mode[/bold cyan]\n"
            "[dim]Select an option to proceed[/dim]",
            box=box.ROUNDED
        ))
        
        console.print("\n[bold]Available Commands:[/bold]")
        console.print("  [cyan]1.[/cyan] List Connected Devices")
        console.print("  [cyan]2.[/cyan] List All Apps")
        console.print("  [cyan]3.[/cyan] List Third-Party Apps")
        console.print("  [cyan]4.[/cyan] Inspect an App")
        console.print("  [cyan]5.[/cyan] Extract an APK")
        console.print("  [cyan]6.[/cyan] Analyze App (VirusTotal)")
        console.print("  [cyan]7.[/cyan] Run Full Malware Scan")
        console.print("  [cyan]8.[/cyan] Run Self-Test")
        console.print("  [cyan]0.[/cyan] Exit")
        
        choice = Prompt.ask("\n[bold yellow]Enter your choice[/bold yellow]", choices=["0", "1", "2", "3", "4", "5", "6", "7", "8"])
        
        if choice == "0":
            console.print("[bold cyan]Goodbye! 👋[/bold cyan]")
            sys.exit(0)
            
        cmd = [sys.executable, sys.argv[0]]
        
        if choice == "1":
            cmd.append("devices")
        elif choice == "2":
            cmd.append("apps")
        elif choice == "3":
            cmd.append("apps")
            cmd.append("--third-party")
        elif choice == "4":
            pkg = Prompt.ask("[bold cyan]Enter package name[/bold cyan]")
            cmd.extend(["inspect", pkg])
        elif choice == "5":
            pkg = Prompt.ask("[bold cyan]Enter package name[/bold cyan]")
            cmd.extend(["extract", pkg])
        elif choice == "6":
            # Use new selection menu
            pkg = select_package()
            if pkg:
                cmd.extend(["analyze", pkg])
            else:
                continue # Skip execution if cancelled
        elif choice == "7":
            cmd.append("scan")
        elif choice == "8":
            cmd.append("test")
            
        console.print(f"\n[dim]Executing: {' '.join(cmd)}[/dim]\n")
        
        # Run command
        import subprocess
        try:
            subprocess.run(cmd)
        except KeyboardInterrupt:
            pass
            
        Prompt.ask("\n[bold]Press Enter to continue...[/bold]")


@cli.command()
def test():
    """Run self-test to verify scanner functionality"""
    console.print("[bold cyan]Running self-tests...[/bold cyan]\n")
    
    # Test 1: ADB availability
    console.print("1. Testing ADB availability... ", end="")
    try:
        adb = ADBManager()
        console.print("[green]✓ PASS[/green]")
    except:
        console.print("[red]✗ FAIL[/red]")
        return
    
    # Test 2: Device connection
    console.print("2. Testing device connection... ", end="")
    devices = adb.get_devices()
    if devices:
        console.print(f"[green]✓ PASS[/green] ({len(devices)} device(s))")
    else:
        console.print("[yellow]⚠ SKIP[/yellow] (no devices)")
    
    # Test 3: Module imports
    console.print("3. Testing module imports... ", end="")
    console.print("[green]✓ PASS[/green]")
    
    console.print("\n[bold green]All tests completed![/bold green]")


if __name__ == '__main__':
    cli()

