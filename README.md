# 🔍# NullVoid 🛡️

```
 _   _       _ _  __     __     _     _ 
| \ | |     | | | \ \   / /    (_)   | |
|  \| |_   _| | |  \ \ / /___   _  __| |
| . ` | | | | | |   \ V // _ \ | |/ _` |
| |\  | |_| | | |    | || (_) || | (_| |
|_| \_|\__,_|_|_|    \_/ \___/ |_|\__,_|
```

**Powerful ADB-based Android Security Scanner**  
**Author:** kcyb3r

NullVoid is a comprehensive CLI tool designed to scan Android devices for malware, analyze app permissions, and detect suspicious behavior using ADB (Android Debug Bridge). This security tool performs comprehensive analysis of your Android device to detect potential malware, suspicious apps, and security vulnerabilities.

## Features

### 🛡️ Comprehensive Security Scanning

1. **Permission Analysis**
   - Analyzes all installed apps and their permissions
   - Detects dangerous permission combinations (spyware, banking trojans, ransomware)
   - Identifies apps with critical permissions (DEVICE_ADMIN, ACCESSIBILITY_SERVICE)
   - Flags hidden apps with sensitive permissions
   - Detects apps with device administrator privileges

2. **File System Scanner**
   - Scans for suspicious files in common malware locations
   - Detects APK files in unusual directories
   - Matches known malware file patterns
   - Identifies potential payload files

3. **Network Activity Monitor**
   - Lists active network connections
   - Detects suspicious ports commonly used by malware
   - Monitors for unusual network activity
   - Identifies apps with excessive connections

4. **Process Analyzer**
   - Monitors all running processes
   - Detects suspicious process names
   - Identifies hidden background processes
   - Analyzes process behavior patterns

5. **System Integrity Checker**
   - Detects root access
   - Checks for unlocked bootloader
   - Verifies system security settings
   - Identifies debugging flags and developer options
   - Checks for "Unknown Sources" installation permission

### 🎨 Rich CLI Interface

- **Color-coded output** with severity levels (CRITICAL, HIGH, MEDIUM, LOW, INFO)
- **Real-time progress indicators** for long-running scans
- **Detailed threat descriptions** with remediation steps
- **Beautiful formatted reports** using Rich library

### 📊 Multiple Report Formats

- **Console**: Beautiful colored terminal output
- **JSON**: Machine-readable format for automation
- **HTML**: Detailed web-based report for sharing

## Prerequisites

### System Requirements

1. **Python 3.8+**
2. **ADB (Android Debug Bridge)**
   - Linux: `sudo apt install android-tools-adb`
   - macOS: `brew install android-platform-tools`
   - Windows: Download from [Android SDK Platform Tools](https://developer.android.com/tools/releases/platform-tools)

### Android Device Setup

1. **Enable Developer Options**:
   - Go to Settings → About Phone
   - Tap "Build Number" 7 times
   - You'll see "You are now a developer!"

2. **Enable USB Debugging**:
   - Go to Settings → Developer Options
   - Enable "USB Debugging"

3. **Connect Device**:
   - Connect via USB cable
   - Accept the "Allow USB debugging?" prompt on your device
   - Verify connection: `adb devices`

## Installation

1. **Clone or download this repository**:
   ```bash
   cd /path/to/scanner
   ```

2. **Install Python dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

3. **Verify ADB is working**:
   ```bash
   adb devices
   ```
   You should see your device listed.

## Usage

### Basic Scan

Run a complete malware scan on your connected device:

## 🚀 Installation

1.  **Clone the repository:**
    ```bash
    git clone https://github.com/kcyb3r/nullvoid.git
    cd nullvoid
    ```

2.  **Install dependencies:**
    ```bash
    pip install -r requirements.txt
    ```

3.  **Ensure ADB is installed:**
    -   **Linux:** `sudo apt install adb`
    -   **macOS:** `brew install android-platform-tools`
    -   **Windows:** Download SDK Platform Tools.

## 🎮 Usage

### Interactive Mode (Default)
Simply run the tool to start the interactive menu:
```bash
python3 nullvoid.py
```

### CLI Commands
You can also use direct commands for automation:

| Command | Description |
| :--- | :--- |
| `scan` | Run a full malware scan on the device |
| `analyze <pkg>` | Generate VirusTotal report & QR code |
| `inspect <pkg>` | View detailed app info & permissions |
| `extract <pkg>` | Pull APK file to local machine |
| `apps` | List all installed apps |
| `devices` | List connected Android devices |

**Examples:**
```bash
# Scan device and save report
python3 nullvoid.py scan --export report.html

# Analyze a specific app
python3 nullvoid.py analyze com.whatsapp

# List third-party apps
python3 nullvoid.py apps --third-party
```

## ⚠️ Disclaimer
This tool is for **educational and security research purposes only**. The author is not responsible for any misuse. Always obtain permission before scanning devices you do not own.

## 👨‍💻 Author
**kcyb3r**

---
*Made with ❤️ for the security community.*


  -e, --export PATH              Export report to file
  -f, --format [json|html|console]  Report format (default: console)
  --help                         Show help message
```

## Example Output

```
🔍 Android Malware Scanner v1.0
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

Device Information
┌────────────────────┬─────────────────────┐
│ 📱 Device          │ Samsung Galaxy S21  │
│ 🤖 Android Version │ 12                  │
│ 📅 Scan Date       │ 2025-11-27 18:30:00 │
└────────────────────┴─────────────────────┘

Running Permission Analysis...
[████████████████████████████████████████] 100%

Running File System Scan...
[████████████████████████████████████████] 100%

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
SCAN RESULTS
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

⚠️  THREATS DETECTED: 2 HIGH, 3 MEDIUM, 1 LOW

🟠 HIGH
  [1] Potential Spyware
      📦 Package: com.suspicious.app
      App has permission combination typical of spyware
      Technical: Permissions: CAMERA, MICROPHONE, LOCATION, RECORD_AUDIO
      → Review app purpose and uninstall if suspicious

📊 Scan Complete - Total Issues: 6
```

## Threat Detection

### Permission-Based Threats

The scanner detects dangerous permission combinations:

- **Spyware**: CAMERA + MICROPHONE + LOCATION + RECORD_AUDIO
- **SMS Fraud**: SEND_SMS + READ_SMS + RECEIVE_SMS + READ_CONTACTS
- **Banking Trojan**: READ_SMS + RECEIVE_SMS + CALL_PHONE + READ_CONTACTS
- **Ransomware**: DEVICE_ADMIN + WRITE_EXTERNAL_STORAGE + INTERNET
- **Data Theft**: READ_CONTACTS + READ_CALL_LOG + READ_SMS + INTERNET

### Known Malware Patterns

The scanner includes a database of:
- Malicious package name patterns
- Common malware file signatures
- Suspicious file paths
- Dangerous system modifications

## Troubleshooting

### "No devices connected"
- Ensure USB debugging is enabled on your device
- Try a different USB cable or port
- Run `adb kill-server` then `adb start-server`
- Check device authorization prompt

### "ADB not found"
- Install Android SDK Platform Tools
- Add ADB to your system PATH
- Verify with: `adb version`

### "Permission denied" errors
- Some scans require root access for complete analysis
- The scanner will work without root but with limited capabilities
- Consider rooting your device for advanced scanning (at your own risk)

### Slow scan performance
- First scan may take longer (building cache)
- Network scans depend on active connections
- Close unnecessary apps to improve scan speed

## Security Notes

- **Privacy**: This scanner runs locally and does not send any data to external servers
- **Safety**: The scanner only reads device information, it does not modify anything
- **Root**: Root access is NOT required, but some advanced features may need it
- **Permissions**: The scanner uses ADB permissions granted by USB debugging

## Advanced Usage

### Scan over Wi-Fi

1. Connect device to same network as computer
2. Enable ADB over network on device
3. Connect via ADB:
   ```bash
   adb tcpip 5555
   adb connect DEVICE_IP:5555
   python nullvoid.py scan
   ```

### Automate with Scripts

```bash
#!/bin/bash
# Daily security scan
python nullvoid.py scan --format json --export "scan_$(date +%Y%m%d).json"
```

### Parse JSON Reports

```python
import json

with open('report.json', 'r') as f:
    report = json.load(f)

critical_threats = [
    t for t in report['threats'] 
    if 'CRITICAL' in t['level']
]

print(f"Found {len(critical_threats)} critical threats")
```

## Contributing

Contributions are welcome! Areas for improvement:
- Additional malware signatures
- More detection heuristics
- Better performance optimization
- Support for more Android versions

## Disclaimer

This tool is for educational and security research purposes. The scanner provides indicators of potential threats but should not be considered a replacement for professional security software. Always verify findings and use caution when removing apps.

## License

MIT License - feel free to use and modify for your needs.

## Credits

Built with:
- [Rich](https://github.com/Textualize/rich) - Beautiful terminal formatting
- [Click](https://click.palletsprojects.com/) - CLI framework
- [ADB](https://developer.android.com/tools/adb) - Android Debug Bridge

---

**Made with ❤️ for Android Security**
