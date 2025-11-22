# 🔐 System Health & Security Suite

A comprehensive desktop application suite for Windows 11 that provides advanced system diagnostics, security scanning, and file protection capabilities.

## 📋 Table of Contents

- [Features](#features)
- [Components](#components)
- [Installation](#installation)
- [Usage](#usage)
- [System Requirements](#system-requirements)
- [Screenshots](#screenshots)
- [Architecture](#architecture)
- [Security](#security)
- [Contributing](#contributing)
- [License](#license)

## ✨ Features

### System Diagnostics Tool
- 🔧 **Driver Status Monitoring** - Detect missing or problematic drivers
- ⚙️ **Process Security Analysis** - Scan for suspicious processes and malware indicators
- 🚀 **Startup Program Scanner** - Identify suspicious auto-start programs
- 🌐 **Network Connection Monitor** - Detect suspicious ports and connections
- 📁 **File Integrity Checker** - Verify system file integrity
- 🛡️ **System Integrity Validation** - Check Windows component store health
- 👁️ **Hidden File Scanner** - Find suspicious hidden files
- 📊 **Performance Analysis** - Monitor disk space and memory usage

### File Locker (Planned)
- 🔒 **Folder Protection** - Password-protected vault system
- 🔐 **AES-256-GCM Encryption** - Military-grade file encryption
- 🔑 **Argon2id Authentication** - Secure password hashing
- 📂 **Stub Folder System** - Visual lock indicators
- 🖥️ **System Tray Integration** - Quick access from background
- 💾 **Selective Encryption** - Choose which files to encrypt

## 🧩 Components

```
system-health-suite/
├── diagnostic_script.py       # Main diagnostic tool with GUI
├── main.py                    # File locker main application
├── crypto_manager.py          # Encryption/decryption handler
├── auth_manager.py            # Password authentication
├── vault_manager.py           # Vault operations
├── gui_cockpit.py            # File locker GUI
├── system_tray.py            # System tray agent
├── requirements.txt          # Python dependencies
├── .gitignore               # Git ignore rules
└── README.md                # This file
```

## 🚀 Installation

### Prerequisites

- **Python 3.8 or higher**
- **Windows 11** (primary support)
- **Administrator privileges** (recommended for full system scans)

### Step 1: Clone the Repository

```bash
git clone https://github.com/yourusername/system-health-suite.git
cd system-health-suite
```

### Step 2: Install Dependencies

For the **System Diagnostic Tool** (GUI version):
```bash
# No external dependencies required!
# Uses only Python standard library
```

For the **File Locker** (when ready to use):
```bash
pip install -r requirements.txt
```

### Step 3: Run the Application

**System Diagnostic Tool:**
```bash
python diagnostic_script.py
```

**File Locker:**
```bash
python main.py
```

For best results, run as Administrator:
- Right-click on Command Prompt → "Run as Administrator"
- Navigate to project directory
- Run the command

## 📖 Usage

### System Diagnostic Tool

1. **Launch the Application**
   ```bash
   python diagnostic_script.py
   ```

2. **Select Scan Options**
   - Check the scan types you want to run
   - Use "Select All" for comprehensive scan

3. **Start Scan**
   - Click "▶ Start Full Scan"
   - Monitor progress in real-time

4. **Review Results**
   - **Console Output**: Real-time scan progress
   - **Issues Found**: Color-coded severity list
   - **Recommendations**: Detailed fix instructions

5. **Take Action**
   - Double-click issues for detailed fixes
   - Save reports for documentation
   - Follow recommended actions

### File Locker

1. **Create a Vault**
   - Click "New Vault"
   - Select folder to protect
   - Set password
   - Choose encryption option

2. **Unlock a Vault**
   - Select locked vault
   - Click "Unlock"
   - Enter password

3. **Lock a Vault**
   - Select unlocked vault
   - Click "Lock"

4. **System Tray Access**
   - Access from tray icon
   - Quick lock/unlock
   - Lock all vaults

## 💻 System Requirements

### Minimum Requirements
- **OS**: Windows 11 (Windows 10 may work)
- **RAM**: 4GB
- **Disk Space**: 100MB
- **Python**: 3.8+

### Recommended Requirements
- **OS**: Windows 11 Pro/Enterprise
- **RAM**: 8GB or more
- **Disk Space**: 500MB (for reports and logs)
- **Python**: 3.10+
- **Administrator privileges**

### Supported Platforms
- ✅ Windows 11 (Primary)
- ✅ Windows 10 (Limited testing)
- ⚠️ Linux (Partial support - diagnostic tool only)
- ❌ macOS (Not tested)

## 📸 Screenshots

### System Diagnostic Tool
```
[Screenshot placeholder - Main window with scan options]
[Screenshot placeholder - Scan in progress]
[Screenshot placeholder - Issues found tab]
[Screenshot placeholder - Recommendations tab]
```

### File Locker
```
[Screenshot placeholder - Vault management]
[Screenshot placeholder - Password entry]
[Screenshot placeholder - System tray integration]
```

## 🏗️ Architecture

### Diagnostic Tool Architecture

```
┌─────────────────────────────────────────┐
│           DiagnosticGUI                  │
│  (User Interface Layer)                  │
│  - Controls & Options                    │
│  - Progress Display                      │
│  - Results Visualization                 │
└──────────────┬──────────────────────────┘
               │
               ▼
┌─────────────────────────────────────────┐
│      SystemDiagnostics                   │
│  (Core Engine Layer)                     │
│  - Driver Checks                         │
│  - Security Scans                        │
│  - Performance Analysis                  │
│  - Report Generation                     │
└──────────────┬──────────────────────────┘
               │
               ▼
┌─────────────────────────────────────────┐
│     System Commands & APIs               │
│  - PowerShell / WMI                      │
│  - Registry Access                       │
│  - File System Monitoring                │
└─────────────────────────────────────────┘
```

### File Locker Architecture

```
┌─────────────────────────────────────────┐
│           LockerGUI                      │
│  (User Interface)                        │
└──────────────┬──────────────────────────┘
               │
┌──────────────┴──────────────────────────┐
│                                          │
▼                                          ▼
┌─────────────────┐           ┌──────────────────┐
│  VaultManager   │           │   TrayAgent      │
│  - Create       │           │   - Quick Access │
│  - Lock/Unlock  │           │   - Monitoring   │
└────────┬────────┘           └──────────────────┘
         │
    ┌────┴─────┐
    ▼          ▼
┌─────────┐ ┌───────────┐
│ Crypto  │ │   Auth    │
│ Manager │ │  Manager  │
└─────────┘ └───────────┘
```

## 🔒 Security

### Cryptographic Standards

**File Locker:**
- **Encryption**: AES-256-GCM
- **Key Derivation**: PBKDF2-HMAC-SHA256 (100,000 iterations)
- **Password Hashing**: Argon2id (64MB memory, 3 iterations)
- **Salt Length**: 16 bytes (unique per vault)
- **Nonce**: 96 bits (unique per file)

### Security Best Practices

1. **Never commit sensitive data**
   - Credentials are in `.gitignore`
   - Vault data excluded from repository

2. **Regular updates**
   - Keep Python and dependencies updated
   - Monitor security advisories

3. **Administrator privileges**
   - Required for full system scans
   - File locker works with user privileges

4. **Strong passwords**
   - Minimum 12 characters recommended
   - Mix of uppercase, lowercase, numbers, symbols

### Known Limitations

- File locker encryption keys stored in memory during active session
- Diagnostic tool requires admin for full integrity checks
- No protection against physical access to encrypted files while unlocked

## 🤝 Contributing

Contributions are welcome! Please follow these guidelines:

### How to Contribute

1. **Fork the repository**
2. **Create a feature branch**
   ```bash
   git checkout -b feature/amazing-feature
   ```
3. **Make your changes**
4. **Commit with clear messages**
   ```bash
   git commit -m "Add: amazing feature description"
   ```
5. **Push to your fork**
   ```bash
   git push origin feature/amazing-feature
   ```
6. **Open a Pull Request**

### Code Style

- Follow PEP 8 guidelines
- Use type hints where appropriate
- Add docstrings to functions and classes
- Comment complex logic

### Testing

- Test on Windows 11 before submitting
- Ensure no new dependencies without discussion
- Verify admin and non-admin scenarios

## 📝 Changelog

### Version 1.0.0 (Current)
- ✅ Initial release
- ✅ System diagnostic tool with GUI
- ✅ Driver status checking
- ✅ Security scanning (processes, startup, network)
- ✅ Performance analysis
- ✅ Report generation
- 🔄 File locker (in development)

### Planned Features
- 📱 Mobile companion app
- 🌐 Web dashboard for reports
- 🔔 Email notifications for critical issues
- 📊 Historical trend analysis
- 🔄 Automatic driver updates
- 🛡️ Real-time protection mode

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## ⚠️ Disclaimer

This software is provided "as-is" for educational and diagnostic purposes. While it implements industry-standard security practices:

- Use at your own risk
- Always maintain backups of important data
- The tool identifies potential issues but cannot guarantee complete system security
- Not a replacement for professional antivirus software
- Not responsible for data loss or system damage

## 🙏 Acknowledgments

- Built with Python and Tkinter
- Cryptography by `cryptography` library
- Password hashing via `argon2-cffi`
- System tray integration with `pystray`

## 📧 Contact

- **Author**: techkojie
- **Project Link**: [https://github.com/yourusername/system-health-suite](https://github.com/techkojie/system-health-suite)
- **Issues**: [Report bugs and request features](https://github.com/techkojie/system-health-suite/issues)

## 🌟 Star History

If you find this project useful, please consider giving it a star! ⭐

---

**Made with ❤️ for Windows 11 users**

*Last updated: November 2025*