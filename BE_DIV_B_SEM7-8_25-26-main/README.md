# SecureGuard

A comprehensive desktop security application with URL phishing detection and executable monitoring.

## Quick Start

Run the application:
```
start_secureguard.bat
```

This will start:
- URL Detection Backend (Port 8000)
- Executable Monitor Backend (Port 5000)
- SecureGuard Desktop Application

## Features

- **URL Phishing Detection** - Real-time website threat analysis
- **Executable Monitoring** - AI-powered file threat assessment
- **Security Dashboard** - Comprehensive protection overview
- **Real-time Monitoring** - Continuous Downloads folder surveillance

## Requirements

- Windows OS
- Qt 6.9.3 with MinGW (DLLs included in release folder)
- Python 3.12+ with required packages

## Troubleshooting

If DLL errors occur, run:
```
copy_all_qt_dlls.bat
```

This will copy all required Qt libraries from your Qt installation.