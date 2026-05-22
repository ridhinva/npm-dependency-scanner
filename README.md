# NPM Dependency Security Scanner 🔍

Scans `package.json` for vulnerable/malicious dependencies, postinstall risks, typosquatting, and dependency chain issues.

## Features
- Detects packages with risky postinstall scripts
- Identifies typosquatting packages
- Flags suspicious package names
- Checks for loose/unpinned versions
- Optional npm audit integration

## Installation
```bash
git clone https://github.com/ridhinva/npm-dependency-scanner.git
cd npm-dependency-scanner
```

## Usage
```bash
python3 npm_dep_scanner.py                  # scan current dir
python3 npm_dep_scanner.py /path/to/package.json  # specific path
python3 npm_dep_scanner.py --check           # also run npm audit
```

## Example
```bash
$ python3 npm_dep_scanner.py
[+] Scanning: my-project
[+] Findings: 3

  [MED] electron: postinstall can execute arbitrary code
  [CRIT] reactt: Similar to 'react' - possible typosquatting
  [LOW] lodash: Version '*' is too loose
```

## Author
@c_y_p_h3r
