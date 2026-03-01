# Phantom - Autonomous Black-Box Pentesting Platform

YC Hackathon - Built by Udaya, Satyam, Varun

## Overview

Phantom is a fully autonomous AI-powered penetration testing platform. It delivers actual exploits, not just alerts. Point it at your web application with source code access, and it autonomously hunts for attack vectors, then uses its built-in browser to execute real exploits to prove vulnerabilities are actually exploitable.

## Features

- Fully autonomous operation with a single command
- Pentester-grade reports with reproducible exploits
- Critical OWASP vulnerability coverage (Injection, XSS, SSRF, Broken Auth/Authz)
- Code-aware dynamic testing combining white-box and black-box approaches
- Integrated security tools (Nmap, Subfinder, WhatWeb, Schemathesis)
- Parallel processing for faster results

## Quick Start

```bash
# Configure credentials
export ANTHROPIC_API_KEY="your-api-key"
export CLAUDE_CODE_MAX_OUTPUT_TOKENS=64000

# Run a pentest
./phantom start URL=https://your-app.com REPO=your-repo
```

## Architecture

Four-phase pipeline: Reconnaissance, Vulnerability Analysis, Exploitation, and Reporting. Built on Temporal for durable workflow orchestration with crash recovery.

## License

See LICENSE file for details.
