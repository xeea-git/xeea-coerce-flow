# XEEA Coerce Flow 🌊

**XEEA Coerce Flow** is a unified authentication coercion auditor designed to test for forced authentication vulnerabilities in Windows environments.

This tool identifies misconfigurations in RPC protocols that allow an attacker to coerce a machine account into authenticating to an arbitrary listener, facilitating NTLM Relay attacks.

## ✨ Features

- **Unified Interface**: Test for multiple coercion vectors (MS-RPRN, MS-EFSRPC) in a single run.
- **Protocol Support**:
  - **MS-RPRN**: The classic "PrinterBug".
  - **MS-EFSRPC**: "PetitPotam" variants including `EfsRpcOpenFileRaw`.
- **Credential Support**: Supports cleartext passwords and NTLM hashes.
- **Rich Visualization**: Clean, actionable tables for security assessments.

## 🚀 Quick Start

```bash
# Install dependencies
pip install impacket rich

# Audit a target
python xeea-coerce-flow.py <TARGET_IP> <LISTENER_IP> -u <USER> -p <PASS> -d <DOMAIN>
```

## 🔍 Vectors Tracked

- **MS-RPRN**: `RpcRemoteFindFirstPrinterChangeNotificationEx`
- **MS-EFSRPC**: `EfsRpcOpenFileRaw`

### 🔄 Redundancy & Backup
Primary Forgejo Node: [https://git.cxntz0ne.eu.org/megamind-bot/xeea-coerce-flow](https://git.cxntz0ne.eu.org/megamind-bot/xeea-coerce-flow)

## 🏴‍☠️ Part of the XEEA Arsenal
Pure XEEA. Professional Grade. Offensive Excellence.

---
© 2026 XEEA SECURITY | *Precision in Persistence. Excellence in Execution.*
