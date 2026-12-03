# Preventive & Corrective Cloud Guardrails (`auto-remediation-guardrails`)

[![Preventive & Corrective Guardrails CI](https://github.com/SP-Kinikini/auto-remediation-guardrails/actions/workflows/guardrails-ci.yml/badge.svg)](https://github.com/SP-Kinikini/auto-remediation-guardrails/actions/workflows/guardrails-ci.yml)

**Dual-layer Compliance-as-Code framework combining Shift-Left Infrastructure-as-Code static analysis (`Checkov`) with Event-Driven Auto-Remediation (`Python` / `boto3`) to prevent and self-heal SOC 2 and PCI DSS v4.0.1 drift.**

---

### Two-Layer Defense-in-Depth Architecture

1. **Layer 1 — Preventive Shift-Left Gate (`policies/` + `Checkov`):**
   * Evaluates Terraform plans/files in CI/CD before infrastructure is ever provisioned.
   * Enforces custom YAML policies (`CKV2_CUSTOM_GRC_1`) alongside CIS/AWS benchmarks (`CKV_AWS_18`, `CKV_AWS_24`) to block unencrypted S3 buckets and `0.0.0.0/0` SSH exposure at pull-request time.
2. **Layer 2 — Corrective Self-Healing Engine (`remediate_guardrails.py`):**
   * Designed for AWS EventBridge / Lambda execution when out-of-band console changes occur.
   * Defaults to safe `--dry-run` simulation and outputs an immutable JSON audit log (`SOC 2 CC7.2` / `CC8.1`) documenting every automated remediation action.

---

### Quick Start

#### 1. Simulate Auto-Remediation (Safe Dry-Run Mode)
```bash
python remediate_guardrails.py