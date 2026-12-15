```
   _____ _                 _ ____  _  __ _   
  / ____| |               | |  _ \(_)/ _| |  
 | |    | | ___  _   _  __| | |_) |_| |_| |_ 
 | |    | |/ _ \| | | |/ _` |  _ <| |  _| __|
 | |____| | (_) | |_| | (_| | |_) | | | | |_ 
  \_____|_|\___/ \__,_|\__,_|____/|_|_|  \__|
```

# CloudRift

**Multi-cloud security scanner and attack surface analyzer for red team operations**

![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![License MIT](https://img.shields.io/badge/license-MIT-green)
![AWS](https://img.shields.io/badge/cloud-AWS-orange)
![Azure](https://img.shields.io/badge/cloud-Azure-0078D4)
![GCP](https://img.shields.io/badge/cloud-GCP-4285F4)

---

CloudRift is an offensive security tool that performs automated reconnaissance and security assessment across AWS, Azure, and GCP environments. It identifies misconfigurations, privilege escalation paths, public exposure points, leaked secrets, and compliance gaps -- all from a single CLI.

## Features

- **Multi-cloud scanning** -- Unified assessment across AWS, Azure, and GCP with consistent findings format
- **IAM privilege escalation analysis** -- Discovers escalation paths through role chaining, policy abuse, and cross-service pivots
- **Public exposure mapping** -- Identifies internet-facing resources, open storage buckets, permissive security groups, and DNS misconfigurations
- **Secrets detection** -- Finds hardcoded credentials, API keys, and tokens in cloud resource configurations and metadata
- **Compliance mapping** -- Maps findings to CIS Benchmarks, SOC 2, PCI-DSS, and HIPAA controls
- **External recon** -- Passive reconnaissance via DNS enumeration, certificate transparency logs, and OSINT sources
- **Stealth mode** -- Rate-limited, read-only scanning that avoids triggering detection services like CloudTrail alarms and GuardDuty
- **Multiple output formats** -- Table, JSON, SARIF, CSV, and HTML report output

## Supported Providers

| Provider | Services |
|----------|----------|
| **AWS** | IAM, S3, EC2, VPC, RDS, Lambda, EKS, Secrets Manager, CloudTrail, KMS, SQS, SNS, ELB, Route 53, CloudFront |
| **Azure** | Entra ID, Storage, VMs, VNets, SQL Database, Key Vault, AKS, Monitor, NSGs, App Service, Functions |
| **GCP** | Cloud IAM, Cloud Storage, Compute Engine, VPC, Cloud SQL, GKE, KMS, Cloud Logging, Cloud Functions |

## Installation

```bash
# Core installation
pip install cloudrift

# With AWS support
pip install "cloudrift[aws]"

# With Azure support
pip install "cloudrift[azure]"

# With GCP support
pip install "cloudrift[gcp]"

# All providers
pip install "cloudrift[all]"

# Development
pip install "cloudrift[all,dev]"
```

## Quick Start

### 1. Configure credentials

CloudRift uses your existing cloud provider credentials:

```bash
# AWS -- uses ~/.aws/credentials, environment variables, or instance profiles
export AWS_PROFILE=redteam

# Azure -- uses az login, environment variables, or managed identity
az login

# GCP -- uses application default credentials or service account keys
gcloud auth application-default login
```

### 2. Run your first scan

```bash
# Scan AWS with default settings
cloudrift scan --provider aws

# Scan Azure with stealth profile
cloudrift scan --provider azure --profile stealth

# Scan all configured providers
cloudrift scan --provider all
```

## CLI Reference

### `cloudrift scan`

Run a security scan against one or more cloud providers.

```
cloudrift scan [OPTIONS]

Options:
  --provider TEXT        Cloud provider: aws, azure, gcp, all  [required]
  --profile TEXT         Scan profile: default, stealth, full-audit
  --config PATH          Path to custom config YAML
  --services TEXT        Comma-separated services to scan (default: all)
  --regions TEXT         Comma-separated regions to scan (default: auto-detect)
  --severity TEXT        Minimum severity: info, low, medium, high, critical
  --output PATH          Output file path
  --format TEXT          Output format: table, json, sarif, csv, html
  --threads INTEGER      Number of worker threads
  --no-color             Disable colored output
  -v, --verbose          Enable verbose output
  -q, --quiet            Suppress non-finding output
```

### `cloudrift recon`

External reconnaissance without cloud credentials.

```
cloudrift recon [OPTIONS] TARGET

Options:
  --mode TEXT            Recon mode: passive, dns, certs, full
  --domain TEXT          Target domain for DNS enumeration
  --org TEXT             Organization name for OSINT
  --output PATH          Output file path
  --format TEXT          Output format: table, json
```

### `cloudrift privesc`

Analyze IAM configurations for privilege escalation paths.

```
cloudrift privesc [OPTIONS]

Options:
  --provider TEXT        Cloud provider: aws, azure, gcp  [required]
  --principal TEXT       Specific principal ARN/ID to analyze
  --depth INTEGER        Max escalation chain depth (default: 5)
  --include-cross-account  Include cross-account paths
  --output PATH          Output file path
  --format TEXT          Output format: table, json, graph
```

### `cloudrift exposure`

Map publicly exposed resources and attack surface.

```
cloudrift exposure [OPTIONS]

Options:
  --provider TEXT        Cloud provider: aws, azure, gcp, all  [required]
  --type TEXT            Exposure type: storage, compute, network, dns, all
  --include-cdn          Include CDN and edge configurations
  --output PATH          Output file path
  --format TEXT          Output format: table, json
```

### `cloudrift secrets`

Scan cloud configurations for leaked secrets and credentials.

```
cloudrift secrets [OPTIONS]

Options:
  --provider TEXT        Cloud provider: aws, azure, gcp, all  [required]
  --scan-metadata        Include instance metadata in scan
  --scan-configs         Scan resource configurations and tags
  --scan-logs            Scan recent log entries
  --entropy-threshold FLOAT  Min entropy for secret detection (default: 4.5)
  --output PATH          Output file path
  --format TEXT          Output format: table, json
```

### `cloudrift report`

Generate consolidated reports from scan results.

```
cloudrift report [OPTIONS] SCAN_FILE

Options:
  --format TEXT          Report format: html, json, sarif, csv, pdf
  --template PATH        Custom HTML report template
  --compliance TEXT      Compliance framework: cis, soc2, pci-dss, hipaa
  --output PATH          Output file path
  --title TEXT           Report title
  --include-evidence     Include raw evidence in report
```

### `cloudrift diff`

Compare two scan results to identify changes.

```
cloudrift diff [OPTIONS] BASELINE CURRENT

Options:
  --show-new             Show only new findings
  --show-resolved        Show only resolved findings
  --show-changed         Show only changed severity findings
  --output PATH          Output file path
  --format TEXT          Output format: table, json
```

## Scan Profiles

CloudRift ships with three built-in scan profiles:

| Profile | Use Case | Workers | Stealth | Output |
|---------|----------|---------|---------|--------|
| `default` | Standard assessment | 5 | Off | Table |
| `stealth` | Covert scanning, avoid detection | 2 | On | JSON |
| `full-audit` | Comprehensive compliance audit | 10 | Off | HTML |

```bash
# Use a built-in profile
cloudrift scan --provider aws --profile stealth

# Use a custom config
cloudrift scan --provider aws --config ./my-config.yaml
```

## Severity Levels

| Level | Description |
|-------|-------------|
| `critical` | Immediate exploitation risk -- public RCE, admin key exposure, open databases |
| `high` | Significant risk -- privilege escalation, unrestricted security groups, weak encryption |
| `medium` | Moderate risk -- overly permissive policies, missing logging, default configurations |
| `low` | Minor risk -- informational hardening recommendations, non-default but acceptable configs |
| `info` | Informational -- resource inventory, configuration details, compliance metadata |

## Privilege Escalation Paths

CloudRift identifies multi-step privilege escalation chains across cloud services:

**AWS examples:**
- `iam:PassRole` + `lambda:CreateFunction` + `lambda:InvokeFunction` -- create Lambda with privileged role
- `iam:CreateAccessKey` on another user -- generate credentials for higher-privileged user
- `sts:AssumeRole` chain through cross-account roles with weak trust policies
- `ec2:RunInstances` with instance profile -- launch EC2 with attached privileged role

**Azure examples:**
- User Access Administrator + Virtual Machine Contributor -- assign roles via VM extensions
- Automation Account Contributor -- execute runbooks with managed identity
- Key Vault access policy manipulation -- escalate through certificate/secret access

**GCP examples:**
- `iam.serviceAccountKeys.create` -- generate keys for privileged service accounts
- `deploymentmanager.deployments.create` -- deploy resources as project editor
- `cloudfunctions.functions.create` + `iam.serviceAccounts.actAs` -- invoke functions as service account

```bash
# Analyze privesc paths for current AWS identity
cloudrift privesc --provider aws

# Analyze a specific principal with deep chain analysis
cloudrift privesc --provider aws --principal arn:aws:iam::123456789012:user/analyst --depth 8
```

## External Recon

Discover cloud assets from the outside without credentials:

```bash
# Full external recon
cloudrift recon --mode full --domain target.com --org "Target Corp"

# DNS-only enumeration
cloudrift recon --mode dns --domain target.com

# Certificate transparency lookup
cloudrift recon --mode certs --domain target.com
```

External recon techniques:
- DNS enumeration (CNAME, TXT, MX records pointing to cloud services)
- Certificate transparency log searching
- Cloud IP range correlation
- S3/Blob/GCS bucket name permutation
- Cloud service fingerprinting via HTTP headers

## Compliance Mapping

Map findings to compliance frameworks:

```bash
# Full audit with CIS and SOC 2 mapping
cloudrift scan --provider aws --profile full-audit

# Generate compliance gap report
cloudrift report scan-results.json --compliance cis --format html
```

Supported frameworks:
- **CIS Benchmarks** -- AWS, Azure, and GCP CIS Benchmark controls
- **SOC 2** -- Trust Services Criteria (CC6, CC7, CC8)
- **PCI-DSS** -- Payment Card Industry Data Security Standard v4.0
- **HIPAA** -- Health Insurance Portability and Accountability Act safeguards

## Output Formats

### JSON output sample

```json
{
  "scan_id": "cr-20240115-a3f8c2",
  "provider": "aws",
  "timestamp": "2024-01-15T14:30:00Z",
  "summary": {
    "total_findings": 47,
    "critical": 3,
    "high": 8,
    "medium": 15,
    "low": 12,
    "info": 9
  },
  "findings": [
    {
      "id": "CR-AWS-S3-001",
      "title": "S3 bucket allows public read access",
      "severity": "critical",
      "provider": "aws",
      "service": "s3",
      "resource": "arn:aws:s3:::company-backup-prod",
      "region": "us-east-1",
      "description": "S3 bucket has a bucket policy granting s3:GetObject to Principal '*'",
      "evidence": {
        "policy_statement": {
          "Effect": "Allow",
          "Principal": "*",
          "Action": "s3:GetObject",
          "Resource": "arn:aws:s3:::company-backup-prod/*"
        }
      },
      "remediation": "Remove the public access policy statement and enable S3 Block Public Access",
      "compliance": {
        "cis": ["2.1.1"],
        "soc2": ["CC6.1"],
        "pci-dss": ["1.3.1"]
      }
    }
  ]
}
```

## Architecture

```mermaid
graph TB
    CLI[CLI - click] --> Engine[Scan Engine]
    CLI --> Recon[Recon Module]
    CLI --> Report[Report Generator]
    
    Engine --> AWS[AWS Scanner]
    Engine --> Azure[Azure Scanner]
    Engine --> GCP[GCP Scanner]
    
    AWS --> Rules[Rule Engine]
    Azure --> Rules
    GCP --> Rules
    
    Rules --> Findings[Findings Store]
    
    Findings --> Analyzers{Analyzers}
    Analyzers --> PrivEsc[PrivEsc Analyzer]
    Analyzers --> Exposure[Exposure Mapper]
    Analyzers --> Secrets[Secrets Scanner]
    Analyzers --> Compliance[Compliance Mapper]
    
    Findings --> Output{Output}
    Output --> Table[Table]
    Output --> JSON[JSON]
    Output --> SARIF[SARIF]
    Output --> HTML[HTML Report]
    
    Recon --> DNS[DNS Enum]
    Recon --> Certs[Cert Transparency]
    Recon --> OSINT[OSINT Sources]
```

## Rule Authoring

CloudRift rules are YAML files in the `rules/` directory:

```yaml
id: CR-AWS-S3-001
title: S3 bucket allows public read access
severity: critical
provider: aws
service: s3
description: |
  Checks if S3 buckets have policies or ACLs that grant public read access.
  Public buckets expose data to the internet and are a common source of breaches.

check:
  resource_type: aws.s3.bucket
  conditions:
    - path: "Policy.Statement[?Effect=='Allow' && Principal=='*']"
      operator: exists
    - path: "PublicAccessBlockConfiguration.BlockPublicPolicy"
      operator: equals
      value: false

remediation: |
  1. Enable S3 Block Public Access at the account and bucket level
  2. Remove bucket policies granting access to Principal '*'
  3. Review and restrict bucket ACLs

compliance:
  cis: ["2.1.1", "2.1.2"]
  soc2: ["CC6.1"]
  pci-dss: ["1.3.1"]
```

## Stealth Mode

Stealth mode minimizes detection by cloud-native security services:

- **Rate limiting** -- Configurable delay between API calls with jitter
- **Read-only APIs** -- Uses only describe/list/get calls, never write operations
- **Service avoidance** -- Skips querying detection services (CloudTrail, GuardDuty, Security Hub)
- **Low thread count** -- Reduces concurrent connections to blend with normal traffic
- **Request throttling** -- Caps max API calls per minute

```bash
# Use built-in stealth profile
cloudrift scan --provider aws --profile stealth

# Custom stealth config
cloudrift scan --provider aws --config configs/stealth.yaml
```

> **Note:** Stealth mode reduces scan coverage and speed. Use `default` or `full-audit` profiles when detection avoidance is not required.

## Disclaimer

CloudRift is intended for **authorized security testing only**. You must have explicit written permission from the asset owner before scanning any cloud environment. Unauthorized access to computer systems is illegal.

The authors assume no liability for misuse of this tool. Users are solely responsible for ensuring their use complies with all applicable laws and regulations, including but not limited to the Computer Fraud and Abuse Act (CFAA), GDPR, and cloud provider terms of service.

Always:
- Obtain written authorization before testing
- Define scope and rules of engagement
- Document all testing activities
- Report findings through agreed channels
- Follow responsible disclosure practices

## License

MIT License. See [LICENSE](LICENSE) for details.
