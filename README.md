# PET-Discovery: Automated Discovery and Geospatial Mapping of Privacy-Enhancing Infrastructure

> **A measurement-driven framework for systematic discovery, classification, and analysis of Privacy-Enhancing Technology (PET) infrastructure across the Internet.**

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://python.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

## Abstract

Privacy-Enhancing Technologies (PETs) — including Tor relays, VPN endpoints, mixnet nodes, and DNS-over-HTTPS resolvers — form the backbone of digital privacy infrastructure. Yet no unified framework exists to systematically discover, classify, and monitor their deployment at scale.

**PET-Discovery** addresses this gap by providing an automated, ethical scanning framework that:
- Enumerates Tor relays and bridges via directory authority consensus
- Discovers Nym mixnet nodes via the network API
- Probes for VPN endpoints using protocol-level fingerprinting
- Maps DNS-over-HTTPS (DoH) resolver infrastructure
- Provides geospatial visualization with ASN-level ownership analysis

### Motivation

With India's Digital Personal Data Protection Act (DPDPA, 2023) raising new questions about data sovereignty and user privacy, understanding the distribution and accessibility of PET infrastructure is both **technically critical** and **policy-relevant**. This tool enables researchers and policymakers to answer: *"What does the privacy infrastructure landscape actually look like?"*

## Architecture

```mermaid
graph TB
    subgraph Scanners
        TS[Tor Scanner<br/>stem library]
        VS[VPN Prober<br/>Protocol Fingerprinting]
        MS[Mixnet Discovery<br/>Nym API]
        DS[DoH Resolver<br/>DNS Probing]
    end

    subgraph Pipeline
        DP[Data Pipeline<br/>Normalize · Deduplicate · Enrich]
        GI[GeoIP Lookup<br/>MaxMind GeoLite2]
        ASN[ASN Mapper<br/>Organization · Jurisdiction]
    end

    subgraph Storage
        DB[(SQLite Database<br/>IP · Port · Type · Country · ASN)]
    end

    subgraph Visualization
        ST[Streamlit Dashboard]
        FM[Interactive Map<br/>Folium + Leaflet]
        CH[Analytics Charts<br/>Distribution · Trends]
    end

    TS --> DP
    VS --> DP
    MS --> DP
    DS --> DP
    DP --> GI --> ASN --> DB
    DB --> ST
    ST --> FM
    ST --> CH
```

## Threat Model & Ethical Considerations

### In Scope
- **Passive discovery** via public directory services (Tor consensus, Nym API)
- **Active probing** with rate-limiting and ethical scanning practices
- **Protocol fingerprinting** of publicly accessible endpoints

### Out of Scope
- De-anonymization of PET users
- Exploitation of discovered infrastructure
- Scanning of private or non-consenting networks

### Ethical Safeguards
- All scanning is **rate-limited** (configurable, default: 10 req/s)
- Follows [responsible scanning guidelines](https://zmap.io/paper.html)
- No user-level data collection — infrastructure-level only
- Reverse DNS set to identify scanner purpose

## Quick Start

```bash
# Clone the repository
git clone https://github.com/ashmitkumar2005/pet-discovery.git
cd pet-discovery

# Install dependencies
pip install -r requirements.txt

# Run the Tor relay scanner
python -m scanners.tor_scanner --output results/tor_relays.json

# Run the full discovery pipeline
python pet_discovery.py --target global --output results/

# Launch the visualization dashboard
streamlit run dashboard/app.py
```

## Preliminary Results

| PET Type | Global Count | India Count | India % of Global |
|----------|:----------:|:----------:|:-----------------:|
| Tor Relays | ~7,000 | Scanning... | Pending |
| Nym Mixnodes | ~500 | Scanning... | Pending |
| VPN Endpoints | TBD | Scanning... | Pending |
| DoH Resolvers | TBD | Scanning... | Pending |

> *Results will be updated as scans complete. See `results/` directory for raw data.*

## Benchmarks

| Metric | Value |
|--------|-------|
| Tor Relay Enumeration | ~7,000 relays in <30 seconds |
| GeoIP Resolution | ~1,000 lookups/second |
| Dashboard Load Time | <3 seconds |

## Project Structure

```
pet-discovery/
├── pet_discovery.py          # Main entry point
├── requirements.txt          # Python dependencies
├── scanners/
│   ├── __init__.py
│   ├── tor_scanner.py        # Tor relay/bridge enumeration
│   ├── vpn_prober.py         # VPN endpoint discovery
│   ├── mixnet_scanner.py     # Nym mixnet node discovery
│   └── doh_scanner.py        # DoH resolver discovery
├── utils/
│   ├── __init__.py
│   ├── geoip.py              # GeoIP and ASN resolution
│   ├── database.py           # SQLite data management
│   └── enrichment.py         # Data enrichment pipeline
├── dashboard/
│   └── app.py                # Streamlit visualization
├── data/
│   └── GeoLite2-Country.mmdb # MaxMind GeoIP database
└── results/                  # Scan output directory
```

## Future Work

- [ ] Longitudinal monitoring — 8-week measurement campaign tracking PET infrastructure changes
- [ ] Protocol fingerprinting for obfs4 and Snowflake bridges
- [ ] Integration with [OONI](https://ooni.org/) probe data for censorship correlation
- [ ] Cross-country comparative analysis (India vs. EU vs. US PET density)
- [ ] Automated classification of relay types (guard, middle, exit)
- [ ] Paper draft for submission to **IMC/PETs** conference

## References

1. Gosain et al., *"MiXiM: Systematically Analyzing Design Choices of Mixnets"*, PETs 2024
2. Gosain et al., *"Onion-Location Measurements and Fingerprinting"*, PETs
3. Digital Personal Data Protection Act (DPDPA), Government of India, 2023
4. Dingledine et al., *"Tor: The Second-Generation Onion Router"*, USENIX Security 2004
5. Diaz et al., *"Nym: A Privacy Platform"*, 2021

## Author

**Ashmit Kumar** — CSE (AI & ML)
- GitHub: [@ashmitkumar2005](https://github.com/ashmitkumar2005)
- Portfolio: [ashmit-kumar.vercel.app](https://ashmit-kumar.vercel.app)
- LinkedIn: [ashmitkumar2005](https://linkedin.com/in/ashmitkumar2005)

## License

MIT License — See [LICENSE](LICENSE) for details.
