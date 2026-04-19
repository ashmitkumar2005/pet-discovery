#!/usr/bin/env python3
"""
Nym Mixnet Node Scanner
=======================
Discovers Nym mixnet nodes and gateways via the Nym validator API.

Author: Ashmit Kumar | Project: PET-Discovery
"""
import json, time, logging
from datetime import datetime
from pathlib import Path
from typing import Optional
import requests
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
from rich.table import Table

console = Console()
logger = logging.getLogger(__name__)

class MixnetScanner:
    def __init__(self, timeout=30, retries=3):
        self.timeout, self.retries = timeout, retries
        self.mixnodes, self.gateways = [], []
        self.scan_metadata = {
            "scanner": "PET-Discovery/MixnetScanner", "version": "1.0.0",
            "scan_start": None, "scan_end": None,
            "total_mixnodes": 0, "total_gateways": 0, "network": "nym",
        }

    def scan(self):
        self.scan_metadata["scan_start"] = datetime.utcnow().isoformat()
        self._scan_mixnodes()
        self._scan_gateways()
        self.scan_metadata["scan_end"] = datetime.utcnow().isoformat()
        self.scan_metadata["total_mixnodes"] = len(self.mixnodes)
        self.scan_metadata["total_gateways"] = len(self.gateways)
        return {"mixnodes": self.mixnodes, "gateways": self.gateways}

    def _fetch(self, url):
        for attempt in range(self.retries):
            try:
                r = requests.get(url, timeout=self.timeout)
                r.raise_for_status()
                return r.json()
            except Exception as e:
                console.print(f"[yellow]Attempt {attempt+1}: {e}[/yellow]")
                if attempt < self.retries - 1: time.sleep(2**attempt)
        return None

    def _scan_mixnodes(self):
        console.print("[cyan]🔀 Fetching Nym mixnodes...[/cyan]")
        data = self._fetch("https://validator.nymtech.net/api/v1/mixnodes/active")
        if not data:
            console.print("[red]✗ Failed to fetch mixnodes[/red]"); return
        nodes = data if isinstance(data, list) else data.get("data", [])
        for node in nodes:
            parsed = self._parse_mixnode(node)
            if parsed: self.mixnodes.append(parsed)
        console.print(f"[green]✓ {len(self.mixnodes)} mixnodes discovered[/green]")

    def _scan_gateways(self):
        console.print("[cyan]🚪 Fetching Nym gateways...[/cyan]")
        data = self._fetch("https://validator.nymtech.net/api/v1/gateways")
        if not data:
            console.print("[red]✗ Failed to fetch gateways[/red]"); return
        nodes = data if isinstance(data, list) else data.get("data", [])
        for node in nodes:
            parsed = self._parse_gateway(node)
            if parsed: self.gateways.append(parsed)
        console.print(f"[green]✓ {len(self.gateways)} gateways discovered[/green]")

    def _parse_mixnode(self, node):
        try:
            bond = node.get("bond_information", node)
            mn = bond.get("mix_node", bond)
            host = mn.get("host", "").split("://")[-1].split(":")[0]
            return {
                "ip": host, "port": mn.get("mix_port"),
                "identity_key": mn.get("identity_key", ""),
                "version": mn.get("version", ""),
                "mix_layer": node.get("layer"),
                "performance": node.get("performance"),
                "pet_type": "nym_mixnode", "discovery_method": "nym_api",
                "discovered_at": datetime.utcnow().isoformat(),
            }
        except Exception as e:
            logger.warning(f"Parse mixnode error: {e}"); return None

    def _parse_gateway(self, node):
        try:
            bond = node.get("bond", node.get("bond_information", node))
            gw = bond.get("gateway", bond)
            host = gw.get("host", "").split("://")[-1].split(":")[0]
            return {
                "ip": host, "port": gw.get("mix_port", gw.get("clients_port")),
                "identity_key": gw.get("identity_key", ""),
                "version": gw.get("version", ""),
                "pet_type": "nym_gateway", "discovery_method": "nym_api",
                "discovered_at": datetime.utcnow().isoformat(),
            }
        except Exception as e:
            logger.warning(f"Parse gateway error: {e}"); return None

    def get_all_nodes(self): return self.mixnodes + self.gateways

    def get_statistics(self):
        versions = {}
        for n in self.mixnodes: versions[n.get("version","?")] = versions.get(n.get("version","?"),0)+1
        return {**self.scan_metadata, "version_distribution": versions,
                "total_nodes": len(self.mixnodes)+len(self.gateways)}

    def print_summary(self):
        s = self.get_statistics()
        console.print("\n[bold magenta]═══ NYM MIXNET SCAN RESULTS ═══[/bold magenta]")
        t = Table(title="Overview", show_header=False)
        t.add_column("Metric", style="bold"); t.add_column("Value", style="green")
        t.add_row("Mixnodes", str(s["total_mixnodes"]))
        t.add_row("Gateways", str(s["total_gateways"]))
        t.add_row("Total", str(s["total_nodes"]))
        console.print(t)

    def save_results(self, path="results/nym_mixnodes.json"):
        p = Path(path); p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "w") as f:
            json.dump({"metadata": self.scan_metadata, "statistics": self.get_statistics(),
                        "mixnodes": self.mixnodes, "gateways": self.gateways}, f, indent=2, default=str)
        console.print(f"[green]✓ Saved to {path}[/green]")

if __name__ == "__main__":
    scanner = MixnetScanner()
    scanner.scan(); scanner.print_summary()
    scanner.save_results()
