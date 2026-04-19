#!/usr/bin/env python3
"""
Tor Network Scanner
===================
Enumerates Tor relays, bridges, and exit nodes from the Tor directory
authority consensus. Uses the `stem` library for direct interaction
with the Tor network's consensus data.

Author: Ashmit Kumar
Project: PET-Discovery
"""

import json
import time
import socket
import logging
from datetime import datetime
from pathlib import Path
from typing import Optional

try:
    from stem.descriptor.remote import DescriptorDownloader
    from stem.descriptor import parse_file
    HAS_STEM = True
except ImportError:
    HAS_STEM = False

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
from rich.table import Table

console = Console()
logger = logging.getLogger(__name__)


class TorScanner:
    """
    Discovers Tor relay infrastructure by fetching consensus data
    from Tor directory authorities.
    
    Capabilities:
    - Enumerate all active Tor relays (guard, middle, exit)
    - Extract relay metadata: IP, port, bandwidth, flags, version, platform
    - Classify relays by role (Guard, Exit, Bridge, etc.)
    - Filter by country/ASN for regional analysis
    """

    def __init__(self, timeout: int = 60, retries: int = 3):
        """
        Initialize the Tor scanner.
        
        Args:
            timeout: Connection timeout in seconds for directory fetches
            retries: Number of retry attempts for failed connections
        """
        self.timeout = timeout
        self.retries = retries
        self.relays = []
        self.scan_metadata = {
            "scanner": "PET-Discovery/TorScanner",
            "version": "1.0.0",
            "scan_start": None,
            "scan_end": None,
            "total_relays": 0,
            "scan_method": "directory_authority_consensus"
        }

    def scan(self) -> list[dict]:
        """
        Fetch the current Tor network consensus and extract relay information.
        
        Returns:
            List of relay dictionaries with metadata
        """
        self.scan_metadata["scan_start"] = datetime.utcnow().isoformat()
        self.relays = []

        if HAS_STEM:
            self._scan_with_stem()
        else:
            console.print(
                "[yellow]⚠ stem library not installed. "
                "Using fallback Onionoo API method.[/yellow]"
            )
            self._scan_with_onionoo()

        self.scan_metadata["scan_end"] = datetime.utcnow().isoformat()
        self.scan_metadata["total_relays"] = len(self.relays)

        return self.relays

    def _scan_with_stem(self):
        """Scan Tor relays using stem's DescriptorDownloader (direct consensus)."""
        console.print("[cyan]🧅 Fetching Tor consensus from directory authorities...[/cyan]")

        downloader = DescriptorDownloader(timeout=self.timeout)

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("{task.completed}/{task.total}"),
            console=console,
        ) as progress:
            # Fetch server descriptors from the consensus
            task = progress.add_task(
                "[green]Downloading relay descriptors...", total=None
            )

            try:
                consensus = downloader.get_consensus().run()
            except Exception as e:
                console.print(f"[red]✗ Failed to fetch consensus: {e}[/red]")
                console.print("[yellow]Falling back to Onionoo API...[/yellow]")
                self._scan_with_onionoo()
                return

            relay_list = list(consensus)
            progress.update(task, total=len(relay_list), completed=0)
            progress.update(task, description="[green]Processing relay data...")

            for i, relay in enumerate(relay_list):
                relay_data = self._parse_stem_relay(relay)
                if relay_data:
                    self.relays.append(relay_data)
                progress.update(task, completed=i + 1)

        console.print(
            f"[green]✓ Discovered {len(self.relays)} Tor relays from consensus[/green]"
        )

    def _parse_stem_relay(self, relay) -> Optional[dict]:
        """
        Parse a stem relay descriptor into our standardized format.
        
        Args:
            relay: A stem RouterStatusEntryV3 object
            
        Returns:
            Dictionary with relay metadata, or None if parsing fails
        """
        try:
            flags = list(relay.flags) if relay.flags else []

            # Classify relay role
            role = "middle"
            if "Guard" in flags and "Exit" in flags:
                role = "guard+exit"
            elif "Guard" in flags:
                role = "guard"
            elif "Exit" in flags:
                role = "exit"

            return {
                "ip": relay.address,
                "port": relay.or_port,
                "fingerprint": relay.fingerprint,
                "nickname": relay.nickname,
                "flags": flags,
                "role": role,
                "bandwidth": relay.bandwidth if hasattr(relay, "bandwidth") else None,
                "version": str(relay.version) if relay.version else None,
                "published": relay.published.isoformat() if relay.published else None,
                "pet_type": "tor_relay",
                "discovery_method": "directory_consensus",
                "discovered_at": datetime.utcnow().isoformat(),
            }
        except Exception as e:
            logger.warning(f"Failed to parse relay: {e}")
            return None

    def _scan_with_onionoo(self):
        """
        Fallback: Fetch Tor relay data from the Onionoo API.
        This is a public REST API maintained by the Tor Project.
        """
        import requests

        console.print("[cyan]🌐 Fetching Tor relay data from Onionoo API...[/cyan]")

        url = "https://onionoo.torproject.org/details"
        params = {
            "type": "relay",
            "running": "true",
            "fields": "nickname,fingerprint,or_addresses,flags,"
                      "consensus_weight,platform,first_seen,last_seen,"
                      "country,as,as_name"
        }

        for attempt in range(self.retries):
            try:
                response = requests.get(url, params=params, timeout=self.timeout)
                response.raise_for_status()
                data = response.json()
                break
            except requests.RequestException as e:
                console.print(
                    f"[yellow]Attempt {attempt+1}/{self.retries} failed: {e}[/yellow]"
                )
                if attempt < self.retries - 1:
                    time.sleep(2 ** attempt)
                else:
                    console.print("[red]✗ All attempts failed for Onionoo API[/red]")
                    return

        relays_data = data.get("relays", [])

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("{task.completed}/{task.total}"),
            console=console,
        ) as progress:
            task = progress.add_task(
                "[green]Processing Onionoo relay data...", total=len(relays_data)
            )

            for i, relay in enumerate(relays_data):
                relay_data = self._parse_onionoo_relay(relay)
                if relay_data:
                    self.relays.append(relay_data)
                progress.update(task, completed=i + 1)

        console.print(
            f"[green]✓ Discovered {len(self.relays)} Tor relays from Onionoo[/green]"
        )

    def _parse_onionoo_relay(self, relay: dict) -> Optional[dict]:
        """Parse an Onionoo API relay entry into our standardized format."""
        try:
            # Extract IP from or_addresses (format: "ip:port")
            or_addr = relay.get("or_addresses", [""])[0]
            if "]:" in or_addr:  # IPv6
                ip = or_addr.rsplit(":", 1)[0].strip("[]")
                port = int(or_addr.rsplit(":", 1)[1])
            elif ":" in or_addr:  # IPv4
                ip, port_str = or_addr.rsplit(":", 1)
                port = int(port_str)
            else:
                return None

            flags = relay.get("flags", [])
            role = "middle"
            if "Guard" in flags and "Exit" in flags:
                role = "guard+exit"
            elif "Guard" in flags:
                role = "guard"
            elif "Exit" in flags:
                role = "exit"

            return {
                "ip": ip,
                "port": port,
                "fingerprint": relay.get("fingerprint", ""),
                "nickname": relay.get("nickname", "Unnamed"),
                "flags": flags,
                "role": role,
                "bandwidth": relay.get("consensus_weight"),
                "version": None,
                "platform": relay.get("platform"),
                "published": relay.get("last_seen"),
                "first_seen": relay.get("first_seen"),
                "country": relay.get("country", "").upper(),
                "as_number": relay.get("as"),
                "as_name": relay.get("as_name"),
                "pet_type": "tor_relay",
                "discovery_method": "onionoo_api",
                "discovered_at": datetime.utcnow().isoformat(),
            }
        except Exception as e:
            logger.warning(f"Failed to parse Onionoo relay: {e}")
            return None

    def get_india_relays(self) -> list[dict]:
        """Filter relays located in India."""
        return [r for r in self.relays if r.get("country", "").upper() == "IN"]

    def get_statistics(self) -> dict:
        """
        Compute summary statistics from the scan results.
        
        Returns:
            Dictionary of aggregate metrics
        """
        if not self.relays:
            return {"error": "No relays scanned yet. Run scan() first."}

        # Count by role
        roles = {}
        for r in self.relays:
            role = r.get("role", "unknown")
            roles[role] = roles.get(role, 0) + 1

        # Count by country
        countries = {}
        for r in self.relays:
            country = r.get("country", "UNKNOWN")
            countries[country] = countries.get(country, 0) + 1

        # Top 10 countries
        top_countries = sorted(
            countries.items(), key=lambda x: x[1], reverse=True
        )[:10]

        # Count by ASN
        asns = {}
        for r in self.relays:
            asn = r.get("as_name", "Unknown")
            asns[asn] = asns.get(asn, 0) + 1

        top_asns = sorted(asns.items(), key=lambda x: x[1], reverse=True)[:10]

        india_count = len(self.get_india_relays())

        return {
            "total_relays": len(self.relays),
            "roles": roles,
            "unique_countries": len(countries),
            "top_countries": dict(top_countries),
            "top_asns": dict(top_asns),
            "india_relays": india_count,
            "india_percentage": round(
                india_count / len(self.relays) * 100, 2
            ) if self.relays else 0,
            **self.scan_metadata,
        }

    def print_summary(self):
        """Print a formatted summary table of scan results."""
        stats = self.get_statistics()
        
        console.print("\n")
        console.print("[bold cyan]═══ TOR RELAY SCAN RESULTS ═══[/bold cyan]")
        
        # Overview table
        overview = Table(title="Overview", show_header=False)
        overview.add_column("Metric", style="bold")
        overview.add_column("Value", style="green")
        overview.add_row("Total Relays", str(stats["total_relays"]))
        overview.add_row("Unique Countries", str(stats["unique_countries"]))
        overview.add_row("India Relays", str(stats["india_relays"]))
        overview.add_row(
            "India % of Network",
            f"{stats['india_percentage']}%"
        )
        console.print(overview)

        # Role breakdown
        if stats.get("roles"):
            role_table = Table(title="Relay Roles")
            role_table.add_column("Role", style="cyan")
            role_table.add_column("Count", style="green", justify="right")
            for role, count in sorted(
                stats["roles"].items(), key=lambda x: x[1], reverse=True
            ):
                role_table.add_row(role.capitalize(), str(count))
            console.print(role_table)

        # Top countries
        if stats.get("top_countries"):
            country_table = Table(title="Top 10 Countries")
            country_table.add_column("Country", style="cyan")
            country_table.add_column("Relays", style="green", justify="right")
            country_table.add_column("Share", style="yellow", justify="right")
            for country, count in stats["top_countries"].items():
                pct = round(count / stats["total_relays"] * 100, 1)
                country_table.add_row(country, str(count), f"{pct}%")
            console.print(country_table)

    def save_results(self, output_path: str):
        """
        Save scan results to a JSON file.
        
        Args:
            output_path: Path to write the JSON output
        """
        output = {
            "metadata": self.scan_metadata,
            "statistics": self.get_statistics(),
            "relays": self.relays,
        }

        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        
        with open(path, "w") as f:
            json.dump(output, f, indent=2, default=str)

        console.print(f"[green]✓ Results saved to {output_path}[/green]")


# ── CLI Entry Point ──────────────────────────────────────────────
if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(
        description="PET-Discovery: Tor Network Scanner"
    )
    parser.add_argument(
        "--output", "-o",
        default="results/tor_relays.json",
        help="Output file path (default: results/tor_relays.json)"
    )
    parser.add_argument(
        "--timeout", "-t",
        type=int, default=60,
        help="Connection timeout in seconds (default: 60)"
    )
    parser.add_argument(
        "--india-only",
        action="store_true",
        help="Only show relays located in India"
    )
    args = parser.parse_args()

    scanner = TorScanner(timeout=args.timeout)
    scanner.scan()
    scanner.print_summary()
    scanner.save_results(args.output)
