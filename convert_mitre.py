import json
import re
import requests
from pathlib import Path

MITRE_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"

OUTPUT_DIR = Path("output")
OUTPUT_DIR.mkdir(exist_ok=True)

def safe_filename(text):
    text = re.sub(r"[^\w\-]+", "_", text)
    return text[:120]

def get_attack_id(obj):
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id", ""), ref.get("url", "")
    return "", ""

def main():
    print("Downloading MITRE ATT&CK Enterprise data...")
    response = requests.get(MITRE_URL)
    response.raise_for_status()

    data = response.json()
    objects = data.get("objects", [])

    count = 0

    for obj in objects:
        if obj.get("type") != "attack-pattern":
            continue

        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue

        attack_id, url = get_attack_id(obj)
        name = obj.get("name", "Unknown")
        description = obj.get("description", "No description available.")
        platforms = ", ".join(obj.get("x_mitre_platforms", []))
        detection = obj.get("x_mitre_detection", "No detection guidance available.")

        tactics = []
        for phase in obj.get("kill_chain_phases", []):
            if phase.get("kill_chain_name") == "mitre-attack":
                tactics.append(phase.get("phase_name"))

        tactic_text = ", ".join(tactics) if tactics else "Unknown"

        md = f"""# {attack_id} - {name}

## Type
MITRE ATT&CK Technique

## ATT&CK ID
{attack_id}

## Name
{name}

## Tactics
{tactic_text}

## Platforms
{platforms}

## Description
{description}

## Detection
{detection}

## Source
{url}
"""

        filename = f"{attack_id}_{safe_filename(name)}.md" if attack_id else f"{safe_filename(name)}.md"
        file_path = OUTPUT_DIR / filename

        file_path.write_text(md, encoding="utf-8")
        count += 1

    print(f"Done. Created {count} MITRE ATT&CK markdown files in /output")

if __name__ == "__main__":
    main()