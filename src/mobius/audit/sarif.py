"""SARIF 2.1.0, which code hosting and CI tools read."""

from typing import Any

from mobius.audit.scan import AppScan

_LEVELS = {"high": "error", "medium": "warning", "low": "note", "info": "note"}


def to_sarif(scan: AppScan, version: str) -> dict[str, Any]:
    rules = {f.rule: f.title for f in scan.findings}
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Mobius",
                        "version": version,
                        "informationUri": "https://github.com/R0h1tAnand/Mobius",
                        "rules": [
                            {"id": rule, "shortDescription": {"text": title}}
                            for rule, title in sorted(rules.items())
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f.rule,
                        "level": _LEVELS[f.severity],
                        "message": {"text": f"{f.title}: {f.detail}"},
                        "locations": [
                            {
                                "physicalLocation": {"artifactLocation": {"uri": scan.name}},
                                "logicalLocations": [{"fullyQualifiedName": f.location}],
                            }
                        ],
                    }
                    for f in scan.findings
                ],
            }
        ],
    }
