// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.17 (build 253).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
// GENERATED from roamswitch-linux crates/roamswitch-core/data/upstream_advisories_postgresql.json
// (scripts/gen_upstream_advisory_postgresql.py, postgresql.org's security page). The embedded PostgreSQL map the container version
// check uses until a signed one is installed by PackageCveMapUpdater. Do not edit by hand: regenerate it from the Linux repository.
// The map goes stale (postgresql.org publishes every few weeks): docs/stale_data_registry.json in lafine-web names it.

import Foundation

extension UpstreamAdvisoryMap {
    static let embeddedPostgresqlJSON = #"""
{
 "schema": 1,
 "product": "postgresql",
 "versionEnv": "PG_VERSION",
 "seriesDepth": 1,
 "suffixSeparator": "-",
 "source": "https://www.postgresql.org/support/security/",
 "mapVersion": "2026-11-25",
 "advisories": [
  {
   "cve": "CVE-2026-120154",
   "summary": "PostgreSQL INSERT ... ON CONFLICT can read rows despite row security policies",
   "severity": "medium",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-120153",
   "summary": "PostgreSQL extension-script substitutions allow SQL injection through object names",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-120152",
   "summary": "PostgreSQL pg_show_all_settings() use-after-free discloses memory",
   "severity": "medium",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16"
   ]
  },
  {
   "cve": "CVE-2026-120151",
   "summary": "PostgreSQL plpgsql record-field type confusion executes arbitrary code",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-120150",
   "summary": "PostgreSQL expanded-record domain-check use-after-free executes arbitrary code",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-120149",
   "summary": "PostgreSQL FDW batch-insert mismatch executes arbitrary code",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-120148",
   "summary": "PostgreSQL extended-statistics pseudo-type confusion executes arbitrary code",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-120147",
   "summary": "PostgreSQL dblink reentrant disconnect use-after-free executes arbitrary code",
   "severity": "high",
   "component": "contrib module",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-120146",
   "summary": "PostgreSQL REASSIGN OWNED bypasses role SET and CREATEDB checks",
   "severity": "medium",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-120145",
   "summary": "PostgreSQL logical replication can write to subscriber system catalogs, executing arbitrary code",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-120144",
   "summary": "PostgreSQL type-cache invalidation gap executes arbitrary code",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    }
   ],
   "fixedIn": [
    "18.7"
   ]
  },
  {
   "cve": "CVE-2026-120143",
   "summary": "PostgreSQL transition-table cursor use-after-free executes arbitrary code",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-120142",
   "summary": "PostgreSQL dropped-column type confusion executes arbitrary code",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12"
   ]
  },
  {
   "cve": "CVE-2026-120141",
   "summary": "PostgreSQL materialized set-returning function type confusion executes arbitrary code",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-120139",
   "summary": "PostgreSQL tuple-size integer wraparound executes arbitrary code",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-116336",
   "summary": "PostgreSQL REINDEX CONCURRENTLY does not block DROP INDEX during index functions",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-116335",
   "summary": "PostgreSQL commutator or negator result-type confusion executes arbitrary code",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-116333",
   "summary": "PostgreSQL parallel B-tree array scan reads beyond array bounds",
   "severity": "medium",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12"
   ]
  },
  {
   "cve": "CVE-2026-116332",
   "summary": "PostgreSQL portal setup use-after-free executes arbitrary code",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-116331",
   "summary": "PostgreSQL min/max aggregate type confusion executes arbitrary code",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-116330",
   "summary": "PostgreSQL pg_dump tar restore.sql fails to block psql command injection",
   "severity": "high",
   "component": "client",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-116329",
   "summary": "PostgreSQL statistics import type confusion executes arbitrary code",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    }
   ],
   "fixedIn": [
    "18.7"
   ]
  },
  {
   "cve": "CVE-2026-116328",
   "summary": "PostgreSQL generation memory context integer wraparound executes arbitrary code",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16"
   ]
  },
  {
   "cve": "CVE-2026-116327",
   "summary": "PostgreSQL security_barrier analysis can expose hidden values through indirect expressions",
   "severity": "medium",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-116326",
   "summary": "PostgreSQL plperl tied-object exceptions follow stale sigjmp_buf",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-116325",
   "summary": "PostgreSQL reindexdb index name quoting allows SQL injection",
   "severity": "high",
   "component": "client",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12"
   ]
  },
  {
   "cve": "CVE-2026-116323",
   "summary": "PostgreSQL pltcl reentrant result conversion use-after-free executes arbitrary code",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-116322",
   "summary": "PostgreSQL pre-authentication cancel request can leak a spinlock",
   "severity": "medium",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    }
   ],
   "fixedIn": [
    "18.7"
   ]
  },
  {
   "cve": "CVE-2026-116321",
   "summary": "PostgreSQL unterminated name value discloses server memory",
   "severity": "medium",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-116320",
   "summary": "PostgreSQL plperl array and hash conversion use-after-free executes arbitrary code",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-116319",
   "summary": "PostgreSQL plperl reentrant return_next() use-after-free executes arbitrary code",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-116318",
   "summary": "PostgreSQL pg_dump not-null constraint name allows SQL injection",
   "severity": "high",
   "component": "client",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    }
   ],
   "fixedIn": [
    "18.7"
   ]
  },
  {
   "cve": "CVE-2026-116317",
   "summary": "PostgreSQL ts_rank_cd() heap buffer overflow may execute arbitrary code",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-116316",
   "summary": "PostgreSQL security-restricted operations can create types in pg_temp, which later queries of the session find",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-116315",
   "summary": "PostgreSQL tsvector_delete() heap buffer overflow executes arbitrary code",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-116314",
   "summary": "PostgreSQL pg_restore executes arbitrary code due to missing non-plain archive validation",
   "severity": "high",
   "component": "client",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-116313",
   "summary": "PostgreSQL \"vacuumdb --missing-stats-only\" lets a database owner execute code as the vacuumdb user",
   "severity": "high",
   "component": "client",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    }
   ],
   "fixedIn": [
    "18.7"
   ]
  },
  {
   "cve": "CVE-2026-116312",
   "summary": "PostgreSQL MERGE can place the wrong row in a trigger transition table",
   "severity": "medium",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-116311",
   "summary": "PostgreSQL DROP OWNED can remove restrictive row security policies from non-owned tables",
   "severity": "medium",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-116310",
   "summary": "PostgreSQL COPY error context uses freed field storage",
   "severity": "medium",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12"
   ]
  },
  {
   "cve": "CVE-2026-116309",
   "summary": "PostgreSQL plperl blessed-reference type confusion may execute arbitrary code",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-116308",
   "summary": "PostgreSQL dict_int reads beyond zero-length tokens",
   "severity": "medium",
   "component": "contrib module",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-116307",
   "summary": "PostgreSQL plperl prepared-query use-after-free executes arbitrary code",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-116306",
   "summary": "PostgreSQL composite-type change during field assignment executes arbitrary code",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-116304",
   "summary": "PostgreSQL parallel RECORD typmod use-after-free executes arbitrary code",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-116303",
   "summary": "PostgreSQL foreign key and JSON conversions bypass EXECUTE privilege on cast functions",
   "severity": "low",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-19385",
   "summary": "PostgreSQL pg_dump heap buffer overflow executes arbitrary code",
   "severity": "high",
   "component": "client",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.6",
    "17.11",
    "16.15",
    "15.19"
   ]
  },
  {
   "cve": "CVE-2026-18447",
   "summary": "PostgreSQL output parameter type confusion executes arbitrary code",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-18408",
   "summary": "PostgreSQL psql \\unrestrict lets superuser of pg_dump origin server execute arbitrary code in psql client",
   "severity": "high",
   "component": "client",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.6",
    "17.11",
    "16.15",
    "15.19"
   ]
  },
  {
   "cve": "CVE-2026-18024",
   "summary": "PostgreSQL ascii() function reads past end of buffer",
   "severity": "medium",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.6",
    "17.11",
    "16.15",
    "15.19"
   ]
  },
  {
   "cve": "CVE-2026-16241",
   "summary": "PostgreSQL ECPG integer underflow can crash the client",
   "severity": "low",
   "component": "client",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.6",
    "17.11",
    "16.15",
    "15.19"
   ]
  },
  {
   "cve": "CVE-2026-16240",
   "summary": "PostgreSQL pg_basebackup can use backup manifest content as a format string",
   "severity": "low",
   "component": "client",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-16239",
   "summary": "PostgreSQL type confusion in cursor CLOSE + DECLARE executes arbitrary code",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.6",
    "17.11",
    "16.15",
    "15.19"
   ]
  },
  {
   "cve": "CVE-2026-16238",
   "summary": "PostgreSQL type confusion in pg_restore_attribute_stats() executes arbitrary code",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    }
   ],
   "fixedIn": [
    "18.6"
   ]
  },
  {
   "cve": "CVE-2026-16237",
   "summary": "PostgreSQL INSERT ... ON CONFLICT can read or modify rows despite auto-updatable view WHERE condition",
   "severity": "medium",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-15742",
   "summary": "PostgreSQL fuzzystrmatch writes effectively-arbitrary addresses, via integer wraparound",
   "severity": "high",
   "component": "contrib module",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.6",
    "17.11",
    "16.15",
    "15.19"
   ]
  },
  {
   "cve": "CVE-2026-15741",
   "summary": "PostgreSQL expression deparse allows SQL injection via EXTRACT argument",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.6",
    "17.11",
    "16.15",
    "15.19"
   ]
  },
  {
   "cve": "CVE-2026-14681",
   "summary": "PostgreSQL improper enforcement of GSSAPI encryption when coupled with SSL",
   "severity": "medium",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    }
   ],
   "fixedIn": [
    "18.6",
    "17.11"
   ]
  },
  {
   "cve": "CVE-2026-14680",
   "summary": "PostgreSQL type confusion via \"internal\" arguments",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.6",
    "17.11",
    "16.15",
    "15.19"
   ]
  },
  {
   "cve": "CVE-2026-14679",
   "summary": "PostgreSQL stack buffer overflow in argument match writes 0x0 and 0x1 to server memory",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.6",
    "17.11",
    "16.15",
    "15.19"
   ]
  },
  {
   "cve": "CVE-2026-14678",
   "summary": "PostgreSQL pg_trgm picksplit reads past end of buffer",
   "severity": "medium",
   "component": "contrib module",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.6",
    "17.11",
    "16.15",
    "15.19"
   ]
  },
  {
   "cve": "CVE-2026-14677",
   "summary": "PostgreSQL 32-bit pltcl and plperl undersize allocations, via integer wraparound",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.6",
    "17.11",
    "16.15",
    "15.19"
   ]
  },
  {
   "cve": "CVE-2026-14676",
   "summary": "PostgreSQL pg_stat_statements heap buffer overflow executes arbitrary code",
   "severity": "high",
   "component": "contrib module",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    }
   ],
   "fixedIn": [
    "18.6"
   ]
  },
  {
   "cve": "CVE-2026-14673",
   "summary": "PostgreSQL amcheck does not clear untrusted search path",
   "severity": "low",
   "component": "contrib module",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.6",
    "16.15",
    "15.19"
   ]
  },
  {
   "cve": "CVE-2026-14672",
   "summary": "PostgreSQL observable response discrepancy with non-default scram_iterations provides user existence oracle",
   "severity": "medium",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    }
   ],
   "fixedIn": [
    "18.6",
    "17.11",
    "16.15"
   ]
  },
  {
   "cve": "CVE-2026-14671",
   "summary": "PostgreSQL refint plan cache type confusion executes arbitrary code",
   "severity": "high",
   "component": "contrib module",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.6",
    "17.11",
    "16.15",
    "15.19"
   ]
  },
  {
   "cve": "CVE-2026-14670",
   "summary": "PostgreSQL plperl tied object heap buffer overflow executes arbitrary code",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.6",
    "17.11",
    "16.15",
    "15.19"
   ]
  },
  {
   "cve": "CVE-2026-14669",
   "summary": "PostgreSQL to_char heap buffer overflow executes arbitrary code",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.6",
    "17.11",
    "16.15",
    "15.19"
   ]
  },
  {
   "cve": "CVE-2026-14668",
   "summary": "PostgreSQL ctid type confusion in selectivity estimator discloses derivative of arbitrary read",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.6",
    "17.11",
    "16.15",
    "15.19"
   ]
  },
  {
   "cve": "CVE-2026-14666",
   "summary": "PostgreSQL row security caching disregards role modifications",
   "severity": "medium",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.6",
    "17.11",
    "16.15",
    "15.19"
   ]
  },
  {
   "cve": "CVE-2026-14664",
   "summary": "PostgreSQL regexp heap buffer overflow executes arbitrary code",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.6",
    "17.11",
    "16.15",
    "15.19"
   ]
  },
  {
   "cve": "CVE-2026-14663",
   "summary": "PostgreSQL pgcrypto, for OpenSSL-disabled ciphers, silently encrypts to and decrypts from cleartext",
   "severity": "medium",
   "component": "contrib module",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.6",
    "17.11",
    "16.15",
    "15.19"
   ]
  },
  {
   "cve": "CVE-2026-14662",
   "summary": "PostgreSQL tsvector and tsquery undersize allocations, via integer wraparound",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.6",
    "17.11",
    "16.15",
    "15.19"
   ]
  },
  {
   "cve": "CVE-2026-14661",
   "summary": "PostgreSQL dblink and subscriptions can append to arbitrary files",
   "severity": "high",
   "component": "contrib module",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-6638",
   "summary": "PostgreSQL REFRESH PUBLICATION allows SQL injection via table name",
   "severity": "low",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    }
   ],
   "fixedIn": [
    "18.4",
    "17.10",
    "16.14"
   ]
  },
  {
   "cve": "CVE-2026-6637",
   "summary": "PostgreSQL refint allows stack buffer overflow and SQL injection",
   "severity": "high",
   "component": "contrib module",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.4",
    "17.10",
    "16.14",
    "15.18"
   ]
  },
  {
   "cve": "CVE-2026-6575",
   "summary": "PostgreSQL pg_restore_attribute_stats accepts values that cause query planning to read past end of stats array",
   "severity": "medium",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    }
   ],
   "fixedIn": [
    "18.4"
   ]
  },
  {
   "cve": "CVE-2026-6479",
   "summary": "PostgreSQL SSL/GSS init causes denial of service, via uncontrolled recursion",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.4",
    "17.10",
    "16.14",
    "15.18"
   ]
  },
  {
   "cve": "CVE-2026-6478",
   "summary": "PostgreSQL discloses MD5-hashed passwords via covert timing channel",
   "severity": "medium",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.4",
    "17.10",
    "16.14",
    "15.18"
   ]
  },
  {
   "cve": "CVE-2026-6477",
   "summary": "PostgreSQL libpq lo_* functions let server superuser overwrite client stack memory",
   "severity": "high",
   "component": "client",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.4",
    "17.10",
    "16.14",
    "15.18"
   ]
  },
  {
   "cve": "CVE-2026-6476",
   "summary": "PostgreSQL pg_createsubscriber allows SQL injection via subscription name",
   "severity": "high",
   "component": "client",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    }
   ],
   "fixedIn": [
    "18.4",
    "17.10"
   ]
  },
  {
   "cve": "CVE-2026-6475",
   "summary": "PostgreSQL pg_basebackup and pg_rewind can overwrite unrelated files of origin superuser choice",
   "severity": "high",
   "component": "client",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.4",
    "17.10",
    "16.14",
    "15.18"
   ]
  },
  {
   "cve": "CVE-2026-6474",
   "summary": "PostgreSQL timeofday() can disclose portions of server memory",
   "severity": "medium",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.4",
    "17.10",
    "16.14",
    "15.18"
   ]
  },
  {
   "cve": "CVE-2026-6473",
   "summary": "PostgreSQL server undersizes allocations, via integer wraparound",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.4",
    "17.10",
    "16.14",
    "15.18"
   ]
  },
  {
   "cve": "CVE-2026-6472",
   "summary": "PostgreSQL CREATE TYPE does not check multirange schema CREATE privilege",
   "severity": "medium",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.4",
    "17.10",
    "16.14",
    "15.18"
   ]
  },
  {
   "cve": "CVE-2026-6471",
   "summary": "PostgreSQL logical decoding can dlopen arbitrary file",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.6",
    "17.11",
    "16.15",
    "15.19"
   ]
  },
  {
   "cve": "CVE-2026-6470",
   "summary": "PostgreSQL fails to check type USAGE privilege",
   "severity": "medium",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.6",
    "17.11",
    "16.15",
    "15.19"
   ]
  },
  {
   "cve": "CVE-2026-6469",
   "summary": "PostgreSQL ALTER TABLE ALTER TYPE resets extended statistics ownership",
   "severity": "low",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.6",
    "17.11",
    "16.15",
    "15.19"
   ]
  },
  {
   "cve": "CVE-2026-6467",
   "summary": "PostgreSQL extension script schema mishandling executes arbitrary SQL",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-6464",
   "summary": "PostgreSQL psql COPY FROM STDIN early failure processes data lines as psql commands",
   "severity": "high",
   "component": "client",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.6",
    "17.11",
    "16.15",
    "15.19"
   ]
  },
  {
   "cve": "CVE-2026-6460",
   "summary": "PostgreSQL type confusion after ALTER ... SET DATA TYPE executes arbitrary code",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.7",
    "17.12",
    "16.16",
    "15.20"
   ]
  },
  {
   "cve": "CVE-2026-2007",
   "summary": "PostgreSQL pg_trgm heap buffer overflow writes pattern onto server memory",
   "severity": "high",
   "component": "contrib module",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    }
   ],
   "fixedIn": [
    "18.2"
   ]
  },
  {
   "cve": "CVE-2026-2006",
   "summary": "PostgreSQL missing validation of multibyte character length executes arbitrary code",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.2",
    "17.8",
    "16.12",
    "15.16"
   ]
  },
  {
   "cve": "CVE-2026-2005",
   "summary": "PostgreSQL pgcrypto heap buffer overflow executes arbitrary code",
   "severity": "high",
   "component": "contrib module",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.2",
    "17.8",
    "16.12",
    "15.16"
   ]
  },
  {
   "cve": "CVE-2026-2004",
   "summary": "PostgreSQL intarray missing validation of type of input to selectivity estimator executes arbitrary code",
   "severity": "high",
   "component": "contrib module",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.2",
    "17.8",
    "16.12",
    "15.16"
   ]
  },
  {
   "cve": "CVE-2026-2003",
   "summary": "PostgreSQL oidvector discloses a few bytes of memory",
   "severity": "medium",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.2",
    "17.8",
    "16.12",
    "15.16"
   ]
  },
  {
   "cve": "CVE-2025-12818",
   "summary": "PostgreSQL libpq undersizes allocations, via integer wraparound",
   "severity": "medium",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.1",
    "17.7",
    "16.11",
    "15.15"
   ]
  },
  {
   "cve": "CVE-2025-12817",
   "summary": "PostgreSQL CREATE STATISTICS does not check for schema CREATE privilege",
   "severity": "low",
   "component": "core server",
   "vulnerable": [
    {
     "from": "18.0",
     "to": "18.999"
    },
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "18.1",
    "17.7",
    "16.11",
    "15.15"
   ]
  },
  {
   "cve": "CVE-2025-8715",
   "summary": "PostgreSQL pg_dump newline in object name executes arbitrary code in psql client and in restore target server",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "17.6",
    "16.10",
    "15.14"
   ]
  },
  {
   "cve": "CVE-2025-8714",
   "summary": "PostgreSQL pg_dump lets superuser of origin server execute arbitrary code in psql client",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "17.6",
    "16.10",
    "15.14"
   ]
  },
  {
   "cve": "CVE-2025-8713",
   "summary": "PostgreSQL optimizer statistics can expose sampled data within a view, partition, or child table",
   "severity": "low",
   "component": "core server",
   "vulnerable": [
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "17.6",
    "16.10",
    "15.14"
   ]
  },
  {
   "cve": "CVE-2025-4207",
   "summary": "PostgreSQL GB18030 encoding validation can read one byte past end of allocation for text that fails validation",
   "severity": "medium",
   "component": "core server",
   "vulnerable": [
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "17.5",
    "16.9",
    "15.13"
   ]
  },
  {
   "cve": "CVE-2025-1094",
   "summary": "PostgreSQL quoting APIs miss neutralizing quoting syntax in text that fails encoding validation",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "17.3",
    "16.7",
    "15.11"
   ]
  },
  {
   "cve": "CVE-2024-10979",
   "summary": "PostgreSQL PL/Perl environment variable changes execute arbitrary code",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "17.1",
    "16.5",
    "15.9"
   ]
  },
  {
   "cve": "CVE-2024-10978",
   "summary": "PostgreSQL SET ROLE, SET SESSION AUTHORIZATION reset to wrong user ID",
   "severity": "medium",
   "component": "core server",
   "vulnerable": [
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "17.1",
    "16.5",
    "15.9"
   ]
  },
  {
   "cve": "CVE-2024-10977",
   "summary": "PostgreSQL libpq retains an error message from man-in-the-middle",
   "severity": "low",
   "component": "client",
   "vulnerable": [
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "17.1",
    "16.5",
    "15.9"
   ]
  },
  {
   "cve": "CVE-2024-10976",
   "summary": "PostgreSQL row security below e.g. subqueries disregards user ID changes",
   "severity": "medium",
   "component": "core server",
   "vulnerable": [
    {
     "from": "17.0",
     "to": "17.999"
    },
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "17.1",
    "16.5",
    "15.9"
   ]
  },
  {
   "cve": "CVE-2024-7348",
   "summary": "PostgreSQL relation replacement during pg_dump executes arbitrary SQL",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "16.4",
    "15.8"
   ]
  },
  {
   "cve": "CVE-2024-4317",
   "summary": "Restrict visibility of \"pg_stats_ext\" and \"pg_stats_ext_exprs\" entries to the table owner",
   "severity": "low",
   "component": "core server",
   "vulnerable": [
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "16.3",
    "15.7"
   ]
  },
  {
   "cve": "CVE-2024-0985",
   "summary": "PostgreSQL non-owner REFRESH MATERIALIZED VIEW CONCURRENTLY executes arbitrary SQL",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "16.2",
    "15.6"
   ]
  },
  {
   "cve": "CVE-2023-39418",
   "summary": "MERGE fails to enforce UPDATE or SELECT row security policies",
   "severity": "low",
   "component": "core server",
   "vulnerable": [
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "15.4"
   ]
  },
  {
   "cve": "CVE-2023-39417",
   "summary": "Extension script @substitutions@ within quoting allow SQL injection",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "15.4"
   ]
  },
  {
   "cve": "CVE-2023-5870",
   "summary": "Role \"pg_signal_backend\" can signal certain superuser processes",
   "severity": "low",
   "component": "core server",
   "vulnerable": [
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "16.1",
    "15.5"
   ]
  },
  {
   "cve": "CVE-2023-5869",
   "summary": "Buffer overrun from integer overflow in array modification",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "16.1",
    "15.5"
   ]
  },
  {
   "cve": "CVE-2023-5868",
   "summary": "Memory disclosure in aggregate function calls",
   "severity": "medium",
   "component": "core server",
   "vulnerable": [
    {
     "from": "16.0",
     "to": "16.999"
    },
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "16.1",
    "15.5"
   ]
  },
  {
   "cve": "CVE-2023-2455",
   "summary": "Row security policies disregard user ID changes after inlining",
   "severity": "medium",
   "component": "core server",
   "vulnerable": [
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "15.3"
   ]
  },
  {
   "cve": "CVE-2023-2454",
   "summary": "CREATE SCHEMA ... schema_element defeats protective search_path changes",
   "severity": "high",
   "component": "core server",
   "vulnerable": [
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "15.3"
   ]
  },
  {
   "cve": "CVE-2022-41862",
   "summary": "Client memory disclosure when connecting, with Kerberos, to modified server",
   "severity": "low",
   "component": "client",
   "vulnerable": [
    {
     "from": "15.0",
     "to": "15.999"
    }
   ],
   "fixedIn": [
    "15.2"
   ]
  }
 ]
}
"""#
}
