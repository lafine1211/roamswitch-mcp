// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.15 (build 251).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
// GENERATED from roamswitch-linux crates/roamswitch-core/data/upstream_advisories_nginx.json
// (scripts/gen_upstream_advisory_nginx.py, nginx.org's advisory page). The embedded map the container version check uses
// until a signed one is installed by PackageCveMapUpdater. Do not edit by hand: regenerate it from the Linux repository.
// The map goes stale (nginx.org publishes every few weeks): docs/stale_data_registry.json in lafine-web names it.

import Foundation

extension UpstreamAdvisoryMap {
    static let embeddedNginxJSON = #"""
{
 "schema": 1,
 "product": "nginx",
 "versionEnv": "NGINX_VERSION",
 "source": "https://nginx.org/en/security_advisories.html",
 "mapVersion": "2026-11-25",
 "advisories": [
  {
   "cve": "CVE-2026-132779",
   "summary": "Excessive CPU usage in TLS 1.3 with ssl_early_data",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "1.21.4",
     "to": "1.31.9"
    }
   ],
   "fixedIn": [
    "1.31.10",
    "1.30.8"
   ]
  },
  {
   "cve": "CVE-2026-123634",
   "summary": "Use-after-free during response processing in resolver",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "0.6.18",
     "to": "1.31.8"
    }
   ],
   "fixedIn": [
    "1.31.9",
    "1.30.7"
   ]
  },
  {
   "cve": "CVE-2026-123007",
   "summary": "Memory corruption in HTTP/2 flow control",
   "severity": "major",
   "vulnerable": [
    {
     "from": "1.9.5",
     "to": "1.31.8"
    }
   ],
   "fixedIn": [
    "1.31.9",
    "1.30.7"
   ]
  },
  {
   "cve": "CVE-2026-121810",
   "summary": "Use-after-free in HTTP/3",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "1.25.0",
     "to": "1.31.8"
    }
   ],
   "fixedIn": [
    "1.31.9",
    "1.30.7"
   ]
  },
  {
   "cve": "CVE-2026-123633",
   "summary": "Use-after-free in HTTP/2",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "1.19.7",
     "to": "1.31.8"
    }
   ],
   "fixedIn": [
    "1.31.9",
    "1.30.7"
   ]
  },
  {
   "cve": "CVE-2026-118899",
   "summary": "Infinite loop while reading client request body over TLS 1.3",
   "severity": "major",
   "vulnerable": [
    {
     "from": "1.13.0",
     "to": "1.31.8"
    }
   ],
   "fixedIn": [
    "1.31.9",
    "1.30.7"
   ]
  },
  {
   "cve": "CVE-2026-113425",
   "summary": "Use-after-free in mail proxy module",
   "severity": "major",
   "vulnerable": [
    {
     "from": "0.5.33",
     "to": "1.31.8"
    }
   ],
   "fixedIn": [
    "1.31.9",
    "1.30.7"
   ]
  },
  {
   "cve": "CVE-2026-120993",
   "summary": "NULL pointer dereference when using PROXY protocol version 2",
   "severity": "minor",
   "vulnerable": [
    {
     "from": "1.31.4",
     "to": "1.31.8"
    }
   ],
   "fixedIn": [
    "1.31.9"
   ]
  },
  {
   "cve": "CVE-2026-125283",
   "summary": "Buffer overflow when using alias with try_files",
   "severity": "minor",
   "vulnerable": [
    {
     "from": "0.9.6",
     "to": "1.31.8"
    }
   ],
   "fixedIn": [
    "1.31.9",
    "1.30.7"
   ]
  },
  {
   "cve": "CVE-2026-120967",
   "summary": "SNI bypass when using client certificate validation in stream",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "1.25.5",
     "to": "1.31.8"
    }
   ],
   "fixedIn": [
    "1.31.9",
    "1.30.7"
   ]
  },
  {
   "cve": "CVE-2026-123640",
   "summary": "Insufficient validation in stream ssl_preread module",
   "severity": "minor",
   "vulnerable": [
    {
     "from": "1.15.2",
     "to": "1.31.8"
    }
   ],
   "fixedIn": [
    "1.31.9",
    "1.30.7"
   ]
  },
  {
   "cve": "CVE-2026-15176",
   "summary": "Buffer overflow when using alias with rewrite",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "0.1.29",
     "to": "1.31.6"
    }
   ],
   "fixedIn": [
    "1.31.7",
    "1.30.6"
   ]
  },
  {
   "cve": "CVE-2026-93479",
   "summary": "Buffer overflow in script evaluation",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "1.31.2",
     "to": "1.31.6"
    },
    {
     "from": "1.30.0",
     "to": "1.30.5"
    }
   ],
   "fixedIn": [
    "1.31.7",
    "1.30.6"
   ]
  },
  {
   "cve": "CVE-2026-95101",
   "summary": "Request body injection in HTTP/3",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "1.25.0",
     "to": "1.31.6"
    }
   ],
   "fixedIn": [
    "1.31.7",
    "1.30.6"
   ]
  },
  {
   "cve": "CVE-2026-97629",
   "summary": "Session forgery when using TLS session tickets",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "1.23.2",
     "to": "1.31.6"
    }
   ],
   "fixedIn": [
    "1.31.7",
    "1.30.6"
   ]
  },
  {
   "cve": "CVE-2026-97205",
   "summary": "Use-after-free when using asynchronous file I/O (AIO)",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "0.8.11",
     "to": "1.31.6"
    }
   ],
   "fixedIn": [
    "1.31.7",
    "1.30.6"
   ]
  },
  {
   "cve": "CVE-2026-90439",
   "summary": "Buffer overflow when using ngx_http_v3_module",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "1.29.2",
     "to": "1.31.5"
    }
   ],
   "fixedIn": [
    "1.31.6",
    "1.30.5"
   ]
  },
  {
   "cve": "CVE-2026-42533",
   "summary": "Buffer overflow when using map and regex",
   "severity": "major",
   "vulnerable": [
    {
     "from": "0.9.6",
     "to": "1.31.2"
    }
   ],
   "fixedIn": [
    "1.31.3",
    "1.30.4"
   ]
  },
  {
   "cve": "CVE-2026-60005",
   "summary": "Memory disclosure when using ngx_http_slice_module",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "1.15.8",
     "to": "1.31.2"
    }
   ],
   "fixedIn": [
    "1.31.3",
    "1.30.4"
   ]
  },
  {
   "cve": "CVE-2026-56434",
   "summary": "Use-after-free when using ngx_http_ssi_module",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "0.8.11",
     "to": "1.31.2"
    }
   ],
   "fixedIn": [
    "1.31.3",
    "1.30.4"
   ]
  },
  {
   "cve": "CVE-2026-42530",
   "summary": "Use-after-free in HTTP/3",
   "severity": "major",
   "vulnerable": [
    {
     "from": "1.31.0",
     "to": "1.31.1"
    }
   ],
   "fixedIn": [
    "1.31.2"
   ]
  },
  {
   "cve": "CVE-2026-42055",
   "summary": "Buffer overflow in the ngx_http_proxy_v2_module and ngx_http_grpc_module",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "1.13.10",
     "to": "1.31.1"
    }
   ],
   "fixedIn": [
    "1.31.2",
    "1.30.3"
   ]
  },
  {
   "cve": "CVE-2026-48142",
   "summary": "Buffer overread in the ngx_http_charset_module",
   "severity": "low",
   "vulnerable": [
    {
     "from": "0.3.50",
     "to": "1.31.1"
    }
   ],
   "fixedIn": [
    "1.31.2",
    "1.30.3"
   ]
  },
  {
   "cve": "CVE-2026-9256",
   "summary": "Buffer overflow in the ngx_http_rewrite_module",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "0.1.17",
     "to": "1.31.0"
    }
   ],
   "fixedIn": [
    "1.31.1",
    "1.30.2"
   ]
  },
  {
   "cve": "CVE-2026-42926",
   "summary": "HTTP/2 request injection in the ngx_http_proxy_module",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "1.29.4",
     "to": "1.30.0"
    }
   ],
   "fixedIn": [
    "1.31.0",
    "1.30.1"
   ]
  },
  {
   "cve": "CVE-2026-42945",
   "summary": "Buffer overflow in the ngx_http_rewrite_module",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "0.6.27",
     "to": "1.30.0"
    }
   ],
   "fixedIn": [
    "1.31.0",
    "1.30.1"
   ]
  },
  {
   "cve": "CVE-2026-42946",
   "summary": "Buffer overread in the ngx_http_scgi_module and ngx_http_uwsgi_module",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "0.8.42",
     "to": "1.30.0"
    }
   ],
   "fixedIn": [
    "1.31.0",
    "1.30.1"
   ]
  },
  {
   "cve": "CVE-2026-42934",
   "summary": "Buffer overread in the ngx_http_charset_module",
   "severity": "low",
   "vulnerable": [
    {
     "from": "0.3.50",
     "to": "1.30.0"
    }
   ],
   "fixedIn": [
    "1.31.0",
    "1.30.1"
   ]
  },
  {
   "cve": "CVE-2026-40460",
   "summary": "HTTP/3 address spoofing",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "1.25.0",
     "to": "1.30.0"
    }
   ],
   "fixedIn": [
    "1.31.0",
    "1.30.1"
   ]
  },
  {
   "cve": "CVE-2026-40701",
   "summary": "resolver use-after-free in OCSP",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "1.19.0",
     "to": "1.30.0"
    }
   ],
   "fixedIn": [
    "1.31.0",
    "1.30.1"
   ]
  },
  {
   "cve": "CVE-2026-27654",
   "summary": "Buffer overflow in ngx_http_dav_module",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "0.5.13",
     "to": "1.29.6"
    }
   ],
   "fixedIn": [
    "1.29.7",
    "1.28.3"
   ]
  },
  {
   "cve": "CVE-2026-27784",
   "summary": "Buffer overflow in the ngx_http_mp4_module",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "1.1.19",
     "to": "1.29.6"
    }
   ],
   "fixedIn": [
    "1.29.7",
    "1.28.3"
   ]
  },
  {
   "cve": "CVE-2026-32647",
   "summary": "Buffer overflow in the ngx_http_mp4_module",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "1.1.19",
     "to": "1.29.6"
    }
   ],
   "fixedIn": [
    "1.29.7",
    "1.28.3"
   ]
  },
  {
   "cve": "CVE-2026-27651",
   "summary": "NULL pointer dereference while using CRAM-MD5 or APOP",
   "severity": "low",
   "vulnerable": [
    {
     "from": "0.5.15",
     "to": "1.29.6"
    }
   ],
   "fixedIn": [
    "1.29.7",
    "1.28.3"
   ]
  },
  {
   "cve": "CVE-2026-28753",
   "summary": "Injection in auth_http and XCLIENT",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "0.6.27",
     "to": "1.29.6"
    }
   ],
   "fixedIn": [
    "1.29.7",
    "1.28.3"
   ]
  },
  {
   "cve": "CVE-2026-28755",
   "summary": "OCSP result bypass in stream",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "1.27.2",
     "to": "1.29.6"
    }
   ],
   "fixedIn": [
    "1.29.7",
    "1.28.3"
   ]
  },
  {
   "cve": "CVE-2026-1642",
   "summary": "SSL upstream injection",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "1.3.0",
     "to": "1.29.4"
    }
   ],
   "fixedIn": [
    "1.29.5",
    "1.28.2"
   ]
  },
  {
   "cve": "CVE-2025-53859",
   "summary": "Buffer overread in the ngx_mail_smtp_module",
   "severity": "low",
   "vulnerable": [
    {
     "from": "0.7.22",
     "to": "1.29.0"
    }
   ],
   "fixedIn": [
    "1.29.1"
   ]
  },
  {
   "cve": "CVE-2025-23419",
   "summary": "SSL session reuse vulnerability",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "1.11.4",
     "to": "1.27.3"
    }
   ],
   "fixedIn": [
    "1.27.4",
    "1.26.3"
   ]
  },
  {
   "cve": "CVE-2024-7347",
   "summary": "Buffer overread in the ngx_http_mp4_module",
   "severity": "low",
   "vulnerable": [
    {
     "from": "1.5.13",
     "to": "1.27.0"
    }
   ],
   "fixedIn": [
    "1.27.1",
    "1.26.2"
   ]
  },
  {
   "cve": "CVE-2024-32760",
   "summary": "Buffer overwrite in HTTP/3",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "1.25.0",
     "to": "1.25.5"
    },
    {
     "from": "1.26.0",
     "to": "1.26.0"
    }
   ],
   "fixedIn": [
    "1.27.0",
    "1.26.1"
   ]
  },
  {
   "cve": "CVE-2024-31079",
   "summary": "Stack overflow and use-after-free in HTTP/3",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "1.25.0",
     "to": "1.25.5"
    },
    {
     "from": "1.26.0",
     "to": "1.26.0"
    }
   ],
   "fixedIn": [
    "1.27.0",
    "1.26.1"
   ]
  },
  {
   "cve": "CVE-2024-35200",
   "summary": "NULL pointer dereference in HTTP/3",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "1.25.0",
     "to": "1.25.5"
    },
    {
     "from": "1.26.0",
     "to": "1.26.0"
    }
   ],
   "fixedIn": [
    "1.27.0",
    "1.26.1"
   ]
  },
  {
   "cve": "CVE-2024-34161",
   "summary": "Memory disclosure in HTTP/3",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "1.25.0",
     "to": "1.25.5"
    },
    {
     "from": "1.26.0",
     "to": "1.26.0"
    }
   ],
   "fixedIn": [
    "1.27.0",
    "1.26.1"
   ]
  },
  {
   "cve": "CVE-2024-24989",
   "summary": "NULL pointer dereference in HTTP/3",
   "severity": "major",
   "vulnerable": [
    {
     "from": "1.25.3",
     "to": "1.25.3"
    }
   ],
   "fixedIn": [
    "1.25.4"
   ]
  },
  {
   "cve": "CVE-2024-24990",
   "summary": "Use-after-free in HTTP/3",
   "severity": "major",
   "vulnerable": [
    {
     "from": "1.25.0",
     "to": "1.25.3"
    }
   ],
   "fixedIn": [
    "1.25.4"
   ]
  },
  {
   "cve": "CVE-2022-41741",
   "summary": "Memory corruption in the ngx_http_mp4_module",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "1.1.3",
     "to": "1.23.1"
    },
    {
     "from": "1.0.7",
     "to": "1.0.15"
    }
   ],
   "fixedIn": [
    "1.23.2",
    "1.22.1"
   ]
  },
  {
   "cve": "CVE-2022-41742",
   "summary": "Memory disclosure in the ngx_http_mp4_module",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "1.1.3",
     "to": "1.23.1"
    },
    {
     "from": "1.0.7",
     "to": "1.0.15"
    }
   ],
   "fixedIn": [
    "1.23.2",
    "1.22.1"
   ]
  },
  {
   "cve": "CVE-2021-23017",
   "summary": "1-byte memory overwrite in resolver",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "0.6.18",
     "to": "1.20.0"
    }
   ],
   "fixedIn": [
    "1.21.0",
    "1.20.1"
   ]
  },
  {
   "cve": "CVE-2019-9511",
   "summary": "Excessive CPU usage in HTTP/2 with small window updates",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "1.9.5",
     "to": "1.17.2"
    }
   ],
   "fixedIn": [
    "1.17.3",
    "1.16.1"
   ]
  },
  {
   "cve": "CVE-2019-9513",
   "summary": "Excessive CPU usage in HTTP/2 with priority changes",
   "severity": "low",
   "vulnerable": [
    {
     "from": "1.9.5",
     "to": "1.17.2"
    }
   ],
   "fixedIn": [
    "1.17.3",
    "1.16.1"
   ]
  },
  {
   "cve": "CVE-2019-9516",
   "summary": "Excessive memory usage in HTTP/2 with zero length headers",
   "severity": "low",
   "vulnerable": [
    {
     "from": "1.9.5",
     "to": "1.17.2"
    }
   ],
   "fixedIn": [
    "1.17.3",
    "1.16.1"
   ]
  },
  {
   "cve": "CVE-2018-16843",
   "summary": "Excessive memory usage in HTTP/2",
   "severity": "low",
   "vulnerable": [
    {
     "from": "1.9.5",
     "to": "1.15.5"
    }
   ],
   "fixedIn": [
    "1.15.6",
    "1.14.1"
   ]
  },
  {
   "cve": "CVE-2018-16844",
   "summary": "Excessive CPU usage in HTTP/2",
   "severity": "low",
   "vulnerable": [
    {
     "from": "1.9.5",
     "to": "1.15.5"
    }
   ],
   "fixedIn": [
    "1.15.6",
    "1.14.1"
   ]
  },
  {
   "cve": "CVE-2018-16845",
   "summary": "Memory disclosure in the ngx_http_mp4_module",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "1.1.3",
     "to": "1.15.5"
    },
    {
     "from": "1.0.7",
     "to": "1.0.15"
    }
   ],
   "fixedIn": [
    "1.15.6",
    "1.14.1"
   ]
  },
  {
   "cve": "CVE-2017-7529",
   "summary": "Integer overflow in the range filter",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "0.5.6",
     "to": "1.13.2"
    }
   ],
   "fixedIn": [
    "1.13.3",
    "1.12.1"
   ]
  },
  {
   "cve": "CVE-2016-4450",
   "summary": "NULL pointer dereference while writing client request body",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "1.3.9",
     "to": "1.11.0"
    }
   ],
   "fixedIn": [
    "1.11.1",
    "1.10.1"
   ]
  },
  {
   "cve": "CVE-2016-0742",
   "summary": "Invalid pointer dereference in resolver",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "0.6.18",
     "to": "1.9.9"
    }
   ],
   "fixedIn": [
    "1.9.10",
    "1.8.1"
   ]
  },
  {
   "cve": "CVE-2016-0746",
   "summary": "Use-after-free during CNAME response processing in resolver",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "0.6.18",
     "to": "1.9.9"
    }
   ],
   "fixedIn": [
    "1.9.10",
    "1.8.1"
   ]
  },
  {
   "cve": "CVE-2016-0747",
   "summary": "Insufficient limits of CNAME resolution in resolver",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "0.6.18",
     "to": "1.9.9"
    }
   ],
   "fixedIn": [
    "1.9.10",
    "1.8.1"
   ]
  },
  {
   "cve": "CVE-2014-3616",
   "summary": "SSL session reuse vulnerability",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "0.5.6",
     "to": "1.7.4"
    }
   ],
   "fixedIn": [
    "1.7.5",
    "1.6.2"
   ]
  },
  {
   "cve": "CVE-2014-3556",
   "summary": "STARTTLS command injection",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "1.5.6",
     "to": "1.7.3"
    }
   ],
   "fixedIn": [
    "1.7.4",
    "1.6.1"
   ]
  },
  {
   "cve": "CVE-2014-0133",
   "summary": "SPDY heap buffer overflow",
   "severity": "major",
   "vulnerable": [
    {
     "from": "1.3.15",
     "to": "1.5.11"
    }
   ],
   "fixedIn": [
    "1.5.12",
    "1.4.7"
   ]
  },
  {
   "cve": "CVE-2014-0088",
   "summary": "SPDY memory corruption",
   "severity": "major",
   "vulnerable": [
    {
     "from": "1.5.10",
     "to": "1.5.10"
    }
   ],
   "fixedIn": [
    "1.5.11"
   ]
  },
  {
   "cve": "CVE-2013-4547",
   "summary": "Request line parsing vulnerability",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "0.8.41",
     "to": "1.5.6"
    }
   ],
   "fixedIn": [
    "1.5.7",
    "1.4.4"
   ]
  },
  {
   "cve": "CVE-2013-2070",
   "summary": "Memory disclosure with specially crafted HTTP backend responses",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "1.1.4",
     "to": "1.2.8"
    },
    {
     "from": "1.3.9",
     "to": "1.4.0"
    }
   ],
   "fixedIn": [
    "1.5.0",
    "1.4.1",
    "1.2.9"
   ]
  },
  {
   "cve": "CVE-2013-2028",
   "summary": "Stack-based buffer overflow with specially crafted request",
   "severity": "major",
   "vulnerable": [
    {
     "from": "1.3.9",
     "to": "1.4.0"
    }
   ],
   "fixedIn": [
    "1.5.0",
    "1.4.1"
   ]
  },
  {
   "cve": "CVE-2012-2089",
   "summary": "Buffer overflow in the ngx_http_mp4_module",
   "severity": "major",
   "vulnerable": [
    {
     "from": "1.1.3",
     "to": "1.1.18"
    },
    {
     "from": "1.0.7",
     "to": "1.0.14"
    }
   ],
   "fixedIn": [
    "1.1.19",
    "1.0.15"
   ]
  },
  {
   "cve": "CVE-2012-1180",
   "summary": "Memory disclosure with specially crafted backend responses",
   "severity": "major",
   "vulnerable": [
    {
     "from": "0.1.0",
     "to": "1.1.16"
    }
   ],
   "fixedIn": [
    "1.1.17",
    "1.0.14"
   ]
  },
  {
   "cve": "CVE-2011-4315",
   "summary": "Buffer overflow in resolver",
   "severity": "medium",
   "vulnerable": [
    {
     "from": "0.6.18",
     "to": "1.1.7"
    }
   ],
   "fixedIn": [
    "1.1.8",
    "1.0.10"
   ]
  },
  {
   "cve": "CVE-2009-3555",
   "summary": "The renegotiation vulnerability in SSL protocol",
   "severity": "major",
   "vulnerable": [
    {
     "from": "0.1.0",
     "to": "0.8.22"
    }
   ],
   "fixedIn": [
    "0.8.23",
    "0.7.64"
   ]
  },
  {
   "cve": "CVE-2009-3898",
   "summary": "Directory traversal vulnerability",
   "severity": "minor",
   "vulnerable": [
    {
     "from": "0.1.0",
     "to": "0.8.16"
    }
   ],
   "fixedIn": [
    "0.8.17",
    "0.7.63"
   ]
  },
  {
   "cve": "CVE-2009-2629",
   "summary": "Buffer underflow vulnerability",
   "severity": "major",
   "vulnerable": [
    {
     "from": "0.1.0",
     "to": "0.8.14"
    }
   ],
   "fixedIn": [
    "0.8.15",
    "0.7.62",
    "0.6.39",
    "0.5.38"
   ]
  },
  {
   "cve": "CVE-2009-3896",
   "summary": "Null pointer dereference vulnerability",
   "severity": "major",
   "vulnerable": [
    {
     "from": "0.1.0",
     "to": "0.8.13"
    }
   ],
   "fixedIn": [
    "0.8.14",
    "0.7.62",
    "0.6.39",
    "0.5.38"
   ]
  }
 ]
}
"""#
}
