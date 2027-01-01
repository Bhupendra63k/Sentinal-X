from contextlib import asynccontextmanager
import logging
import os
from datetime import datetime,timezone
from pathlib import Path
import secrets
import uuid
from uuid import UUID
from scanners.web.gobuster.gobuster_scanner import GobusterScanner
from scanners.auth.hydra.hydra_scanner import HydraScanner
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse
from sqlalchemy.orm import Session
from backend.db import get_db, init_db
from importlib import import_module

logger = logging.getLogger(__name__)

try:
    CredentialScanner = import_module(
        "scanners.credential_security.hash_identifier.credential_scanner"
    ).CredentialScanner
except Exception:
    logger.exception("Failed to import CredentialScanner")
    CredentialScanner = None
from backend.scan_repository import ScanRepository
from backend.scanner_registry import get_scanner_metadata
from backend.scanner_target_validation import validate_scanner_target
from backend.schemas import CredentialScanRequest, FullScanRequest, ScanRequest
from core.scan_orchestrator import ScanOrchestrator
from core.scanner_manager import ScannerManager
from core.target_normalizer import TargetNormalizer
from history.scan_history import ScanHistory
from scanners.enumeration.enum4linux.enum4linux_scanner import Enum4linuxScanner
from scanners.network.hping3.hping3_scanner import Hping3Scanner
from scanners.network.tcpdump.tcpdump_scanner import TcpdumpScanner
from scanners.reconnaissance.Nikto.nikto_scanner import NiktoScanner
from scanners.reconnaissance.nmap.nmap_scanner import NmapScanner
from scanners.reconnaissance.nuclei.nuclei_scanner import NucleiScanner
from scanners.reconnaissance.whatweb.whatweb_scanner import WhatwebScanner

# ---------------------------------------------------------
# Logging & Configuration
# ---------------------------------------------------------

CREDENTIAL_INPUT_DIR = (
    Path(__file__).resolve().parents[1] / "data" / "credential_inputs"
)
ENVELOPE_KEYS = {"scanner", "scan_type", "target"}


# ---------------------------------------------------------
# Security & Helpers
# ---------------------------------------------------------
def require_api_key(
    api_key: str | None = Header(default=None, alias="X-API-KEY"),
) -> None:
    expected_key = os.getenv("SENTINALX_API_KEY")
    if not expected_key:
        raise HTTPException(
            status_code=503,
            detail="API authentication is not configured.",
        )
    if not api_key or not secrets.compare_digest(api_key, expected_key):
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing API key.",
        )


def validate_credential_input_path(file_path: str | None, label: str) -> str | None:
    if file_path is None:
        return None

    CREDENTIAL_INPUT_DIR.mkdir(parents=True, exist_ok=True)
    try:
        resolved_path = Path(file_path).resolve()
        allowed_directory = CREDENTIAL_INPUT_DIR.resolve()

        if not resolved_path.is_relative_to(allowed_directory):
            raise HTTPException(
                status_code=400,
                detail=f"{label} must be inside the credential input directory.",
            )
        return str(resolved_path)
    except (OSError, ValueError, RuntimeError):
        raise HTTPException(status_code=400, detail=f"Invalid {label} path.")
HASH_PRIORITY_SCORES = {
    "MD5": 92,
    "NTLM": 92,
    "MD4": 78,
    "LM": 78,
    "SHA-1": 85,
    "SHA-256": 85,
    "SHA-512": 85,
}


def _compact_hash_identification_result(result: dict, limit: int = 5) -> dict:
    findings = result.get("findings") or []
    ranked = []

    for f in findings:
        evidence = str(f.get("evidence") or "")
        parts = {}
        for chunk in evidence.split(","):
            if ":" in chunk:
                k, v = chunk.split(":", 1)
                parts[k.strip()] = v.strip()

        hash_type = parts.get("Hash Type") or f.get("finding_id") or "Unknown"
        raw_hc = parts.get("Hashcat", "")
        raw_john = parts.get("John", "")
        hashcat = None if raw_hc in ("", "None") else raw_hc
        john = None if raw_john in ("", "None") else raw_john

        upper = hash_type.upper()
        is_variant = "$" in hash_type or any(
            token in upper for token in ("DOUBLE", "HMAC", "UNICODE", "SALT", "STRTOUPPER")
        )
        score = HASH_PRIORITY_SCORES.get(upper, 24 if is_variant else 52)
        if hashcat:
            score += 4
        if john:
            score += 2

        ranked.append(
            {
                "hash_type": hash_type,
                "match_percent": min(96, score),
                "hashcat": hashcat,
                "john": john,
            }
        )

    ranked.sort(key=lambda item: (-item["match_percent"], item["hash_type"]))
    first = findings[0] if findings else {}

    return {
        "scan_id": result.get("scan_id"),
        "status": result.get("status", "COMPLETED"),
        "duration": result.get("duration", 0),
        "timestamp": result.get("timestamp"),
        "target": first.get("target") or result.get("target"),
        "top_matches": ranked[:limit],
        "recommendation": first.get(
            "recommendation",
            "Verify the hash type and ensure that it is not a sensitive credential.",
        ),
        "error": result.get("error"),
    }

def _strip_envelope_keys(payload: dict) -> dict:
    return {k: v for k, v in payload.items() if k not in ENVELOPE_KEYS}


# ---------------------------------------------------------
# App Initialization & Registry Setup
# ---------------------------------------------------------
@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="SentinalX API",
    version="1.0.0",
    description="API for the SentinalX Modular Security Scanning Framework",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:5173",
        "http://localhost:5173",
        "http://127.0.0.1:3000",
        "http://localhost:3000",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

scanner_manager = ScannerManager()
scanner_manager.register_scanner(NmapScanner())
scanner_manager.register_scanner(NiktoScanner())
scanner_manager.register_scanner(NucleiScanner())
scanner_manager.register_scanner(TcpdumpScanner())
scanner_manager.register_scanner(Hping3Scanner())
scanner_manager.register_scanner(WhatwebScanner())
scanner_manager.register_scanner(Enum4linuxScanner())
scanner_manager.register_scanner(GobusterScanner())
scanner_manager.register_scanner(HydraScanner())
if CredentialScanner is not None:
    scanner_manager.register_scanner(CredentialScanner())
orchestrator = ScanOrchestrator(scanner_manager)
scan_history = ScanHistory()


# ---------------------------------------------------------
# Scanner Metadata Endpoints
# ---------------------------------------------------------
@app.get("/api/v1/scanners")
def get_scanners():
    base_metadata = scanner_manager.get_all_metadata()
    registry_metadata = get_scanner_metadata()
    merged_by_name = {item["name"]: dict(item) for item in base_metadata}

    for reg_item in registry_metadata:
        name = reg_item.get("name")
        if not name:
            continue
        if name in merged_by_name:
            for key, value in reg_item.items():
                if value and not merged_by_name[name].get(key):
                    merged_by_name[name][key] = value
        else:
            merged_by_name[name] = dict(reg_item)

    return {"scanners": list(merged_by_name.values())}


# ---------------------------------------------------------
# Scan Execution Endpoints
# ---------------------------------------------------------
@app.post("/api/v1/scans", dependencies=[Depends(require_api_key)])
def start_scan(request: ScanRequest):
    if request.scanner not in scanner_manager.scanners:
        raise HTTPException(
            status_code=404, detail=f"Scanner '{request.scanner}' not found"
        )
    if request.scanner == "credential_scanner":
        raise HTTPException(
            status_code=400,
            detail="Use /api/v1/credential-scans for credential scanning.",
        )

    scanner_metadata = scanner_manager.get_all_metadata()
    scanner_info = next(
        (s for s in scanner_metadata if s["name"] == request.scanner), None
    )
    scanner_instance = scanner_manager.get_scanner(request.scanner)

    valid_types = set(scanner_info.get("scan_types", []) if scanner_info else [])
    valid_types.update(getattr(scanner_instance, "scan_types", []) or [])
    scan_commands = getattr(scanner_instance, "scan_commands", None)
    if isinstance(scan_commands, dict):
        valid_types.update(scan_commands.keys())

    if scanner_info is None or request.scan_type not in valid_types:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid scan type '{request.scan_type}' for scanner '{request.scanner}'",
        )

    try:
        validated_target = validate_scanner_target(request.scanner, request.target)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    try:
        scan_kwargs = {}
        if getattr(request, "options", None):
            scan_kwargs["options"] = request.options

        raw_result = scanner_manager.start_scan(
            request.scanner, request.scan_type, validated_target, **scan_kwargs
        )
        if not isinstance(raw_result, dict):
            failure_result = {
                "scan_id": str(uuid.uuid4()),
                "status": "FAILED",
                "findings": [],
                "error": "Scanner returned no valid result.",
            }
            history_result = {
                **failure_result,
                "scanner": request.scanner,
                "scan_type": request.scan_type,
                "target": validated_target,
            }
            scan_history.save_scan(history_result)
            return {
                "scanner": request.scanner,
                "scan_type": request.scan_type,
                "target": request.target,
                "result": failure_result,
            }

        clean_result = _strip_envelope_keys(raw_result)
        history_result = {
            **clean_result,
            "scanner": request.scanner,
            "scan_type": request.scan_type,
            "target": validated_target,
        }
        scan_history.save_scan(history_result)

        return {
            "scanner": request.scanner,
            "scan_type": request.scan_type,
            "target": request.target,
            "result": clean_result,
        }
    except Exception:
        logger.exception("Individual scan execution failed")
        raise HTTPException(
            status_code=500,
            detail="An internal error occurred while executing this scan.",
        )


@app.post("/api/v1/scans/full", dependencies=[Depends(require_api_key)])
def start_full_scan(request: FullScanRequest, db: Session = Depends(get_db)):
    try:
        targets = TargetNormalizer().normalize(request.target)
        host_target = validate_scanner_target(
            "hping3", targets.get("host_target") or targets.get("nmap_target")
        )
        nmap_target = validate_scanner_target(
            "nmap", targets.get("nmap_target") or targets.get("host_target")
        )
        web_target = validate_scanner_target("nikto", targets.get("web_target"))
        validate_scanner_target("nuclei", web_target)

        validated_targets = {
            "host_target": host_target,
            "nmap_target": nmap_target,
            "web_target": web_target,
        }
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        result = orchestrator.run_full_scan(
            request.target, validated_targets=validated_targets
        )

        for execution in result.get("execution_results", []):
            scanner_result = execution.get("result")
            if isinstance(scanner_result, dict):
                history_result = {
                    **_strip_envelope_keys(scanner_result),
                    "scanner": execution.get("scanner_name", "Unknown"),
                    "scan_type": execution.get("scan_type", "Unknown"),
                    "target": execution.get("target", request.target),
                    "duration": execution.get("duration", 0.0),
                    "status": execution.get("status", "Unknown"),
                    "error": execution.get("error"),
                }
                scan_history.save_scan(history_result)

        db_record = ScanRepository.create_pipeline_scan(db, request.target, result)

        return {
            "scan_id": db_record.id,
            "target": request.target,
            "result": result,
        }
    except Exception:
        logger.exception("Full scan execution failed")
        raise HTTPException(
            status_code=500,
            detail="An internal error occurred while executing the full scan.",
        )


@app.post("/api/v1/credential-scans", dependencies=[Depends(require_api_key)])
def start_credential_scan(request: CredentialScanRequest):
    valid_scan_types = {"hash_identification", "hashcat", "john"}
    if request.scan_type not in valid_scan_types:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid credential scan type: {request.scan_type}",
        )

    if request.scan_type == "hashcat":
        if not request.hash_file or not request.wordlist or request.mode is None:
            raise HTTPException(
                status_code=400,
                detail="Hashcat requires hash_file, mode, and wordlist.",
            )
    if request.scan_type == "john":
        if not request.hash_file or not request.wordlist:
            raise HTTPException(
                status_code=400, detail="John requires hash_file and wordlist."
            )

    hash_file = None
    wordlist = None
    if request.scan_type in {"hashcat", "john"}:
        hash_file = validate_credential_input_path(request.hash_file, "Hash file")
        wordlist = validate_credential_input_path(request.wordlist, "wordlist")

    try:
        raw_result = orchestrator.run_credential_scan(
            scan_type=request.scan_type,
            target=request.target,
            hash_file=hash_file,
            wordlist=wordlist,
            mode=request.mode,
        )
        if not isinstance(raw_result, dict):
            failure_result = {
                "status": "FAILED",
                "findings": [],
                "error": "Credential scanner returned no valid result.",
            }
            history_result = {
                **failure_result,
                "scanner": "credential_scanner",
                "scan_type": request.scan_type,
                "target": request.target,
            }
            scan_history.save_scan(history_result)
            return {
                "scanner": "credential_scanner",
                "scan_type": request.scan_type,
                "target": request.target,
                "result": failure_result,
            }

        clean_result = _strip_envelope_keys(raw_result)
        if request.scan_type == "hash_identification":
            clean_result = _compact_hash_identification_result(clean_result, limit=5)
        history_result = {
            **clean_result,
            "scanner": "credential_scanner",
            "scan_type": request.scan_type,
            "target": request.target,
        }
        scan_history.save_scan(history_result)
        return {
            "scanner": "credential_scanner",
            "scan_type": request.scan_type,
            "target": request.target,
            "result": clean_result,
        }
    except Exception:
        logger.exception("Credential scan execution failed")
        raise HTTPException(
            status_code=500,
            detail="An internal error occurred while executing credential scan.",
        )

def _parse_history_timestamp(value) -> datetime:
    if not value:
        return datetime.min.replace(tzinfo=timezone.utc)
    if isinstance(value, datetime):
        dt = value
    else:
        text = str(value).strip().replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(text)
        except ValueError:
            return datetime.min.replace(tzinfo=timezone.utc)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)
# ---------------------------------------------------------
# Scan History & Database Query Endpoints
# ---------------------------------------------------------
@app.get("/api/v1/history", dependencies=[Depends(require_api_key)])

def get_scan_history(db: Session = Depends(get_db)):
    scans = ScanRepository.get_all_scans(db)
    items = [
        {
            "id": s.id,
            "target": s.target,
            "scan_type": s.scan_type,
            "status": s.status,
            "duration": s.total_duration,
            "created_at": s.created_at.isoformat(),
            "findings_count": len(s.findings),
        }
        for s in scans
    ]
    

    seen_ids = {str(item["id"]) for item in items}
    for entry in reversed(scan_history.get_history()):
        uid = str(entry.get("scan_id") or entry.get("id") or "")
        if not uid or uid in seen_ids:
            continue
        seen_ids.add(uid)
        findings = entry.get("findings") or []
        raw_findings = entry.get("findings")
        if isinstance(raw_findings, int):
            findings_count = raw_findings
        elif isinstance(raw_findings, (list, tuple, set, dict)):
            findings_count = len(raw_findings)
        else:
            findings_count = 0
        items.append(
            {
                "id": entry.get("scan_id") or entry.get("id"),
                "target": entry.get("target"),
                "scanner": entry.get("scanner"),
                "scan_type": entry.get("scan_type"),
                "status": entry.get("status"),
                "duration": entry.get("duration", 0),
                "created_at": entry.get("timestamp"),
                "findings_count": findings_count,
            }
        )
        items.sort(
        key=lambda row: _parse_history_timestamp(row.get("created_at")),
        reverse=True,
    )
    return {"history": items}

    
@app.get("/api/v1/history/db/{scan_id}", dependencies=[Depends(require_api_key)])
def get_db_scan_details(scan_id: str, db: Session = Depends(get_db)):
    scan = ScanRepository.get_scan_by_id(db, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found in database.")

    return {
        "id": scan.id,
        "target": scan.target,
        "status": scan.status,
        "total_duration": scan.total_duration,
        "created_at": scan.created_at.isoformat(),
        "executions": [
            {
                "scanner": e.scanner_name,
                "type": e.scan_type,
                "status": e.status,
                "duration": e.duration,
                "error": e.error,
            }
            for e in scan.executions
        ],
        "findings": [
            {
                "id": f.finding_id,
                "scanner": f.scanner_name,
                "title": f.title,
                "severity": f.severity,
                "url": f.url,
                "description": f.description,
                "reference": f.reference,
            }
            for f in scan.findings
        ],
    }


@app.get("/api/v1/history/compare", dependencies=[Depends(require_api_key)])
def compare_scan_history(previous_id: int, current_id: int):
    try:
        comparison = scan_history.compare_scans(previous_id, current_id)
        return {
            "previous_id": previous_id,
            "current_id": current_id,
            "comparison": comparison,
        }
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception:
        logger.exception("Scan history comparison failed")
        raise HTTPException(
            status_code=500,
            detail="An internal error occurred while comparing scans.",
        )


@app.get("/api/v1/history/uuid/{scan_id}", dependencies=[Depends(require_api_key)])
def get_scan_history_by_uuid(scan_id: str):
    try:
        validated_uuid = str(UUID(scan_id))
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid scan UUID format.")

    scan = scan_history.get_scan_by_uuid(validated_uuid)
    if scan is None:
        raise HTTPException(
            status_code=404, detail=f"Scan with UUID {scan_id} not found."
        )
    return {"scan": scan}


# ---------------------------------------------------------
# Report Export Endpoints
# ---------------------------------------------------------
@app.get("/api/v1/history/{scan_id}/export/json", dependencies=[Depends(require_api_key)])
def export_scan_json(scan_id: str, db: Session = Depends(get_db)):
    scan = ScanRepository.get_scan_by_id(db, scan_id)
    if not scan:
        uuid_scan = scan_history.get_scan_by_uuid(scan_id)
        if uuid_scan:
            return JSONResponse(content=uuid_scan)
        raise HTTPException(status_code=404, detail="Scan record not found.")

    return {
        "id": scan.id,
        "target": scan.target,
        "scan_type": scan.scan_type,
        "status": scan.status,
        "total_duration": scan.total_duration,
        "created_at": scan.created_at.isoformat(),
        "findings": [
            {
                "id": f.finding_id,
                "scanner": f.scanner_name,
                "title": f.title,
                "severity": f.severity,
                "description": f.description,
            }
            for f in scan.findings
        ],
    }


@app.get("/api/v1/history/{scan_id}/export/txt", dependencies=[Depends(require_api_key)])
def export_scan_txt(scan_id: str, db: Session = Depends(get_db)):
    scan = ScanRepository.get_scan_by_id(db, scan_id)
    if not scan:
        uuid_scan = scan_history.get_scan_by_uuid(scan_id)
        if uuid_scan:
            txt_content = (
                "========================================\n"
                "        SENTINALX SECURITY REPORT       \n"
                "========================================\n"
                f"Scan ID: {uuid_scan.get('scan_id')}\n"
                f"Target: {uuid_scan.get('target')}\n"
                f"Status: {uuid_scan.get('status')}\n"
                f"Duration: {uuid_scan.get('duration')}s\n"
            )
            return PlainTextResponse(content=txt_content, media_type="text/plain")
        raise HTTPException(status_code=404, detail="Scan record not found.")

    txt_lines = [
        "========================================",
        "        SENTINALX SECURITY REPORT       ",
        "========================================",
        f"Scan ID: {scan.id}",
        f"Target: {scan.target}",
        f"Scan Type: {scan.scan_type}",
        f"Status: {scan.status}",
        f"Duration: {scan.total_duration}s",
        f"Timestamp: {scan.created_at.isoformat()}",
        f"Total Findings: {len(scan.findings)}",
        "----------------------------------------",
        "FINDINGS:",
        "----------------------------------------",
    ]
    for f in scan.findings:
        txt_lines.append(f"[{f.severity}] {f.title} ({f.scanner_name})")
        txt_lines.append(f"Description: {f.description}")
        txt_lines.append("-" * 40)

    return PlainTextResponse(content="\n".join(txt_lines), media_type="text/plain")
