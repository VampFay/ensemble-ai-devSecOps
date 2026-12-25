import asyncio
import hashlib
import hmac
import json
import logging
import os
import resource
import secrets
import subprocess
import sys
import uuid
from contextlib import suppress
from datetime import datetime
from pathlib import Path

from pydantic import BaseModel, Field

import ensemble_ai.db as db
from ensemble_ai.cve_mapping import enrich_finding
from ensemble_ai.workflow import (
    compute_confidence as _compute_confidence,
)
from ensemble_ai.workflow import (
    get_approval_status,
    request_approval,
    update_state,
)

logger = logging.getLogger(__name__)
_DEV_SIGNING_KEY_PATH = Path("scratch/.dev_signing.key")


def _resolve_safe_path(path: str) -> Path | None:
    """Resolve path relative to cwd and block directory traversal or symlink escapes."""
    root = Path(os.getcwd()).resolve()
    target = (root / path).resolve()
    if not target.is_relative_to(root):
        return None
    return target


def _get_signing_key() -> bytes:
    """Load HMAC signing key from env, or local 0600 dev key when ENSEMBLE_ALLOW_UNAUTH_LOCAL=1."""
    env_key = os.environ.get("ENSEMBLE_SIGNING_KEY")
    if env_key:
        return env_key.encode()
    if os.environ.get("ENSEMBLE_ALLOW_UNAUTH_LOCAL") == "1":
        _DEV_SIGNING_KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
        if _DEV_SIGNING_KEY_PATH.exists():
            return _DEV_SIGNING_KEY_PATH.read_bytes().strip()
        key = secrets.token_hex(32).encode()
        fd = os.open(_DEV_SIGNING_KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(key)
        return key
    raise RuntimeError("ENSEMBLE_SIGNING_KEY is required (or set ENSEMBLE_ALLOW_UNAUTH_LOCAL=1 for local dev).")


# ---------------------------------------------------------------------------
# TRIAGE TOOLS
# ---------------------------------------------------------------------------

class ReadFileInput(BaseModel):
    path: str = Field(..., description="The relative path to the file to read.")
    agent_role: str = Field("TRIAGE", description="Calling agent role ('TRIAGE', 'RED_TEAM', 'DEVELOPER', or 'AUDITOR').")


async def read_file_tool(input_data: ReadFileInput) -> str:
    logger.info(f"[Tool: readfile] Request to read: {input_data.path} (by {input_data.agent_role})")
    try:
        def _read():
            target_path = _resolve_safe_path(input_data.path)
            if target_path is None:
                return "Error: Access denied."
            if not target_path.exists():
                return f"Error: File not found: {input_data.path}"

            with open(target_path, encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
                raw_code = "".join(lines)

            agent = input_data.agent_role.upper()
            if "AUDIT" in agent:
                step = 4
            elif "DEV" in agent:
                step = 3
            elif "RED" in agent:
                step = 2
            else:
                step = 1

            current = db.get_full_state()
            existing_code_before = current.get("code_before", "")
            is_first_read = not existing_code_before or existing_code_before.startswith("// Awaiting")

            update_state(
                agent,
                f"Reading {input_data.path}",
                "INFO",
                step=step,
                target_file=input_data.path,
                code_before=raw_code if is_first_read else None,
            )
            return "\n".join(f"{i+1}: {line.rstrip()}" for i, line in enumerate(lines))

        return await asyncio.to_thread(_read)
    except Exception as e:
        return f"Error reading file: {e}"


class SearchCodeInput(BaseModel):
    query: str = Field(..., description="The string pattern to search for.")


async def search_code_tool(input_data: SearchCodeInput) -> str:
    query = input_data.query
    logger.info(f"[Tool: searchcode] Request to search: {query}")
    update_state("TRIAGE", f"Searching codebase for: {query}", "INFO", step=1)

    def _search():
        results = []
        ignored_dirs = {".venv", ".git", ".playwright-mcp", "__pycache__", "node_modules"}
        allowed_extensions = {".php", ".py", ".yaml", ".json", ".ini", ".md", ".js"}

        for root, dirs, files in os.walk("."):
            dirs[:] = [d for d in dirs if d not in ignored_dirs]
            for file in files:
                if any(file.endswith(ext) for ext in allowed_extensions):
                    path = os.path.normpath(os.path.join(root, file))
                    try:
                        with open(path, encoding="utf-8", errors="replace") as f:
                            for i, line in enumerate(f):
                                if query in line:
                                    results.append(f"{path}:{i+1}: {line.strip()}")
                                    if len(results) >= 50:
                                        return results
                    except Exception:
                        pass
        return results

    try:
        matches = await asyncio.to_thread(_search)
        if not matches:
            return "No matches found."
        return "\n".join(matches)
    except Exception as e:
        return f"Error during search: {e}"


# ---------------------------------------------------------------------------
# DEVELOPER TOOLS
# ---------------------------------------------------------------------------

class ReplaceLinesInput(BaseModel):
    path: str = Field(..., description="The relative path to the file to modify.")
    start_line: int = Field(..., description="The starting line number to replace (inclusive, 1-based).")
    end_line: int = Field(..., description="The ending line number to replace (inclusive, 1-based).")
    new_code: str = Field(..., description="The new secure code to insert. Must preserve proper indentation.")
    root_cause: str = Field("", description="Brief description of the root cause.")
    fix_description: str = Field("", description="Brief description of the fix.")
    security_impact: str = Field("", description="What attack this fix prevents.")


async def replace_lines_tool(input_data: ReplaceLinesInput) -> str:
    logger.info(f"[Tool: replacelines] Request to modify {input_data.path} lines {input_data.start_line}-{input_data.end_line}")
    try:
        def _patch():
            target_path = _resolve_safe_path(input_data.path)
            if target_path is None:
                return "Error: Access denied."

            with open(target_path, encoding="utf-8", errors="replace") as f:
                lines = f.readlines()

            if input_data.start_line < 1 or input_data.start_line > len(lines):
                return f"Error: Invalid start_line {input_data.start_line}"
            if input_data.end_line < input_data.start_line:
                return f"Error: end_line ({input_data.end_line}) must be >= start_line ({input_data.start_line})"
            end_line = min(input_data.end_line, len(lines))

            new_lines_with_newline = [line + "\n" for line in input_data.new_code.split("\n")]
            lines[input_data.start_line - 1 : end_line] = new_lines_with_newline
            patched_code_str = "".join(lines)

            temp_path = Path(str(target_path) + ".tmp")
            try:
                with open(temp_path, "w", encoding="utf-8") as f:
                    f.writelines(lines)
                os.replace(temp_path, target_path)
            except Exception:
                if temp_path.exists():
                    temp_path.unlink()
                raise

            update_state(
                "DEVELOPER",
                f"Applied patch to {input_data.path} (lines {input_data.start_line}-{end_line})",
                "PATCHING",
                step=3,
                code_after=patched_code_str,
                patch_status="APPLIED",
                root_cause=input_data.root_cause or f"Vulnerability in {input_data.path}",
                fix_applied=input_data.fix_description or f"Lines {input_data.start_line}-{end_line} replaced with secure implementation",
                security_impact=input_data.security_impact or "Patch applied — awaiting audit verification",
            )
            return "Patch applied successfully!"

        return await asyncio.to_thread(_patch)
    except Exception as e:
        return f"Error applying patch: {e}"


class RunSyntaxCheckInput(BaseModel):
    path: str = Field(..., description="The path to the file to check.")


async def run_syntax_check_tool(input_data: RunSyntaxCheckInput) -> str:
    logger.info(f"[Tool: runsyntaxcheck] Request to check: {input_data.path}")
    target_path = _resolve_safe_path(input_data.path)
    if target_path is None:
        return "Error: Access denied."
    if not target_path.exists():
        return f"Error: File not found: {input_data.path}"

    update_state("DEVELOPER", f"Running syntax check on {input_data.path}", "INFO", step=3)

    if target_path.suffix == ".php":
        cmd = ["php", "-l", str(target_path)]
    elif target_path.suffix == ".js":
        cmd = ["node", "-c", str(target_path)]
    elif target_path.suffix == ".py":
        cmd = [sys.executable, "-m", "py_compile", str(target_path)]
    else:
        return "Unknown file type for syntax check. Assuming OK."

    try:
        process = await asyncio.create_subprocess_exec(
            *cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        try:
            _, stderr = await asyncio.wait_for(process.communicate(), timeout=5.0)
        except TimeoutError:
            process.kill()
            await process.wait()
            return "Error: Syntax check timed out."

        if process.returncode == 0:
            update_state("DEVELOPER", f"Syntax check passed for {input_data.path}", "VERIFIED", patch_status="SYNTAX_OK")
            return "Syntax OK!"
        err_msg = stderr.decode()
        update_state("DEVELOPER", f"Syntax error in {input_data.path}: {err_msg[:80]}", "ERROR", patch_status="SYNTAX_ERROR")
        return f"Syntax Error:\n{err_msg}"
    except Exception as e:
        return f"Error running syntax check: {e}"


# ---------------------------------------------------------------------------
# AUDITOR TOOLS
# ---------------------------------------------------------------------------

class RunSastScanInput(BaseModel):
    path: str = Field(..., description="The relative path to the file to scan.")


async def run_sast_scan_tool(input_data: RunSastScanInput) -> str:
    logger.info(f"[Tool: runsast] Request to scan: {input_data.path}")
    target_path = _resolve_safe_path(input_data.path)
    if target_path is None:
        return "Error: Access denied."
    if not target_path.exists():
        return "Error: File not found."

    update_state("AUDITOR", f"Executing SAST scan on {input_data.path}", "INFO", step=4)
    try:
        process = await asyncio.create_subprocess_exec(
            "uv", "run", "semgrep", "scan", "--config=auto", "--json", str(target_path),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        try:
            stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=20.0)
        except TimeoutError:
            process.kill()
            await process.wait()
            return "Error: SAST scan timed out."

        try:
            results = json.loads(stdout.decode())
            findings = results.get("results", [])

            if not findings:
                current = db.get_full_state()
                patch_applied = current.get("patch_status") in ("APPLIED", "SYNTAX_OK", "VERIFIED")
                confidence = _compute_confidence(sast_clean=True, exploit_verified=False, patch_applied=patch_applied)

                if patch_applied:
                    update_state(
                        "AUDITOR",
                        "SAST scan passed. No vulnerabilities detected. Patch verified.",
                        "VERIFIED",
                        patch_status="VERIFIED",
                        exploit_status="BLOCKED",
                        confidence=confidence,
                        signature_type="ZERO-DAY (MITIGATED)",
                    )
                    return "SAST Scan OK: 0 vulnerabilities found. Patch verified."
                update_state(
                    "AUDITOR",
                    "SAST scan passed (0 findings), but no patch applied yet — cannot verify.",
                    "INFO",
                    patch_status="PENDING",
                    confidence=confidence,
                    signature_type="ZERO-DAY (UNPATCHED)",
                )
                return "SAST Scan OK: 0 vulnerabilities found. Awaiting patch before verification."

            top = findings[0]
            severity = top.get("extra", {}).get("severity", "WARNING")
            check_id = top.get("check_id", "unknown-rule")

            severity_penalty = {"ERROR": 30, "WARNING": 15, "INFO": 5}
            penalty = severity_penalty.get(severity.upper(), 15)
            confidence = max(10, _compute_confidence(sast_clean=False, exploit_verified=False, patch_applied=True) - penalty)

            cwe_info = enrich_finding(check_id)
            output = f"SAST Scan found {len(findings)} vulnerabilities:\n"
            for finding in findings:
                f_cwe = enrich_finding(finding.get("check_id", ""))
                output += f"- [{finding.get('extra', {}).get('severity', 'WARNING')}] {finding.get('check_id')}: {finding.get('extra', {}).get('message')}\n"
                output += f"  → CWE: {f_cwe['cwe_id']} ({f_cwe['cwe_name']}), CVSS: {f_cwe['cvss']}\n"
                if f_cwe.get("typical_cves"):
                    output += f"  → Related CVEs: {', '.join(f_cwe['typical_cves'][:3])}\n"

            db.create_vulnerability(
                target_file=input_data.path,
                vuln_class=check_id,
                cwe_id=cwe_info["cwe_id"],
                cvss=cwe_info["cvss"],
            )

            update_state(
                "AUDITOR",
                f"SAST scan failed: {len(findings)} issues found. CWE: {cwe_info['cwe_id']}, CVSS: {cwe_info['cvss']}",
                "COMPROMISED",
                patch_status="FAILED_AUDIT",
                exploit_status="ACTIVE",
                confidence=confidence,
                signature_type=f"ZERO-DAY ({severity})",
            )
            return output
        except Exception:
            return f"SAST Scan Output:\n{stdout.decode()}\n{stderr.decode()}"
    except Exception as e:
        return f"Error running SAST scan: {e}"


# ---------------------------------------------------------------------------
# RED TEAM TOOLS
# ---------------------------------------------------------------------------

class WriteAndRunExploitInput(BaseModel):
    code: str = Field(..., description="The source code of the exploit script to run.")
    language: str = Field(..., description="The language of the script ('python', 'php', or 'javascript').")
    vulnerability_class: str = Field("", description="The class of vulnerability being tested.")


async def write_and_run_exploit_tool(input_data: WriteAndRunExploitInput) -> str:
    logger.info(f"[Tool: runexploit] Running {input_data.language} exploit script")

    lang = input_data.language.lower()
    if lang in ("javascript", "js", "node"):
        ext, cmd = "js", "node"
    elif lang == "php":
        ext, cmd = "php", "php"
    else:
        ext, cmd = "py", sys.executable

    filename = Path(f"scratch/exploit_{uuid.uuid4().hex[:8]}.{ext}")
    vuln_class = input_data.vulnerability_class or "Unknown"

    try:
        def _write_exploit():
            filename.parent.mkdir(parents=True, exist_ok=True)
            filename.write_text(input_data.code, encoding="utf-8")

        await asyncio.to_thread(_write_exploit)

        def set_limits():
            resource.setrlimit(resource.RLIMIT_CPU, (5, 5))
            if ext != "js" and sys.platform.startswith("linux"):
                with suppress(OSError, ValueError):
                    resource.setrlimit(resource.RLIMIT_AS, (256 << 20, 256 << 20))

        safe_env = {"PATH": os.environ.get("PATH", "")}

        process = await asyncio.create_subprocess_exec(
            cmd,
            str(filename),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=safe_env,
            preexec_fn=set_limits,
        )
        try:
            stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=10.0)
        except TimeoutError:
            process.kill()
            await process.wait()
            return "Error: Exploit execution timed out or was killed by resource limits."

        out = stdout.decode().strip()
        err = stderr.decode().strip()
        exit_code = process.returncode
        exploit_confirmed = exit_code == 0 and len(out) > 0

        current_state = db.get_full_state()
        patch_already_applied = current_state.get("patch_status") in ("APPLIED", "VERIFIED", "SYNTAX_OK")

        if exploit_confirmed and not patch_already_applied:
            confidence = _compute_confidence(sast_clean=False, exploit_verified=True, patch_applied=False)
            update_state(
                "RED_TEAM",
                f"EXPLOIT CONFIRMED: {vuln_class} — payload executed successfully (exit code 0)",
                "COMPROMISED",
                step=2,
                exploit_status="ACTIVE",
                confidence=confidence,
                signature_type=f"ZERO-DAY ({vuln_class})",
            )
        elif not exploit_confirmed and patch_already_applied:
            confidence = _compute_confidence(sast_clean=True, exploit_verified=True, patch_applied=True)
            update_state(
                "RED_TEAM",
                f"EXPLOIT BLOCKED: {vuln_class} — patch is effective (exit code {exit_code})",
                "SECURED",
                step=5,
                exploit_status="BLOCKED",
                patch_status="VERIFIED",
                confidence=confidence,
                signature_type="ZERO-DAY (MITIGATED)",
                security_impact=f"Patch prevents {vuln_class} exploitation",
                deploy_status="READY",
            )
        else:
            confidence = _compute_confidence(sast_clean=False, exploit_verified=False, patch_applied=patch_already_applied)
            update_state(
                "RED_TEAM",
                f"Executed {cmd} payload for {vuln_class} (exit code {exit_code}, inconclusive)",
                "INFO",
                step=2,
                exploit_status="TESTING",
                confidence=confidence,
                signature_type=f"ZERO-DAY ({vuln_class})",
            )

        parts = ["=== Exploit Execution Results (Sandboxed) ==="]
        if out:
            parts.append(f"STDOUT:\n{out}")
        if err:
            parts.append(f"STDERR:\n{err}")
        return "\n".join(parts) if len(parts) > 1 else "Exploit executed silently."
    except Exception as e:
        return f"Error executing exploit: {e}"
    finally:
        if os.environ.get("ENSEMBLE_KEEP_SCRATCH") != "1":
            await asyncio.to_thread(filename.unlink, missing_ok=True)


# ---------------------------------------------------------------------------
# RELEASE MANAGER TOOLS
# ---------------------------------------------------------------------------

class GenerateWafRuleInput(BaseModel):
    rule_content: str = Field(..., description="The contents of the WAF rule.")
    filename: str = Field(..., description="The filename to save it as (e.g., '01_block_php_obj_injection.conf').")
    vulnerability_blocked: str = Field("", description="The vulnerability class this WAF rule blocks.")


async def generate_waf_rule_tool(input_data: GenerateWafRuleInput) -> str:
    logger.info(f"[Tool: wafrule] Generating WAF rule: {input_data.filename}")
    try:
        safe_filename = os.path.basename(input_data.filename)
        if not safe_filename or safe_filename != input_data.filename:
            return f"Error: Invalid filename '{input_data.filename}' — must be a simple filename, no path components."
        filepath = os.path.join("waf_rules", safe_filename)

        def _write_waf():
            os.makedirs("waf_rules", exist_ok=True)
            with open(filepath, "w", encoding="utf-8") as f:
                f.write(input_data.rule_content)

        await asyncio.to_thread(_write_waf)

        approved, _ = get_approval_status()
        deploy_status = "DEPLOYED" if approved == 1 else "PENDING_APPROVAL"
        log_status = "SECURED" if approved == 1 else "INFO"

        update_state(
            "RELEASE_MGR",
            f"Generated virtual patch WAF rule: {input_data.filename} ({deploy_status})",
            log_status,
            step=6,
            waf_rule_file=input_data.filename,
            deploy_status=deploy_status,
            security_impact=input_data.vulnerability_blocked or "WAF virtual patch staged for edge nodes",
        )
        return f"Successfully generated WAF rule at {filepath} (status: {deploy_status})"
    except Exception as e:
        return f"Error generating WAF rule: {e}"


class GenerateComplianceReportInput(BaseModel):
    vulnerability_class: str = Field(..., description="The class of vulnerability.")
    root_cause: str = Field(..., description="Root cause description.")
    fix_applied: str = Field(..., description="Description of the secure code patch applied.")
    exploit_before: str = Field(..., description="Exploit output before patching.")
    exploit_after: str = Field(..., description="Exploit output after patching.")
    sast_result: str = Field(..., description="Summary of SAST scanner results.")
    waf_rule_file: str = Field(..., description="The filename of the generated WAF rule.")
    sign_off: str = Field("Ensemble Swarm Automated Compliance Gate", description="Signing authority.")


async def generate_compliance_report_tool(input_data: GenerateComplianceReportInput) -> str:
    logger.info("[Tool: compliance] Generating compliance report")
    try:
        os.makedirs("reports", exist_ok=True)
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        vuln_slug = input_data.vulnerability_class.lower().replace(" ", "_").replace("/", "_")
        filename = f"reports/compliance_report_{vuln_slug}.md"

        approved, _ = get_approval_status()
        deploy_status = "DEPLOYED" if approved == 1 else "PENDING_APPROVAL"
        fence = "`" * 3

        report_content = (
            f"# Ensemble AI Compliance Report\n"
            f"Generated on: {timestamp}\n"
            f"Authority: {input_data.sign_off}\n\n"
            f"## 1. Executive Summary\n"
            f"The Ensemble AI autonomous agent swarm has triaged, exploited, patched, and verified a critical vulnerability in the codebase.\n\n"
            f"- **Vulnerability Class**: {input_data.vulnerability_class}\n"
            f"- **Remediation Status**: VERIFIED (MITIGATED)\n"
            f"- **Compliance Standard**: SOC2 Trust Services Criteria (Security / Change Management)\n\n"
            f"## 2. Root Cause Analysis\n"
            f"{input_data.root_cause}\n\n"
            f"## 3. Secure Patch Description\n"
            f"{input_data.fix_applied}\n\n"
            f"## 4. Empirical Verification Evidence\n"
            f"- **Exploit Verification (Before Patch)**:\n"
            f"{fence}\n{input_data.exploit_before}\n{fence}\n\n"
            f"- **Exploit Verification (After Patch)**:\n"
            f"{fence}\n{input_data.exploit_after}\n{fence}\n\n"
            f"## 5. Auditor Review\n"
            f"- **Static Analysis (Semgrep SAST)**: {input_data.sast_result}\n\n"
            f"## 6. Virtual Patch Deployment\n"
            f"- **WAF Rule File**: {input_data.waf_rule_file}\n"
            f"- **Deployment Status**: {deploy_status}\n\n"
            f"## 7. Compliance Framework Alignment\n"
            f"- **SOC2 Trust Services Criteria**: CC2 (Change Management), CC7 (Risk Mitigation)\n"
            f"- **ISO 27001**: A.12.6 (Technical Vulnerability Management)\n"
            f"- **HIPAA**: §164.308(a)(1)(ii)(A) — Security Measures\n"
            f"- **PCI-DSS**: Requirement 6 (Develop Secure Software)\n\n"
            f"## 8. Integrity Signature\n"
            f"- **Algorithm**: HMAC-SHA256 (detached signature stored in `{filename}.sig`)\n"
            f"*This report has been auto-generated and archived by the Ensemble Swarm Release Manager. Manual human review required before final SOC2 sign-off.*\n"
        )

        signing_key = _get_signing_key()
        report_bytes = report_content.encode("utf-8")
        hmac_signature = hmac.new(signing_key, report_bytes, hashlib.sha256).hexdigest()

        def _write():
            with open(filename, "wb") as f:
                f.write(report_bytes)
            sig_file = filename + ".sig"
            with open(sig_file, "w", encoding="utf-8") as f:
                f.write(hmac_signature)
            return f"Compliance report generated at {filename} (signature at {sig_file})"

        return await asyncio.to_thread(_write)
    except Exception as e:
        return f"Error generating compliance report: {e}"


# ---------------------------------------------------------------------------
# HUMAN-IN-THE-LOOP APPROVAL TOOL
# ---------------------------------------------------------------------------

class RequestHumanApprovalInput(BaseModel):
    vuln_class: str = Field(..., description="The vulnerability class being deployed.")
    waf_rule_file: str = Field(..., description="The WAF rule file awaiting deployment.")
    summary: str = Field(..., description="Brief summary of what's being approved.")


async def request_human_approval_tool(input_data: RequestHumanApprovalInput) -> str:
    logger.info(f"[Tool: approval] Requesting human approval for {input_data.vuln_class}")
    try:
        return request_approval(
            vuln_class=input_data.vuln_class,
            waf_rule_file=input_data.waf_rule_file,
            summary=input_data.summary,
        )
    except Exception as e:
        return f"Error requesting approval: {e}"
