![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-01: NIST SP 800-61 Rev. 3 — Incident Response Recommendations (CSF 2.0 Profile)

**Owner:** MD SHAFIQUL ISLAM SHRABAN (`md-shafiq-cloud-architect`)  
**Repository:** `Pillar-17-Incident-Response-SOAR-Automated-Remediation`  
**Verified Source Notes:** `Subject-01 -> Notes [1..5]`

---

## [`code_01_ir_policy_authority_and_playbook_guard.py`](./code_01_ir_policy_authority_and_playbook_guard.py) — IR Policy Authority & CISA Playbook Guard
**Linked Source Notes:** `Subject-01 -> Notes [1, 2, 5]`

### Architect X-Ray
Enforces leadership-approved Incident Response policies (GV.PO), explicit device seizure/isolation authority (GV.RR), and exercised CISA-PB playbooks.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** export CLOUD_ACCOUNT_ID='123456789012'; pass policy_ok=True, seizure_ok=True, playbooks_ok=True.
* **2. Tightening vs. Relaxation:** Tighten with annual executive sign-off and quarterly playbook drills; never leave seizure scope ambiguous.
* **3. Live Execution & Verification:** `python3 code_01_ir_policy_authority_and_playbook_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and suspend automated isolation actions if policy authority lapses.

---

## [`code_02_breach_notification_and_ai_risk_guard.py`](./code_02_breach_notification_and_ai_risk_guard.py) — Regulatory Breach Law & AI Risk Integration Guard
**Linked Source Notes:** `Subject-01 -> Notes [2]`

### Architect X-Ray
Maps statutory breach notification timelines (GV.OC-03), integrates privacy/safety/AI risks (GV.RM-03), and standardizes escalation thresholds (GV.RM-06).

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass laws_ok=True, ai_risk_ok=True, and esc_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten escalation thresholds for regulated PII/PCI assets and AI model tampering events.
* **3. Live Execution & Verification:** `python3 code_02_breach_notification_and_ai_risk_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and alert Legal immediately on statutory clock triggers.

---

## [`code_03_supply_chain_scrm_and_csp_nda_guard.py`](./code_03_supply_chain_scrm_and_csp_nda_guard.py) — Supply Chain Incident Clause & MSSP/CSP NDA Guard
**Linked Source Notes:** `Subject-01 -> Notes [2, 3]`

### Architect X-Ray
Enforces breach reporting clauses in supplier contracts (GV.SC-05), executed NDAs with MSSP/IR retainers, and joint supplier IR planning (GV.SC-08).

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass clause_ok=True, nda_ok=True, and planning_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten vendor SLAs to <= 24h incident notification and mandatory tabletop participation.
* **3. Live Execution & Verification:** `python3 code_03_supply_chain_scrm_and_csp_nda_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and sever API integrations with non-compliant third parties.

---

## [`code_04_automated_asset_and_shadow_it_guard.py`](./code_04_automated_asset_and_shadow_it_guard.py) — Automated Asset Inventory & Shadow IT Guard
**Linked Source Notes:** `Subject-01 -> Notes [3]`

### Architect X-Ray
Replaces static spreadsheets with automated asset discovery (ID.AM-01), flags unmanaged Shadow IT hosts, and maintains current data-flow maps (ID.AM-03).

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass discovery_on=True, shadow_cnt=0, and flows_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with continuous CMDB sync and automatic quarantine of untagged cloud resources.
* **3. Live Execution & Verification:** `python3 code_04_automated_asset_and_shadow_it_guard.py | aws configservice describe-compliance-by-config-rule`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and isolate discovered Shadow IT instances immediately.

---

## [`code_05_cti_threat_hunting_and_risk_response_guard.py`](./code_05_cti_threat_hunting_and_risk_response_guard.py) — CTI Ingestion, Threat Hunting & Risk Response Guard
**Linked Source Notes:** `Subject-01 -> Notes [3]`

### Architect X-Ray
Ingests diverse Cyber Threat Intelligence feeds and adversary TTPs (ID.RA-02), enforces proactive threat hunting (ID.RA-03), and validates risk treatment (ID.RA-06).

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass cti_ok=True, hunting_ok=True, and resp_mode='Mitigate' into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with automated STIX/TAXII feed ingestion and weekly hypothesis-driven threat hunts.
* **3. Live Execution & Verification:** `python3 code_05_cti_threat_hunting_and_risk_response_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and escalate unmitigated critical threat findings.

---

## [`code_06_continuous_lessons_learned_and_bcp_guard.py`](./code_06_continuous_lessons_learned_and_bcp_guard.py) — Continuous Improvement (ID.IM) & BCP Alignment Guard
**Linked Source Notes:** `Subject-01 -> Notes [2, 3]`

### Architect X-Ray
Feeds lessons learned continuously during active incidents (ID.IM-03), runs supplier tabletop exercises (ID.IM-02), and aligns IRP with BCP (ID.IM-04).

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass lessons_ok=True, tabletop_ok=True, and bcp_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten by pushing mid-incident IOC/control updates immediately to Protect and Detect layers.
* **3. Live Execution & Verification:** `python3 code_06_continuous_lessons_learned_and_bcp_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and trigger BCP failover if RTO thresholds are breached.

---

## [`code_07_backup_integrity_and_ssdf_protection_guard.py`](./code_07_backup_integrity_and_ssdf_protection_guard.py) — Tested Immutable Backups & SSDF Protection Guard
**Linked Source Notes:** `Subject-01 -> Notes [3, 5]`

### Architect X-Ray
Verifies periodically restore-tested immutable backups (PR.DS-11), SP 800-92r1 log retention (PR.PS-04), and SP 800-218 SSDF practices (PR.PS-06).

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass backup_ok=True, logs_ok=True, and ssdf_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with automated monthly restore drills and immutable WORM log storage.
* **3. Live Execution & Verification:** `python3 code_07_backup_integrity_and_ssdf_protection_guard.py | aws backup list-recovery-points-by-backup-vault`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and lock backup vaults against deletion.

---

## [`code_08_continuous_monitoring_and_false_positive_guard.py`](./code_08_continuous_monitoring_and_false_positive_guard.py) — Continuous Monitoring & Alert Tuning Guard
**Linked Source Notes:** `Subject-01 -> Notes [3, 4]`

### Architect X-Ray
Enforces continuous monitoring across email, web, auth, config drift, and endpoints (DE.CM-09) with CTI enrichment while capping false positives <= 15%.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass planes_ok=True, fp_pct=4.5, and cti_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten false-positive thresholds to <= 5% via weekly detection rule tuning.
* **3. Live Execution & Verification:** `python3 code_08_continuous_monitoring_and_false_positive_guard.py | aws securityhub get-findings`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and suppress noisy rules only after documented risk sign-off.

---

## [`code_09_rogue_wifi_physical_and_deception_guard.py`](./code_09_rogue_wifi_physical_and_deception_guard.py) — Rogue Wireless, Physical & Deception Trap Guard
**Linked Source Notes:** `Subject-01 -> Notes [4]`

### Architect X-Ray
Monitors wired/wireless networks for rogue Wi-Fi (DE.CM-01), restricted physical server rooms (DE.CM-02), and deception honeytokens (DE.CM-03).

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass wifi_ok=True, phys_ok=True, and deception_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with automated switch-port shutdown on rogue AP detection and canary credentials.
* **3. Live Execution & Verification:** `python3 code_09_rogue_wifi_physical_and_deception_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and trigger high-severity SOC alert on any canary token hit.

---

## [`code_10_siem_soar_log_correlation_guard.py`](./code_10_siem_soar_log_correlation_guard.py) — Centralized SIEM/SOAR Correlation & SOC Routing Guard
**Linked Source Notes:** `Subject-01 -> Notes [4, 5]`

### Architect X-Ray
Correlates multi-source logs in a central SIEM (DE.AE-03), binds automated SOAR enrichment playbooks (DE.AE-02), and routes alerts to SOC ticketing (DE.AE-06).

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass siem_ok=True, soar_ok=True, and ticket_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with sub-minute log ingestion SLAs and automated SOAR IOC enrichment.
* **3. Live Execution & Verification:** `python3 code_10_siem_soar_log_correlation_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and switch SOAR playbooks to manual approval on parser drift.

---
## [`code_11_formal_incident_declaration_threshold_guard.py`](./code_11_formal_incident_declaration_threshold_guard.py) — Formal Incident Declaration & Blast Radius Guard
**Linked Source Notes:** `Subject-01 -> Notes [1, 4]`

### Architect X-Ray
Enforces explicit incident declaration thresholds (DE.AE-08), blast-radius scope estimation (DE.AE-04), and confirmed CIA triad/policy violation checks.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass criteria_ok=True, scope_ok=True, and cia_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten declaration SLAs to <= 15 minutes for critical production tier alerts.
* **3. Live Execution & Verification:** `python3 code_11_formal_incident_declaration_threshold_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and escalate declared incidents to RS.MA triage immediately.

---

## [`code_12_risk_based_incident_triage_guard.py`](./code_12_risk_based_incident_triage_guard.py) — Risk-Based Incident Triage & Lead Assignment Guard
**Linked Source Notes:** `Subject-01 -> Notes [4]`

### Architect X-Ray
Blocks naive First-In-First-Out (FIFO) queues in favor of risk/asset-criticality triage (RS.MA), assigns an Incident Lead (RS.MA-01), and verifies external reports (RS.MA-02).

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass strategy='RISK-CRITICALITY', lead_ok=True, and verified_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten triage scoring to weight crown-jewel data stores and active exfiltration highest.
* **3. Live Execution & Verification:** `python3 code_12_risk_based_incident_triage_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and reassign Incident Lead if response stalls.

---

## [`code_13_ransomware_triage_and_escalation_guard.py`](./code_13_ransomware_triage_and_escalation_guard.py) — Ransomware/Breach Categorization & Escalation Guard
**Linked Source Notes:** `Subject-01 -> Notes [4]`

### Architect X-Ray
Categorizes incidents using standardized taxonomy (RS.MA-03), mandates executive escalation for ransomware/breaches (RS.MA-04), and sets recovery criteria (RS.MA-05).

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass cat='ransomware', escalated=True, and rec_crit=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with automated executive paging and legal retainer activation on ransomware tags.
* **3. Live Execution & Verification:** `python3 code_13_ransomware_triage_and_escalation_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and activate out-of-band war-room channels immediately.

---

## [`code_14_forensic_chain_of_custody_sp800_86_guard.py`](./code_14_forensic_chain_of_custody_sp800_86_guard.py) — Digital Forensics Chain of Custody & Lateral Sweep Guard
**Linked Source Notes:** `Subject-01 -> Notes [4]`

### Architect X-Ray
Preserves SHA-256 chain-of-custody evidence per NIST SP 800-86 (RS.AN-07), restricts investigation logs out-of-band (RS.AN-06), and sweeps peer hosts (RS.AN-08).

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass custody_ok=True, conf_ok=True, and sweep_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with WORM forensic evidence buckets and automated memory/disk snapshot capture.
* **3. Live Execution & Verification:** `python3 code_14_forensic_chain_of_custody_sp800_86_guard.py | sha256sum evidence.img`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and seal forensic evidence buckets with Legal Hold.

---

## [`code_15_legal_hold_and_sandbox_risk_guard.py`](./code_15_legal_hold_and_sandbox_risk_guard.py) — Legal Review & Adversary Sandbox Liability Guard
**Linked Source Notes:** `Subject-01 -> Notes [4]`

### Architect X-Ray
Blocks live adversary monitoring/sandboxing without Legal sign-off (RS.MI N1) and prevents compromised hosts from pivoting to third-party victims.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass sandboxed=False, legal_ok=True, and pivot_blocked=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten default containment to immediate isolation unless Legal approves controlled observation.
* **3. Live Execution & Verification:** `python3 code_15_legal_hold_and_sandbox_risk_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and terminate sandboxed network egress immediately.

---

## [`code_16_regulatory_and_isac_ttp_sharing_guard.py`](./code_16_regulatory_and_isac_ttp_sharing_guard.py) — Regulatory Breach Notice, ISAC Sharing & HR Guard
**Linked Source Notes:** `Subject-01 -> Notes [4]`

### Architect X-Ray
Tracks timely regulator/customer breach notifications (RS.CO-02), sanitizes PII before ISAC TTP sharing (RS.CO-03), and engages HR for insider threats.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass reg_ok=True, isac_ok=True, and hr_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with automated PII redaction pipelines before external threat-intel sharing.
* **3. Live Execution & Verification:** `python3 code_16_regulatory_and_isac_ttp_sharing_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and halt unapproved external disclosures.

---

## [`code_17_endpoint_containment_and_eradication_guard.py`](./code_17_endpoint_containment_and_eradication_guard.py) — Endpoint Network Quarantine & Eradication Guard
**Linked Source Notes:** `Subject-01 -> Notes [4]`

### Architect X-Ray
Enforces immediate network quarantine of compromised endpoints/containers (RS.MI-01), purges malware persistence (RS.MI-02), and revokes compromised tokens.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass quarantined=True, purged=True, and revoked=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with SOAR security-group isolation and automated IAM session revocation.
* **3. Live Execution & Verification:** `python3 code_17_endpoint_containment_and_eradication_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and replace compromised immutable instances from golden AMIs.

---

## [`code_18_clean_backup_recovery_and_validation_guard.py`](./code_18_clean_backup_recovery_and_validation_guard.py) — Clean Backup Malware Verification & Restore Guard
**Linked Source Notes:** `Subject-01 -> Notes [4, 5]`

### Architect X-Ray
Scans backup images for dormant malware before restoration (RC.RP-03), restores services in asset-owner priority order (RC.RP-04), and rotates all passwords.

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass scan_ok=True, order_ok=True, and pass_rot=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with isolated clean-room recovery validation before reconnecting to production.
* **3. Live Execution & Verification:** `python3 code_18_clean_backup_recovery_and_validation_guard.py | aws backup start-restore-job`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and abort restore immediately if malware signature triggers.

---

## [`code_19_root_cause_closure_and_aar_guard.py`](./code_19_root_cause_closure_and_aar_guard.py) — Root Cause Remediation & After-Action Report Guard
**Linked Source Notes:** `Subject-01 -> Notes [5]`

### Architect X-Ray
Verifies root-cause vulnerability remediation and host integrity before go-live (RC.RP-05) and mandates formal After-Action Report closure (RC.RP-06).

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass root_fixed=True, integrity_ok=True, and aar_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten with automated CIS/FIM integrity verification and tracked AAR action items.
* **3. Live Execution & Verification:** `python3 code_19_root_cause_closure_and_aar_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and block production traffic until root cause is patched.

---

## [`code_20_recovery_stakeholder_and_public_comms_guard.py`](./code_20_recovery_stakeholder_and_public_comms_guard.py) — Recovery Stakeholder & Public Breach Comms Guard
**Linked Source Notes:** `Subject-01 -> Notes [5]`

### Architect X-Ray
Delivers contract-compliant recovery updates to stakeholders/suppliers (RC.CO-03) and enforces Public Affairs/Legal approval on public notices (RC.CO-04).

### Production Control & Kill-Switch Manual
* **1. Activation Inputs:** Pass stakeholders_ok=True, contract_ok=True, and public_ok=True into enforce_guard().
* **2. Tightening vs. Relaxation:** Tighten external communications through pre-approved crisis templates and Legal review.
* **3. Live Execution & Verification:** `python3 code_20_recovery_stakeholder_and_public_comms_guard.py`
* **4. Emergency Kill-Switch & Teardown:** Call cleanup_resources(ssm=ssm_c) and retract unapproved public status updates immediately.

---
