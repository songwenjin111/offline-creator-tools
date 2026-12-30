# Corporate Generative AI Acceptable Use & Data Sanitization Policy (Template)

> **Instructions for Agencies, Dev Shops & Consultancies:** Replace bracketed placeholders (`[COMPANY NAME]`, `[EFFECTIVE DATE]`, `[SECURITY LEAD EMAIL]`), sign, and attach alongside your monthly **PromptShield Browser Governance Attestation PDF** when responding to enterprise client Vendor Security Questionnaires (VSQs) or Master Services Agreement (MSA) AI clauses.

---

- **Organization:** `[COMPANY NAME]`
- **Effective Date:** `[EFFECTIVE DATE]`
- **Policy Owner:** `[SECURITY / OPERATIONS LEAD, EMAIL]`
- **Technical Control Layer:** PromptShield MV3 Browser Guard (Zero-Raw-Prompt Architecture)

---

## 1. Purpose & Client Commitment
`[COMPANY NAME]` utilizes select Generative AI tools to accelerate engineering, research, and editorial workflows while enforcing strict technical and procedural safeguards to protect client confidential information, intellectual property, credentials, and Personally Identifiable Information (PII).

## 2. Approved Generative AI Platforms
Employees and contractors may access only approved web-based AI interfaces inside organization-managed Chromium browser profiles (Google Chrome / Microsoft Edge) running the **PromptShield Guard Extension**:
- OpenAI ChatGPT (`chatgpt.com`)
- Anthropic Claude (`claude.ai`)
- Google Gemini (`gemini.google.com`)
- DeepSeek / Microsoft Copilot / Perplexity (where authorized by project scope)

Use of unapproved third-party AI wrappers or unmanaged personal devices for client deliverables is prohibited.

## 3. Prohibited Raw Inputs (Enforced via Automated Client-Side Scrubbing)
Personnel must never transmit the following raw data elements to external AI providers. As a technical backstop, **PromptShield** inspects pasted text, typed prompts, and file attachments (`.csv`, `.json`, `.sql`, `.txt`, `.docx`, `.xlsx`, `.env`) **locally in browser memory before transmission**:

1. **Secrets & Credentials:** API keys (OpenAI, Anthropic, AWS, GCP, GitHub, Stripe, Slack), PEM private keys, JWT bearer tokens, and database connection URIs. *(Enforced via automatic tokenization or hard upload block).*
2. **Regulated Personal & Financial Identifiers:** Payment card numbers (Luhn-validated PAN), Social Security / Tax IDs, IBAN bank numbers, personal email addresses, and phone numbers.
3. **Client-Specific Confidential Identifiers:** Client legal names, unannounced product codenames, and internal domains configured in `[COMPANY NAME]`'s PromptShield custom policy dictionary.

## 4. Ephemeral Token Vault & Zero-Raw-Prompt Logging
- When sensitive identifiers are intercepted, PromptShield replaces them locally with reversible ephemeral placeholders (e.g., `[CLIENT_1]`, `[EMAIL_1]`) stored exclusively in volatile browser session memory (`chrome.storage.session`), which purges automatically upon session expiration or browser exit.
- Governance audit logs record **event timestamps, target AI domains, and anonymized category counts only**—chained with SHA-256 cryptographic hashes—without storing raw prompt text or client files on third-party DLP servers.

## 5. Verification & Monthly Audit Review
`[SECURITY / OPERATIONS LEAD]` reviews browser seat compliance and generates a monthly **AI Data Sanitization & Browser Governance Attestation PDF** available to enterprise clients upon request during security reviews.

---

**Approved By:** `___________________________`  
**Title:** `___________________________`  
**Date:** `[EFFECTIVE DATE]`
