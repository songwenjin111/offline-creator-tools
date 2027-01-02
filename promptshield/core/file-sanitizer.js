/**
 * PromptShield File & OOXML Sanitizer
 * Inspects attachments (.env, .pem, .csv, .json, .sql, .txt, .md, and .docx/.xlsx/.pptx via zero-dep ZIP+Deflate XML parsing)
 * 100% locally in memory before upload to ChatGPT, Claude, Gemini, DeepSeek, or Copilot.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory(require('./scanner'));
  } else {
    root.PromptShieldFileSanitizer = factory(root.PromptShieldScanner);
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function (Scanner) {
  'use strict';

  const HARD_BLOCKED_NAMES = /^(?:\.env(?:\..+)?|\.npmrc|\.pypirc|\.netrc|kubeconfig|id_rsa|id_ed25519|id_ecdsa|credentials\.json|service[-_]?account.*\.json|terraform\.tfstate(?:\.backup)?)$/i;
  const HARD_BLOCKED_EXTS = /\.(?:pem|key|pfx|p12|ppk|kdbx|jks|keystore|ovpn|tfvars)$/i;
  const TEXT_SANITIZABLE_EXTS = /\.(?:txt|md|markdown|csv|tsv|json|jsonl|yaml|yml|sql|log|xml|svg|html|htm|js|jsx|ts|tsx|py|rb|go|java|cs|php|sh|ps1|ini|conf|cfg|toml)$/i;
  const OOXML_EXTS = /\.(?:docx|xlsx|pptx)$/i;
  const PDF_EXT = /\.pdf$/i;

  const MAX_TEXT_BYTES = 5 * 1024 * 1024; // 5 MB local fast scan
  const MAX_OOXML_BYTES = 12 * 1024 * 1024; // 12 MB Office & PDF doc scan
  const MAX_UNCOMPRESSED_XML_BYTES = 25 * 1024 * 1024; // 25 MB ZIP/Flate-bomb memory guard

  /** Decompress raw deflate or zlib deflate bytes safely with backpressure-aware pipeThrough */
  async function inflateBytes(compressedBytes, format = 'deflate-raw') {
    if (typeof DecompressionStream !== 'undefined') {
      const stream = new Blob([compressedBytes]).stream().pipeThrough(new DecompressionStream(format));
      const buf = await new Response(stream).arrayBuffer();
      return new Uint8Array(buf);
    }
    if (typeof require === 'function') {
      const zlib = require('zlib');
      const fn = format === 'deflate' ? zlib.inflateSync : zlib.inflateRawSync;
      return new Uint8Array(fn(Buffer.from(compressedBytes), { maxOutputLength: MAX_UNCOMPRESSED_XML_BYTES }));
    }
    throw new Error('No deflate decompressor available');
  }

  function inflateRawBytes(compressedBytes) {
    return inflateBytes(compressedBytes, 'deflate-raw');
  }

  /** Decode PDF literal string escapes (\n, \r, \t, \(, \), \\, and \ddd octal) */
  function decodePdfLiteral(str) {
    let out = '';
    for (let i = 0; i < str.length; i++) {
      const c = str[i];
      if (c !== '\\') {
        out += c;
        continue;
      }
      const next = str[++i];
      if (next === undefined) break;
      if (next === 'n') out += '\n';
      else if (next === 'r') out += '\r';
      else if (next === 't') out += '\t';
      else if (next >= '0' && next <= '7') {
        let oct = next;
        if (str[i + 1] >= '0' && str[i + 1] <= '7') oct += str[++i];
        if (str[i + 1] >= '0' && str[i + 1] <= '7') oct += str[++i];
        out += String.fromCharCode(parseInt(oct, 8));
      } else {
        out += next;
      }
    }
    return out;
  }

  /** Extract text tokens from a decompressed PDF content stream or uncompressed page stream */
  function parsePdfTextOperators(latinStr) {
    const parts = [];
    // 1. Parenthesized strings (...) used in Tj and TJ arrays
    let i = 0;
    const n = latinStr.length;
    while (i < n) {
      if (latinStr[i] === '(') {
        let depth = 1;
        let j = i + 1;
        let buf = '';
        while (j < n && depth > 0) {
          const ch = latinStr[j];
          if (ch === '\\') {
            buf += ch + (latinStr[j + 1] || '');
            j += 2;
            continue;
          }
          if (ch === '(') depth++;
          else if (ch === ')') {
            depth--;
            if (depth === 0) break;
          }
          buf += ch;
          j++;
        }
        const decoded = decodePdfLiteral(buf);
        if (decoded.trim()) parts.push(decoded);
        i = j + 1;
      } else if (latinStr[i] === '<' && latinStr[i + 1] !== '<') {
        // 2. Hex strings <FEFF0041...> (UTF-16BE or ASCII hex)
        const close = latinStr.indexOf('>', i + 1);
        if (close !== -1 && close - i <= 4096) {
          const hex = latinStr.slice(i + 1, close).replace(/\s+/g, '');
          if (/^[0-9A-Fa-f]{4,}$/.test(hex) && hex.length % 2 === 0) {
            if (hex.toUpperCase().startsWith('FEFF') && hex.length % 4 === 0) {
              let u16 = '';
              for (let k = 4; k < hex.length; k += 4) {
                u16 += String.fromCharCode(parseInt(hex.slice(k, k + 4), 16));
              }
              if (u16.trim()) parts.push(u16);
            }
          }
          i = close + 1;
        } else {
          i++;
        }
      } else {
        i++;
      }
    }
    return parts.join(' ');
  }

  /** Zero-dependency in-memory PDF text extractor supporting uncompressed & /FlateDecode streams */
  async function extractPdfText(arrayBuffer) {
    const bytes = new Uint8Array(arrayBuffer);
    const latin = new TextDecoder('latin1').decode(bytes);
    if (!latin.startsWith('%PDF-')) throw new Error('Invalid PDF header');
    if (/\/Encrypt\b/.test(latin)) throw new Error('Password-encrypted PDF');

    const chunks = [];
    let totalOut = 0;
    const streamRe = /<<([\s\S]*?)>>\s*stream\r?\n/g;
    let m;
    while ((m = streamRe.exec(latin)) !== null) {
      const dict = m[1];
      const dataStart = m.index + m[0].length;
      const endIdx = latin.indexOf('endstream', dataStart);
      if (endIdx === -1) break;
      let dataEnd = endIdx;
      if (latin[dataEnd - 1] === '\n') dataEnd--;
      if (latin[dataEnd - 1] === '\r') dataEnd--;
      if (dataEnd <= dataStart) continue;

      // Skip raw image streams (/Subtype /Image)
      if (/\/Subtype\s*\/Image\b/.test(dict)) continue;

      const rawSlice = bytes.subarray(dataStart, dataEnd);
      let streamStr = '';
      if (/\/FlateDecode\b/.test(dict)) {
        let inflated = null;
        try {
          inflated = await inflateBytes(rawSlice, 'deflate');
        } catch (_e1) {
          try { inflated = await inflateBytes(rawSlice, 'deflate-raw'); } catch (_e2) {}
        }
        if (!inflated) continue;
        totalOut += inflated.byteLength;
        if (totalOut > MAX_UNCOMPRESSED_XML_BYTES) throw new Error('PDF exceeds 25 MB decompression safety cap');
        streamStr = new TextDecoder('latin1').decode(inflated);
      } else if (!/\/Filter\b/.test(dict)) {
        streamStr = latin.slice(dataStart, dataEnd);
      }

      if (streamStr && (streamStr.includes('(') || streamStr.includes('<FEFF') || streamStr.includes('BT'))) {
        const extracted = parsePdfTextOperators(streamStr);
        if (extracted.trim()) chunks.push(extracted.trim());
      }
    }
    return chunks.join('\n');
  }

  /** Extract readable XML text entries (including comments, footnotes & speaker notes) from an OOXML ZIP buffer */
  async function extractOoxmlText(arrayBuffer) {
    const bytes = new Uint8Array(arrayBuffer);
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    // Locate End of Central Directory (0x06054b50) scanning backwards from end
    let eocdOffset = -1;
    const minSearch = Math.max(0, bytes.length - 65558);
    for (let i = bytes.length - 22; i >= minSearch; i--) {
      if (view.getUint32(i, true) === 0x06054b50) {
        eocdOffset = i;
        break;
      }
    }
    if (eocdOffset === -1) throw new Error('Invalid OOXML ZIP container');

    const totalEntries = view.getUint16(eocdOffset + 10, true);
    const cdOffset = view.getUint32(eocdOffset + 16, true);
    const dec = new TextDecoder('utf-8');
    const targetXmlRe = /^(?:word\/(?:document|header\d*|footer\d*|comments|footnotes|endnotes)\.xml|xl\/(?:sharedStrings|comments\d*)\.xml|xl\/worksheets\/sheet\d+\.xml|ppt\/slides\/slide\d+\.xml|ppt\/notesSlides\/notesSlide\d+\.xml)$/i;

    let ptr = cdOffset;
    let totalUncompressed = 0;
    const chunks = [];
    for (let e = 0; e < totalEntries && ptr + 46 <= bytes.length; e++) {
      if (view.getUint32(ptr, true) !== 0x02014b50) break;
      const gpFlags = view.getUint16(ptr + 8, true);
      const method = view.getUint16(ptr + 10, true);
      const compSize = view.getUint32(ptr + 20, true);
      const uncompSize = view.getUint32(ptr + 24, true);
      const nameLen = view.getUint16(ptr + 28, true);
      const extraLen = view.getUint16(ptr + 30, true);
      const commentLen = view.getUint16(ptr + 32, true);
      const localHeaderOffset = view.getUint32(ptr + 42, true);
      const entryName = dec.decode(bytes.subarray(ptr + 46, ptr + 46 + nameLen));
      ptr += 46 + nameLen + extraLen + commentLen;

      if (!targetXmlRe.test(entryName)) continue;
      if ((gpFlags & 1) !== 0) throw new Error('Encrypted Office ZIP entry');
      totalUncompressed += uncompSize;
      if (uncompSize > MAX_UNCOMPRESSED_XML_BYTES || totalUncompressed > MAX_UNCOMPRESSED_XML_BYTES) {
        throw new Error('Office XML exceeds 25 MB decompression safety cap');
      }
      if (localHeaderOffset + 30 > bytes.length) continue;
      const lfNameLen = view.getUint16(localHeaderOffset + 26, true);
      const lfExtraLen = view.getUint16(localHeaderOffset + 28, true);
      const dataStart = localHeaderOffset + 30 + lfNameLen + lfExtraLen;
      if (dataStart + compSize > bytes.length) throw new Error('Truncated Office ZIP entry');
      const compSlice = bytes.subarray(dataStart, dataStart + compSize);

      let xmlBytes = null;
      if (method === 0) xmlBytes = compSlice;
      else if (method === 8) xmlBytes = await inflateRawBytes(compSlice);
      if (!xmlBytes) continue;

      const xmlStr = dec.decode(xmlBytes);
      // Convert paragraph/cell boundaries to spaces/newlines before stripping XML tags
      const plain = xmlStr
        .replace(/<\/(?:w:p|row|a:p|si)>/gi, '\n')
        .replace(/<\/(?:w:tc|c)>/gi, '\t')
        .replace(/<[^>]+>/g, '')
        .replace(/&amp;/g, '&')
        .replace(/&lt;/g, '<')
        .replace(/&gt;/g, '>')
        .replace(/&quot;/g, '"')
        .replace(/&apos;/g, "'");
      if (plain.trim()) chunks.push(plain.trim());
    }
    return chunks.join('\n');
  }

  /**
   * Inspect a File / virtual file descriptor:
   * fileLike: { name: string, size: number, type?: string, text?: () => Promise<string>, arrayBuffer?: () => Promise<ArrayBuffer> }
   */
  async function inspectAttachment(fileLike, policy = {}, existingVault = null) {
    const name = String(fileLike?.name || 'unnamed');
    const size = Number(fileLike?.size || 0);

    // 1. Immediate filename / extension block for raw credential files
    if (HARD_BLOCKED_NAMES.test(name) || HARD_BLOCKED_EXTS.test(name)) {
      return {
        decision: 'BLOCK',
        reason: `Credential/secret file "${name}" is blocked by zero-trust upload policy.`,
        fileName: name,
        totalRedacted: 1,
        categoryCounts: { SECRET: 1 },
        canSanitizeCopy: false,
        sanitizedContent: null,
        vault: existingVault || Scanner.createEmptyVault()
      };
    }

    // 2. Plain-text & structured data files (can auto-generate a scrubbed replacement file!)
    if (TEXT_SANITIZABLE_EXTS.test(name) || /^text\//i.test(fileLike?.type || '') || /svg\+xml/i.test(fileLike?.type || '')) {
      if (size > MAX_TEXT_BYTES) {
        return {
          decision: 'WARN_UNSCANNED',
          reason: `File "${name}" exceeds 5 MB inline browser scan cap.`,
          fileName: name,
          totalRedacted: 0,
          categoryCounts: {},
          canSanitizeCopy: false,
          sanitizedContent: null,
          vault: existingVault || Scanner.createEmptyVault()
        };
      }
      const rawText = typeof fileLike.text === 'function'
        ? await fileLike.text()
        : new TextDecoder('utf-8').decode(await fileLike.arrayBuffer());

      const res = Scanner.scrubWithVault(rawText, policy, existingVault);
      if (res.totalRedacted === 0) {
        return {
          decision: 'ALLOW',
          reason: 'Clean — zero sensitive items detected.',
          fileName: name,
          totalRedacted: 0,
          categoryCounts: {},
          canSanitizeCopy: false,
          sanitizedContent: null,
          vault: res.vault
        };
      }

      if (res.hasHighSeveritySecret && policy.blockFilesWithSecrets !== false) {
        return {
          decision: 'SANITIZE_OR_BLOCK',
          reason: `Detected ${res.totalRedacted} sensitive item(s) including live secrets/keys in "${name}".`,
          fileName: name,
          totalRedacted: res.totalRedacted,
          categoryCounts: res.categoryCounts,
          canSanitizeCopy: true,
          sanitizedContent: res.sanitizedText,
          vault: res.vault
        };
      }

      return {
        decision: 'SANITIZE',
        reason: `Redacted ${res.totalRedacted} sensitive item(s) inside "${name}".`,
        fileName: name,
        totalRedacted: res.totalRedacted,
        categoryCounts: res.categoryCounts,
        canSanitizeCopy: true,
        sanitizedContent: res.sanitizedText,
        vault: res.vault
      };
    }

    // 3. OOXML Office files (.docx, .xlsx, .pptx) — scan extracted XML text locally!
    if (OOXML_EXTS.test(name)) {
      if (size > MAX_OOXML_BYTES) {
        return {
          decision: 'WARN_UNSCANNED',
          reason: `Office document "${name}" exceeds 12 MB local scan cap.`,
          fileName: name,
          totalRedacted: 0,
          categoryCounts: {},
          canSanitizeCopy: false,
          sanitizedContent: null,
          vault: existingVault || Scanner.createEmptyVault()
        };
      }
      try {
        const buf = await fileLike.arrayBuffer();
        const extractedText = await extractOoxmlText(buf);
        const res = Scanner.scrubWithVault(extractedText, policy, existingVault);
        if (res.totalRedacted === 0) {
          return {
            decision: 'ALLOW',
            reason: `Scanned Office XML inside "${name}" locally — clean.`,
            fileName: name,
            totalRedacted: 0,
            categoryCounts: {},
            canSanitizeCopy: false,
            sanitizedContent: null,
            vault: res.vault
          };
        }
        return {
          decision: 'BLOCK',
          reason: `Blocked "${name}": found ${res.totalRedacted} sensitive item(s) (${Object.keys(res.categoryCounts).join(', ')}) inside Office document.`,
          fileName: name,
          totalRedacted: res.totalRedacted,
          categoryCounts: res.categoryCounts,
          canSanitizeCopy: true,
          // Offer clean extracted text fallback if the employee still needs AI analysis without leaking raw Office PII
          sanitizedContent: res.sanitizedText,
          sanitizedFileName: name.replace(OOXML_EXTS, '.sanitized.txt'),
          vault: res.vault
        };
      } catch (err) {
        return {
          decision: 'WARN_UNSCANNED',
          reason: `Could not inspect encrypted/non-standard Office container "${name}": ${err.message}`,
          fileName: name,
          totalRedacted: 0,
          categoryCounts: {},
          canSanitizeCopy: false,
          sanitizedContent: null,
          vault: existingVault || Scanner.createEmptyVault()
        };
      }
    }

    // 4. Local PDF files (.pdf) — decompress /FlateDecode streams & inspect text layer in RAM!
    if (PDF_EXT.test(name) || fileLike?.type === 'application/pdf') {
      if (size > MAX_OOXML_BYTES) {
        return {
          decision: 'WARN_UNSCANNED',
          reason: `PDF "${name}" exceeds 12 MB local scan cap.`,
          fileName: name,
          totalRedacted: 0,
          categoryCounts: {},
          canSanitizeCopy: false,
          sanitizedContent: null,
          vault: existingVault || Scanner.createEmptyVault()
        };
      }
      try {
        const buf = await fileLike.arrayBuffer();
        const pdfText = await extractPdfText(buf);
        if (!pdfText.trim()) {
          return {
            decision: 'WARN_UNSCANNED',
            reason: `Image/scanned PDF "${name}" has no extractable text layer — verify manually before uploading.`,
            fileName: name,
            totalRedacted: 0,
            categoryCounts: {},
            canSanitizeCopy: false,
            sanitizedContent: null,
            vault: existingVault || Scanner.createEmptyVault()
          };
        }
        const res = Scanner.scrubWithVault(pdfText, policy, existingVault);
        if (res.totalRedacted === 0) {
          return {
            decision: 'ALLOW',
            reason: `Scanned PDF text streams inside "${name}" locally — clean.`,
            fileName: name,
            totalRedacted: 0,
            categoryCounts: {},
            canSanitizeCopy: false,
            sanitizedContent: null,
            vault: res.vault
          };
        }
        return {
          decision: 'BLOCK',
          reason: `Blocked PDF "${name}": detected ${res.totalRedacted} sensitive item(s) (${Object.keys(res.categoryCounts).join(', ')}) inside PDF text streams.`,
          fileName: name,
          totalRedacted: res.totalRedacted,
          categoryCounts: res.categoryCounts,
          canSanitizeCopy: true,
          sanitizedContent: res.sanitizedText,
          sanitizedFileName: name.replace(PDF_EXT, '.sanitized.txt'),
          vault: res.vault
        };
      } catch (err) {
        return {
          decision: 'WARN_UNSCANNED',
          reason: `Could not inspect PDF "${name}" locally: ${err.message}`,
          fileName: name,
          totalRedacted: 0,
          categoryCounts: {},
          canSanitizeCopy: false,
          sanitizedContent: null,
          vault: existingVault || Scanner.createEmptyVault()
        };
      }
    }

    return {
      decision: 'ALLOW',
      reason: 'Binary media/unstructured format passed.',
      fileName: name,
      totalRedacted: 0,
      categoryCounts: {},
      canSanitizeCopy: false,
      sanitizedContent: null,
      vault: existingVault || Scanner.createEmptyVault()
    };
  }

  /** Cryptographic SHA-256 hash chain helper for tamper-evident zero-PII audit logs */
  async function sha256Hex(str) {
    const data = new TextEncoder().encode(String(str));
    if (typeof crypto !== 'undefined' && crypto.subtle) {
      const digest = await crypto.subtle.digest('SHA-256', data);
      return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('');
    }
    if (typeof require === 'function') {
      return require('crypto').createHash('sha256').update(Buffer.from(data)).digest('hex');
    }
    throw new Error('No SHA-256 implementation available');
  }

  async function buildAuditEvent({ prevHash = 'GENESIS', seq = 1, ts, host, policyVer = 1, action, categoryCounts }) {
    const canonical = JSON.stringify({
      seq,
      ts: ts || new Date().toISOString(),
      host: String(host || 'local'),
      policyVer: Number(policyVer || 1),
      action: String(action),
      categoryCounts: Object.fromEntries(
        Object.entries(categoryCounts || {}).sort(([a], [b]) => a.localeCompare(b))
      ),
      prevHash
    });
    const eventHash = await sha256Hex(canonical);
    return {
      ...JSON.parse(canonical),
      eventHash
    };
  }

  async function verifyAuditChain(events) {
    if (!Array.isArray(events) || events.length === 0) {
      return { valid: true, totalEvents: 0, headHash: 'GENESIS' };
    }
    const firstSeq = Number(events[0].seq);
    if (!Number.isInteger(firstSeq) || firstSeq < 1) {
      return { valid: false, brokenAtSeq: 1, reason: 'Invalid starting sequence number' };
    }
    let expectedPrev = firstSeq === 1 ? 'GENESIS' : events[0].prevHash;
    let expectedSeq = firstSeq;
    for (let i = 0; i < events.length; i++) {
      const ev = events[i];
      if (ev.prevHash !== expectedPrev || ev.seq !== expectedSeq) {
        return { valid: false, brokenAtSeq: expectedSeq, reason: 'Broken prevHash or sequence link' };
      }
      const recomputed = await buildAuditEvent(ev);
      if (recomputed.eventHash !== ev.eventHash) {
        return { valid: false, brokenAtSeq: expectedSeq, reason: 'Event payload hash mismatch (tampered)' };
      }
      expectedPrev = ev.eventHash;
      expectedSeq += 1;
    }
    return { valid: true, totalEvents: events.length, headHash: expectedPrev };
  }

  return {
    extractOoxmlText,
    extractPdfText,
    inspectAttachment,
    sha256Hex,
    buildAuditEvent,
    verifyAuditChain
  };
});
