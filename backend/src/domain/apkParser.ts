/**
 * ====================================================================================================
 * MODULE: Passive Android APK Static Analyzer (apkParser.ts)
 * ----------------------------------------------------------------------------------------------------
 * Parses raw `.apk` ZIP binaries completely passively in pure TypeScript + Node `zlib`/`crypto`
 * without ever installing, executing, or calling external tools (`aapt` / `apksigner`).
 *
 * Extracts:
 * - File hashes (SHA-256, SHA-1, MD5)
 * - Binary AndroidManifest.xml (AXML StringPool + XML tree) -> packageName & permissions
 * - Signing Certificate SHA-256 & Subject (APK Signature Scheme v2/v3 + v1 JAR PKCS#7)
 * - Embedded C2 URLs/domains, crypto wallets, and callback phones from manifest & classes*.dex
 * - Heuristic risk score & plain-language fraud signals
 * ====================================================================================================
 */

import crypto from 'node:crypto';
import zlib from 'node:zlib';
import { levelFor } from './assess.ts';
import { AppError } from './errors.ts';
import type { ApkAnalysis, ApkPermissionFlag, Brand } from './types.ts';

interface ZipEntry {
  name: string;
  method: number;
  compressedSize: number;
  uncompressedSize: number;
  localOffset: number;
}

interface DangerousPermDef {
  suffix: string;
  severity: 'critical' | 'high' | 'medium';
  points: number;
  impact: string;
}

const DANGEROUS_PERMS: DangerousPermDef[] = [
  { suffix: 'BIND_ACCESSIBILITY_SERVICE', severity: 'critical', points: 30, impact: 'Can read screen content, tap buttons silently, and steal banking PINs/OTPs.' },
  { suffix: 'BIND_DEVICE_ADMIN', severity: 'critical', points: 30, impact: 'Locks device-admin privileges to prevent victim from uninstalling the malware.' },
  { suffix: 'READ_SMS', severity: 'critical', points: 25, impact: 'Can silently read incoming bank OTPs and financial alerts.' },
  { suffix: 'RECEIVE_SMS', severity: 'critical', points: 25, impact: 'Can intercept incoming SMS messages in real time.' },
  { suffix: 'SEND_SMS', severity: 'critical', points: 25, impact: 'Can send unauthorized SMS messages (SIM/UPI hijacking and premium SMS fraud).' },
  { suffix: 'WRITE_SMS', severity: 'high', points: 20, impact: 'Can forge or delete incoming banking OTP messages from the inbox.' },
  { suffix: 'REQUEST_INSTALL_PACKAGES', severity: 'high', points: 20, impact: 'Dropper capability: can download and prompt silent installation of secondary malware.' },
  { suffix: 'INSTALL_PACKAGES', severity: 'high', points: 25, impact: 'Privileged silent package installation capability.' },
  { suffix: 'SYSTEM_ALERT_WINDOW', severity: 'high', points: 18, impact: 'Can draw invisible/fake overlay screens on top of banking apps.' },
  { suffix: 'PROCESS_OUTGOING_CALLS', severity: 'high', points: 18, impact: 'Can intercept or redirect outgoing support/bank phone calls.' },
  { suffix: 'RECEIVE_WAP_PUSH', severity: 'high', points: 18, impact: 'Can intercept WAP push provisioning messages silently.' },
  { suffix: 'CALL_PHONE', severity: 'medium', points: 12, impact: 'Can initiate calls or USSD call-forwarding codes automatically.' },
  { suffix: 'READ_CONTACTS', severity: 'medium', points: 12, impact: 'Can harvest your phone contact list for extortion or spreading scam links.' },
  { suffix: 'READ_CALL_LOG', severity: 'medium', points: 12, impact: 'Can read incoming/outgoing call history.' },
  { suffix: 'RECORD_AUDIO', severity: 'medium', points: 10, impact: 'Can record microphone audio.' },
  { suffix: 'RECEIVE_BOOT_COMPLETED', severity: 'medium', points: 8, impact: 'Auto-starts background service every time the phone restarts.' },
  { suffix: 'READ_PHONE_STATE', severity: 'medium', points: 8, impact: 'Reads device identifiers, SIM/IMEI state, and active phone calls.' },
  { suffix: 'QUERY_ALL_PACKAGES', severity: 'medium', points: 8, impact: 'Enumerates every banking and payment app installed on your phone.' },
];

export const DANGEROUS_PERM_NAMES: readonly string[] = DANGEROUS_PERMS.map((d) => d.suffix);

/** Scores a list of Android permission names using the framework's static APK permission weights. */
export function scoreApkPermissions(permissions: string[]): { flags: ApkPermissionFlag[]; score: number } {
  const flags: ApkPermissionFlag[] = [];
  let score = 0;
  for (const p of permissions) {
    const shortName = p.split('.').pop() ?? p;
    const def = DANGEROUS_PERMS.find((d) => d.suffix === shortName);
    if (def) {
      flags.push({ permission: shortName, severity: def.severity, impact: def.impact });
      score += def.points;
    }
  }
  return { flags, score: Math.min(100, score) };
}

const LURE_PKG_WORDS = /(kyc|rto|challan|parivahan|pmkisan|kisan|yojana|aadhaar|aadhar|pan.?card|electricity|mahavitaran|sbi.?reward|yono|hdfc|icici|axis|paytm|phonepe|loan|cash|reward|bonus|update|support)/i;

const IGNORED_ANDROID_HOSTS = new Set([
  'schemas.android.com', 'www.w3.org', 'play.google.com', 'fonts.googleapis.com',
  'fonts.gstatic.com', 'ns.adobe.com', 'www.apache.org', 'apache.org',
  'developer.android.com', 'github.com', 'opensource.org', 'example.com',
  'localhost', '127.0.0.1', 'firebase.google.com', 'www.googleapis.com',
  'pagead2.googlesyndication.com', 'crashlytics.com', 'app-measurement.com',
]);

// ====================================================================================================
// 1. PURE-TS ZIP PARSER (CENTRAL DIRECTORY + DEFLATE DECOMPRESSION)
// ====================================================================================================

function findEocd(buf: Buffer): { cdOffset: number; cdSize: number; entryCount: number } {
  const minOff = Math.max(0, buf.length - 65558);
  for (let i = buf.length - 22; i >= minOff; i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      const entryCount = buf.readUInt16LE(i + 10);
      const cdSize = buf.readUInt32LE(i + 12);
      const cdOffset = buf.readUInt32LE(i + 16);
      if (cdOffset < buf.length && cdOffset + cdSize <= i + 4) {
        return { cdOffset, cdSize, entryCount };
      }
    }
  }
  throw new AppError(400, 'invalid_apk', 'Uploaded file is not a valid ZIP/APK archive.');
}

function parseZipEntries(buf: Buffer): { entries: ZipEntry[]; cdOffset: number } {
  if (buf.length < 22 || buf.readUInt32LE(0) !== 0x04034b50) {
    throw new AppError(400, 'invalid_apk', 'File does not start with a valid APK/ZIP header.');
  }
  const { cdOffset, entryCount } = findEocd(buf);
  const entries: ZipEntry[] = [];
  let pos = cdOffset;
  const maxEntries = Math.min(entryCount || 20000, 30000);

  for (let i = 0; i < maxEntries && pos + 46 <= buf.length; i++) {
    if (buf.readUInt32LE(pos) !== 0x02014b50) break;
    const method = buf.readUInt16LE(pos + 10);
    const compressedSize = buf.readUInt32LE(pos + 20);
    const uncompressedSize = buf.readUInt32LE(pos + 24);
    const nameLen = buf.readUInt16LE(pos + 28);
    const extraLen = buf.readUInt16LE(pos + 30);
    const commentLen = buf.readUInt16LE(pos + 32);
    const localOffset = buf.readUInt32LE(pos + 42);
    if (pos + 46 + nameLen > buf.length) break;
    const name = buf.subarray(pos + 46, pos + 46 + nameLen).toString('utf8');
    entries.push({ name, method, compressedSize, uncompressedSize, localOffset });
    pos += 46 + nameLen + extraLen + commentLen;
  }
  return { entries, cdOffset };
}

function extractEntry(buf: Buffer, e: ZipEntry, maxOutputBytes = 16 * 1024 * 1024): Buffer | null {
  const off = e.localOffset;
  if (off + 30 > buf.length || buf.readUInt32LE(off) !== 0x04034b50) return null;
  const nameLen = buf.readUInt16LE(off + 26);
  const extraLen = buf.readUInt16LE(off + 28);
  const dataStart = off + 30 + nameLen + extraLen;
  const dataEnd = dataStart + e.compressedSize;
  if (dataEnd > buf.length || e.uncompressedSize > maxOutputBytes) return null;
  const raw = buf.subarray(dataStart, dataEnd);
  if (e.method === 0) return raw;
  if (e.method === 8) {
    try {
      return zlib.inflateRawSync(raw, { maxOutputLength: maxOutputBytes });
    } catch {
      return null;
    }
  }
  return null;
}

// ====================================================================================================
// 2. BINARY ANDROIDMANIFEST.XML (AXML) STRING POOL & TREE PARSER
// ====================================================================================================

function readLength8(b: Buffer, off: number): [number, number] {
  const b0 = b[off] ?? 0;
  if ((b0 & 0x80) === 0) return [b0, 1];
  const b1 = b[off + 1] ?? 0;
  return [((b0 & 0x7f) << 8) | b1, 2];
}

function readLength16(b: Buffer, off: number): [number, number] {
  const w0 = b.readUInt16LE(off);
  if ((w0 & 0x8000) === 0) return [w0, 2];
  const w1 = b.readUInt16LE(off + 2);
  return [((w0 & 0x7fff) << 16) | w1, 4];
}

function parseAxmlStrings(xmlBuf: Buffer): { strings: string[]; packageName?: string; permissions: string[] } {
  // Handle plain XML gracefully if provided
  const head = xmlBuf.subarray(0, 64).toString('utf8').trimStart();
  if (head.startsWith('<')) {
    const text = xmlBuf.toString('utf8');
    const pkg = text.match(/package\s*=\s*["']([^"']+)["']/)?.[1];
    const perms = [...new Set([...text.matchAll(/uses-permission[^>]*android:name\s*=\s*["']([^"']+)["']/g)].map((m) => m[1]!))];
    return { strings: [pkg ?? '', ...perms].filter(Boolean), packageName: pkg, permissions: perms };
  }

  if (xmlBuf.length < 16 || xmlBuf.readUInt16LE(0) !== 0x0003) {
    return { strings: [], permissions: [] };
  }

  const strings: string[] = [];
  let pos = xmlBuf.readUInt16LE(2); // file header size (typically 8)
  let packageName: string | undefined;
  const permSet = new Set<string>();

  while (pos + 8 <= xmlBuf.length) {
    const chunkType = xmlBuf.readUInt16LE(pos);
    const hdrSize = xmlBuf.readUInt16LE(pos + 2);
    const chunkSize = xmlBuf.readUInt32LE(pos + 4);
    if (chunkSize < 8 || pos + chunkSize > xmlBuf.length) break;

    if (chunkType === 0x0001 && pos + 28 <= xmlBuf.length) {
      // RES_STRING_POOL_TYPE
      const strCount = xmlBuf.readUInt32LE(pos + 8);
      const flags = xmlBuf.readUInt32LE(pos + 16);
      const stringsStart = xmlBuf.readUInt32LE(pos + 20);
      const isUtf8 = (flags & (1 << 8)) !== 0;
      const offsetsStart = pos + hdrSize;
      const poolDataStart = pos + stringsStart;

      for (let i = 0; i < strCount && offsetsStart + i * 4 + 4 <= xmlBuf.length; i++) {
        const strOff = poolDataStart + xmlBuf.readUInt32LE(offsetsStart + i * 4);
        if (strOff >= pos + chunkSize) { strings.push(''); continue; }
        try {
          if (isUtf8) {
            const [, u16LenBytes] = readLength8(xmlBuf, strOff);
            const [byteLen, byteLenBytes] = readLength8(xmlBuf, strOff + u16LenBytes);
            const start = strOff + u16LenBytes + byteLenBytes;
            const end = Math.min(xmlBuf.length, start + byteLen);
            strings.push(xmlBuf.subarray(start, end).toString('utf8'));
          } else {
            const [charLen, lenBytes] = readLength16(xmlBuf, strOff);
            const start = strOff + lenBytes;
            const end = Math.min(xmlBuf.length, start + charLen * 2);
            strings.push(xmlBuf.subarray(start, end).toString('utf16le'));
          }
        } catch {
          strings.push('');
        }
      }
    } else if (chunkType === 0x0102 && strings.length > 0 && pos + 36 <= xmlBuf.length) {
      // RES_XML_START_ELEMENT_TYPE
      const nameIdx = xmlBuf.readInt32LE(pos + 20);
      const attrStart = xmlBuf.readUInt16LE(pos + 24);
      const attrSize = xmlBuf.readUInt16LE(pos + 26);
      const attrCount = xmlBuf.readUInt16LE(pos + 28);
      const tagName = strings[nameIdx] ?? '';
      const attrBase = pos + 16 + attrStart;

      for (let a = 0; a < attrCount; a++) {
        const aOff = attrBase + a * attrSize;
        if (aOff + 20 > pos + chunkSize) break;
        const attrNameIdx = xmlBuf.readInt32LE(aOff + 4);
        const rawValIdx = xmlBuf.readInt32LE(aOff + 8);
        const dataType = xmlBuf[aOff + 15];
        const dataVal = xmlBuf.readInt32LE(aOff + 16);
        const attrName = strings[attrNameIdx] ?? '';
        const attrStrVal = rawValIdx >= 0 ? strings[rawValIdx] : dataType === 0x03 ? strings[dataVal] : undefined;

        if (tagName === 'manifest' && attrName === 'package' && attrStrVal && !packageName) {
          packageName = attrStrVal.trim();
        }
        if ((tagName === 'uses-permission' || tagName === 'uses-permission-sdk-23') && attrName === 'name' && attrStrVal) {
          permSet.add(attrStrVal.trim());
        }
      }
    }

    pos += chunkSize;
  }

  // Fallback permission harvest from string pool in case custom attributes masked uses-permission
  for (const s of strings) {
    if (/^[a-zA-Z0-9_.]+\.permission\.[A-Z0-9_]+$/.test(s)) {
      permSet.add(s);
    }
  }

  return { strings, packageName, permissions: [...permSet] };
}

// ====================================================================================================
// 3. SIGNING CERTIFICATE EXTRACTOR (APK SIG BLOCK V2/V3 & V1 JAR PKCS#7)
// ====================================================================================================

function extractCertSha256FromV2V3(buf: Buffer, cdOffset: number): { sha256?: string; subject?: string } {
  if (cdOffset < 40) return {};
  const magic = buf.subarray(cdOffset - 16, cdOffset).toString('ascii');
  if (magic !== 'APK Sig Block 42') return {};
  const sizeOfBlock = Number(buf.readBigUInt64LE(cdOffset - 24));
  const blockStart = cdOffset - 8 - sizeOfBlock;
  if (blockStart < 0 || blockStart + 16 >= cdOffset) return {};

  let pos = blockStart + 8;
  const pairsEnd = cdOffset - 24;
  while (pos + 12 <= pairsEnd) {
    const pairLen = Number(buf.readBigUInt64LE(pos));
    const pairId = buf.readUInt32LE(pos + 8);
    if (pairLen < 4 || pos + 8 + pairLen > pairsEnd) break;
    if (pairId === 0x7109871a || pairId === 0xf05368c0) {
      // APK Signature Scheme v2 / v3 value
      const val = buf.subarray(pos + 12, pos + 8 + pairLen);
      if (val.length >= 24) {
        // signers list len (4) -> first signer len (4) -> signedData len (4) -> digests len (4 + d) -> certs len (4) -> first cert len (4) -> DER
        try {
          const signerStart = 8;
          const signedDataLen = val.readUInt32LE(signerStart);
          const sd = val.subarray(signerStart + 4, signerStart + 4 + signedDataLen);
          const digestsLen = sd.readUInt32LE(0);
          const certsOff = 4 + digestsLen;
          const certsLen = sd.readUInt32LE(certsOff);
          if (certsLen >= 8 && certsOff + 8 < sd.length) {
            const firstCertLen = sd.readUInt32LE(certsOff + 4);
            const certDer = sd.subarray(certsOff + 8, certsOff + 8 + firstCertLen);
            if (certDer.length > 32) {
              const sha256 = crypto.createHash('sha256').update(certDer).digest('hex');
              let subject: string | undefined;
              try { subject = new crypto.X509Certificate(certDer).subject.replace(/\n/g, ', '); } catch { /* ignore */ }
              return { sha256, subject };
            }
          }
        } catch {
          // Malformed block; fall through to v1
        }
      }
    }
    pos += 8 + pairLen;
  }
  return {};
}

function readAsn1Length(buf: Buffer, off: number): [number, number] | null {
  if (off >= buf.length) return null;
  const first = buf[off]!;
  if ((first & 0x80) === 0) return [first, 1];
  const nBytes = first & 0x7f;
  if (nBytes === 0 || nBytes > 4 || off + 1 + nBytes > buf.length) return null;
  let len = 0;
  for (let i = 0; i < nBytes; i++) len = (len << 8) | buf[off + 1 + i]!;
  return [len, 1 + nBytes];
}

function extractCertSha256FromPkcs7(der: Buffer): { sha256?: string; subject?: string } {
  // Scan DER for valid embedded X.509 certificate starting with SEQUENCE (0x30) + SEQUENCE (0x30) tbsCertificate
  for (let i = 0; i + 16 < der.length; i++) {
    if (der[i] !== 0x30) continue;
    const outer = readAsn1Length(der, i + 1);
    if (!outer) continue;
    const [certBodyLen, hdrLen] = outer;
    const totalLen = 1 + hdrLen + certBodyLen;
    if (certBodyLen < 120 || i + totalLen > der.length) continue;
    const innerOff = i + 1 + hdrLen;
    if (der[innerOff] !== 0x30) continue;
    const candidate = der.subarray(i, i + totalLen);
    try {
      const cert = new crypto.X509Certificate(candidate);
      return {
        sha256: crypto.createHash('sha256').update(cert.raw).digest('hex'),
        subject: cert.subject.replace(/\n/g, ', '),
      };
    } catch {
      // keep scanning
    }
  }
  return {};
}

// ====================================================================================================
// 4. PUBLIC ENTRYPOINT: ANALYZE APK BUFFER PASSIVELY
// ====================================================================================================

const URL_SCAN_RE = /https?:\/\/([a-zA-Z0-9.-]+\.[a-zA-Z]{2,24})(?::\d+)?(?:\/[^\s"'<>\\]*)?/g;
const BTC_RE = /\b(bc1[a-z0-9]{25,62})\b/g;
const ETH_RE = /\b(0x[a-fA-F0-9]{40})\b/g;
const PHONE_RE = /(?:\+91[-.\s]?[6-9]\d{9})\b/g;

export function parseApkBuffer(buf: Buffer, filename = 'upload.apk', brands: Brand[] = []): ApkAnalysis {
  if (!Buffer.isBuffer(buf) || buf.length < 22) {
    throw new AppError(400, 'invalid_apk', 'Uploaded file is empty or too small to be an APK.');
  }

  const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
  const sha1 = crypto.createHash('sha1').update(buf).digest('hex');
  const md5 = crypto.createHash('md5').update(buf).digest('hex');

  const { entries, cdOffset } = parseZipEntries(buf);
  const manifestEntry = entries.find((e) => e.name === 'AndroidManifest.xml');
  const dexEntries = entries.filter((e) => /^classes\d*\.dex$/i.test(e.name));
  if (!manifestEntry && dexEntries.length === 0) {
    throw new AppError(400, 'invalid_apk', 'ZIP archive does not contain AndroidManifest.xml or classes.dex.');
  }

  let packageName: string | undefined;
  let permissions: string[] = [];
  const manifestStrings: string[] = [];
  if (manifestEntry) {
    const manifestBuf = extractEntry(buf, manifestEntry, 8 * 1024 * 1024);
    if (manifestBuf) {
      const parsed = parseAxmlStrings(manifestBuf);
      packageName = parsed.packageName;
      permissions = parsed.permissions;
      manifestStrings.push(...parsed.strings);
    }
  }

  // Signing certificate extraction (prefer v2/v3 block, fall back to v1 META-INF/*.RSA|DSA|EC)
  let signatureScheme: ApkAnalysis['signatureScheme'] = 'none';
  let certInfo = extractCertSha256FromV2V3(buf, cdOffset);
  if (certInfo.sha256) {
    signatureScheme = 'v2/v3';
  } else {
    const certEntry = entries.find((e) => /^META-INF\/.+\.(RSA|DSA|EC)$/i.test(e.name));
    if (certEntry) {
      const certDer = extractEntry(buf, certEntry, 2 * 1024 * 1024);
      if (certDer) {
        certInfo = extractCertSha256FromPkcs7(certDer);
        if (certInfo.sha256) signatureScheme = 'v1-jar';
      }
    }
  }

  // Scan manifest strings + classes*.dex (bounded per dex to stay fast) for C2 URLs, wallets, and phones
  const domains = new Set<string>();
  const wallets = new Set<string>();
  const phones = new Set<string>();

  const scanText = (txt: string): void => {
    for (const m of txt.matchAll(URL_SCAN_RE)) {
      const host = m[1]!.toLowerCase();
      if (!IGNORED_ANDROID_HOSTS.has(host) && !host.endsWith('.android.com') && !host.endsWith('.google.com')) {
        domains.add(host);
      }
    }
    for (const m of txt.matchAll(BTC_RE)) wallets.add(m[1]!);
    for (const m of txt.matchAll(ETH_RE)) wallets.add(m[1]!.toLowerCase());
    for (const m of txt.matchAll(PHONE_RE)) phones.add(m[0]!.replace(/[\s.-]/g, ''));
  };

  if (manifestStrings.length) scanText(manifestStrings.join('\n'));
  for (const dex of dexEntries.slice(0, 4)) {
    const dexBuf = extractEntry(buf, dex, 12 * 1024 * 1024);
    if (dexBuf) scanText(dexBuf.subarray(0, 6 * 1024 * 1024).toString('latin1'));
  }

  // Score permissions, debug certificates, impersonation lures, and C2 endpoints
  const { flags: dangerousPermissions, score: permScore } = scoreApkPermissions(permissions);
  const reasons: string[] = [];
  let score = permScore;

  if (dangerousPermissions.some((d) => d.severity === 'critical')) {
    const crits = dangerousPermissions.filter((d) => d.severity === 'critical').map((d) => d.permission);
    reasons.push(`Requests critical fraud/spyware permissions: ${crits.join(', ')}.`);
  }
  const highs = dangerousPermissions.filter((d) => d.severity === 'high').map((d) => d.permission);
  if (highs.length) {
    reasons.push(`Requests high-risk dropper/overlay permissions: ${highs.join(', ')}.`);
  }

  const isDebugSigned = !!(certInfo.subject && /Android Debug/i.test(certInfo.subject));
  if (isDebugSigned) {
    score += 15;
    reasons.push('Signed with generic Android Debug certificate instead of a verified production developer key.');
  } else if (signatureScheme === 'none') {
    score += 20;
    reasons.push('APK has no readable signing certificate (unsigned or tampered archive).');
  }

  if (packageName) {
    const pkgLower = packageName.toLowerCase();
    const officialPkgBrand = brands.find((b) =>
      (b.packages ?? []).some((p) => p.toLowerCase() === pkgLower)
    );

    if (officialPkgBrand) {
      const signers = (officialPkgBrand.signers ?? []).map((s) => s.toLowerCase().replace(/[:\s]/g, ''));
      if (signers.length > 0 && certInfo.sha256 && !signers.includes(certInfo.sha256.toLowerCase())) {
        score += 45;
        reasons.push(
          `Package (${packageName}) claims to be official "${officialPkgBrand.name}", but its signing certificate does NOT match the verified developer key (repackaged/trojanized APK).`
        );
      }
    } else if (LURE_PKG_WORDS.test(packageName)) {
      const matchedBrand = brands.find((b) => pkgLower.includes(b.name.toLowerCase()));
      score += 25;
      reasons.push(
        matchedBrand
          ? `Package name (${packageName}) contains high-value brand/lure term matching "${matchedBrand.name}" and is not in the official package registry.`
          : `Package name (${packageName}) uses banking/government lure terminology commonly seen in WhatsApp APK scams.`
      );
    }
  }

  const domList = [...domains].slice(0, 20);
  if (domList.includes('api.telegram.org')) {
    score += 25;
    reasons.push('Embeds Telegram Bot API (api.telegram.org) — frequently used by SMS-stealer APKs to exfiltrate OTPs.');
  } else if (domList.length > 0) {
    score += 10;
    reasons.push(`Contains ${domList.length} external server/C2 URL(s) inside app code or manifest.`);
  }

  if (wallets.size > 0) {
    score += 20;
    reasons.push(`Hardcodes ${wallets.size} cryptocurrency wallet address(es).`);
  }

  score = Math.min(100, score);
  if (reasons.length === 0) {
    reasons.push('No known spyware permissions, debug certificates, or C2 triggers detected statically.');
  }

  return {
    filename: filename.replace(/[^a-zA-Z0-9._-]/g, '_'),
    sizeBytes: buf.length,
    sha256,
    sha1,
    md5,
    packageName,
    signerSha256: certInfo.sha256,
    signerSubject: certInfo.subject,
    isDebugSigned,
    signatureScheme,
    entryCount: entries.length,
    dexCount: dexEntries.length,
    hasNativeLibs: entries.some((e) => /^lib\/.+\.so$/i.test(e.name)),
    permissions,
    dangerousPermissions,
    extractedDomains: domList,
    extractedWallets: [...wallets].slice(0, 10),
    extractedPhones: [...phones].slice(0, 10),
    riskScore: score,
    level: levelFor(score),
    reasons,
  };
}
