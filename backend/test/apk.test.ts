import test from 'node:test';
import assert from 'node:assert/strict';
import zlib from 'node:zlib';
import { config } from '../src/config.ts';
import { memoryAdapters, wire } from '../src/container.ts';
import { parseApkBuffer } from '../src/domain/apkParser.ts';

function buildZip(entries: Array<{ name: string; data: Buffer; deflate?: boolean }>): Buffer {
  const locals: Buffer[] = [];
  const cds: Buffer[] = [];
  let offset = 0;

  for (const e of entries) {
    const nameBuf = Buffer.from(e.name, 'utf8');
    const method = e.deflate ? 8 : 0;
    const comp = e.deflate ? zlib.deflateRawSync(e.data) : e.data;

    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt32LE(comp.length, 18);
    lfh.writeUInt32LE(e.data.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);

    const localRec = Buffer.concat([lfh, nameBuf, comp]);
    locals.push(localRec);

    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(20, 4);
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt16LE(method, 10);
    cdh.writeUInt32LE(comp.length, 20);
    cdh.writeUInt32LE(e.data.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt32LE(offset, 42);
    cds.push(Buffer.concat([cdh, nameBuf]));

    offset += localRec.length;
  }

  const cdBuf = Buffer.concat(cds);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);

  return Buffer.concat([...locals, cdBuf, eocd]);
}

function buildBinaryAxmlManifest(strings: string[]): Buffer {
  // Minimal valid Android Binary XML (0x0003) with UTF-8 StringPool (0x0001) + <manifest package=...> + <uses-permission android:name=...>
  const encodedStrings: Buffer[] = [];
  const offsets: number[] = [];
  let dataLen = 0;
  for (const s of strings) {
    offsets.push(dataLen);
    const bytes = Buffer.from(s, 'utf8');
    const rec = Buffer.concat([Buffer.from([bytes.length, bytes.length]), bytes, Buffer.from([0])]);
    encodedStrings.push(rec);
    dataLen += rec.length;
  }
  while (dataLen % 4 !== 0) {
    encodedStrings.push(Buffer.from([0]));
    dataLen++;
  }

  const spHdrSize = 28;
  const offsetsSize = strings.length * 4;
  const stringsStart = spHdrSize + offsetsSize;
  const spChunkSize = stringsStart + dataLen;
  const sp = Buffer.alloc(spChunkSize);
  sp.writeUInt16LE(0x0001, 0);
  sp.writeUInt16LE(spHdrSize, 2);
  sp.writeUInt32LE(spChunkSize, 4);
  sp.writeUInt32LE(strings.length, 8);
  sp.writeUInt32LE(1 << 8, 16); // UTF-8 flag
  sp.writeUInt32LE(stringsStart, 20);
  offsets.forEach((off, i) => sp.writeUInt32LE(off, spHdrSize + i * 4));
  Buffer.concat(encodedStrings).copy(sp, stringsStart);

  // Build StartElement for <manifest package="com.fake.sbi.kyc">
  const makeStartElem = (tagIdx: number, attrNameIdx: number, attrValIdx: number): Buffer => {
    const c = Buffer.alloc(36 + 20);
    c.writeUInt16LE(0x0102, 0);
    c.writeUInt16LE(16, 2);
    c.writeUInt32LE(56, 4);
    c.writeInt32LE(-1, 16); // ns
    c.writeInt32LE(tagIdx, 20);
    c.writeUInt16LE(20, 24); // attrStart
    c.writeUInt16LE(20, 26); // attrSize
    c.writeUInt16LE(1, 28); // attrCount
    // Attribute at offset 36
    c.writeInt32LE(-1, 36);
    c.writeInt32LE(attrNameIdx, 40);
    c.writeInt32LE(attrValIdx, 44);
    c[51] = 0x03; // TYPE_STRING
    c.writeInt32LE(attrValIdx, 52);
    return c;
  };

  // strings: [0:'manifest', 1:'package', 2:'com.fake.sbi.kyc', 3:'uses-permission', 4:'name', 5:'android.permission.READ_SMS', 6:'android.permission.BIND_ACCESSIBILITY_SERVICE']
  const el1 = makeStartElem(0, 1, 2);
  const el2 = makeStartElem(3, 4, 5);
  const el3 = makeStartElem(3, 4, 6);

  const totalSize = 8 + sp.length + el1.length + el2.length + el3.length;
  const hdr = Buffer.alloc(8);
  hdr.writeUInt16LE(0x0003, 0);
  hdr.writeUInt16LE(8, 2);
  hdr.writeUInt32LE(totalSize, 4);
  return Buffer.concat([hdr, sp, el1, el2, el3]);
}

test('parseApkBuffer rejects non-APK files cleanly', () => {
  assert.throws(() => parseApkBuffer(Buffer.from('tiny'), 'tiny.apk'), /empty or too small/);
  assert.throws(() => parseApkBuffer(Buffer.from('this is definitely not a zip file at all'), 'bad.apk'), /not start with a valid APK\/ZIP/);
  const emptyZip = buildZip([{ name: 'readme.txt', data: Buffer.from('hello') }]);
  assert.throws(() => parseApkBuffer(emptyZip, 'notapp.apk'), /does not contain AndroidManifest\.xml/);
});

test('parseApkBuffer parses binary AndroidManifest.xml, dangerous permissions, and DEX C2 indicators', () => {
  const manifest = buildBinaryAxmlManifest([
    'manifest', 'package', 'com.fake.sbi.kyc',
    'uses-permission', 'name',
    'android.permission.READ_SMS',
    'android.permission.BIND_ACCESSIBILITY_SERVICE',
  ]);
  const dex = Buffer.from(
    'dex\n035\0https://api.telegram.org/bot123/sendMessage https://sbi-kyc-update.top/hook bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh +919876543210',
    'latin1'
  );
  const apkBuf = buildZip([
    { name: 'AndroidManifest.xml', data: manifest, deflate: true },
    { name: 'classes.dex', data: dex, deflate: true },
  ]);

  const res = parseApkBuffer(apkBuf, 'SBI_KYC_Update.apk', [{ name: 'sbi', domains: ['onlinesbi.sbi'] }]);
  assert.equal(res.packageName, 'com.fake.sbi.kyc');
  assert.ok(res.permissions.includes('android.permission.READ_SMS'));
  assert.ok(res.permissions.includes('android.permission.BIND_ACCESSIBILITY_SERVICE'));
  assert.equal(res.dangerousPermissions.length, 2);
  assert.ok(res.extractedDomains.includes('api.telegram.org'));
  assert.ok(res.extractedDomains.includes('sbi-kyc-update.top'));
  assert.ok(res.extractedWallets.includes('bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh'));
  assert.ok(res.extractedPhones.includes('+919876543210'));
  assert.equal(res.level, 'high');
  assert.ok(res.riskScore >= 60);
});

test('SearchService.analyzeApk ingests APK into OSINT graph and detects repeat uploads', async () => {
  const s = wire(memoryAdapters(), { ...config, mode: 'offline' });
  const manifest = Buffer.from('<manifest package="com.rto.challan.pay"><uses-permission android:name="android.permission.READ_SMS"/></manifest>', 'utf8');
  const dex = Buffer.from('https://rto-challan-pay.xyz/gate', 'latin1');
  const apkBuf = buildZip([
    { name: 'AndroidManifest.xml', data: manifest },
    { name: 'classes.dex', data: dex },
  ]);
  const user = { id: 'u1', email: 'u@example.com', name: 'Tester', role: 'user' as const };

  const first = await s.search.analyzeApk(user, apkBuf, 'RTO_Challan.apk');
  assert.equal(first.relatedScan?.scannedBefore, false);
  assert.equal(first.packageName, 'com.rto.challan.pay');

  // Graph should now contain the APK node and linked C2 domain
  const inv = await s.investigation.investigate(first.sha256);
  assert.equal(inv.found, true);

  // Second scan of the same APK detects prior scan history & graph record
  const second = await s.search.analyzeApk(user, apkBuf, 'RTO_Challan.apk');
  assert.equal(second.relatedScan?.scannedBefore, true);
  assert.equal(second.relatedScan?.foundInGraph, true);
  assert.ok((second.relatedScan?.scanCount ?? 0) >= 1);
});
