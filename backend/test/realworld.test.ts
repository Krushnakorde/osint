import test from 'node:test';
import assert from 'node:assert/strict';
import {
  computeBinaryMetrics,
  parseDomainLines,
  parseDrebinCsv,
  parseIndiaSmsCsv,
  parseMetaMaskBlacklist,
  parseMewAddressList,
  parseSmsTsv,
  parseStalkerwareSamples,
  parseUniswapTokens,
  parseWalletLines,
} from '../scripts/evaluate-realworld.ts';

test('real-world dataset parsers handle genuine feed formats accurately', () => {
  assert.deepEqual(
    parseDomainLines('# comment\nhttps://evil-phish.top/login\nexample.com\nevil-phish.top\n'),
    ['evil-phish.top', 'example.com']
  );

  assert.deepEqual(
    parseMetaMaskBlacklist(JSON.stringify({ blacklist: ['Fake-MetaMask.io', 'not a domain'] })),
    ['fake-metamask.io']
  );

  assert.deepEqual(
    parseMewAddressList(
      JSON.stringify([
        { address: '0x098B716B8Aaf21512996dC57EB0615e2383E2f96' },
        { address: 'bad' },
      ])
    ),
    ['0x098b716b8aaf21512996dc57eb0615e2383e2f96']
  );

  assert.deepEqual(
    parseUniswapTokens(JSON.stringify([{ address: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48' }])),
    ['0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48']
  );

  assert.deepEqual(
    parseWalletLines('# btc\n13AM4VW2dhxYgXeQepoHkHSQuy6NgaEb94\ninvalid\n', 'btc'),
    ['13AM4VW2dhxYgXeQepoHkHSQuy6NgaEb94']
  );

  assert.deepEqual(parseSmsTsv('ham\tOk lar... Joking wif u oni...\nspam\tURGENT! Win prize now\n'), [
    { label: 'ham', text: 'Ok lar... Joking wif u oni...' },
    { label: 'spam', text: 'URGENT! Win prize now' },
  ]);

  assert.deepEqual(parseIndiaSmsCsv('label,message\nspam,"Your SBI KYC expired"\nham,"See you at 5"\n'), [
    { label: 'spam', text: 'Your SBI KYC expired' },
    { label: 'ham', text: 'See you at 5' },
  ]);

  const stalkers = parseStalkerwareSamples(
    `sha256,package,certificate\n${'a'.repeat(64)},com.spy.app,${'b'.repeat(40)}\n`
  );
  assert.equal(stalkers.length, 1);
  assert.equal(stalkers[0]?.pkg, 'com.spy.app');

  const drebin = parseDrebinCsv(
    'READ_SMS,BIND_ACCESSIBILITY_SERVICE,class\n1,1,S\n0,0,B\n',
    10
  );
  assert.equal(drebin.length, 2);
  assert.equal(drebin[0]?.isMalware, true);
  assert.deepEqual(drebin[0]?.permissions, ['BIND_ACCESSIBILITY_SERVICE', 'READ_SMS']);
  assert.equal(drebin[1]?.isMalware, false);
});

test('computeBinaryMetrics calculates TP/FP/TN/FN, precision, recall, FPR, and F1', () => {
  const m = computeBinaryMetrics(
    'web',
    'test',
    [
      { id: '1', expectedFraud: true, predictedFraud: true, ms: 0.1 },
      { id: '2', expectedFraud: true, predictedFraud: false, ms: 0.2 },
      { id: '3', expectedFraud: false, predictedFraud: false, ms: 0.1 },
      { id: '4', expectedFraud: false, predictedFraud: true, ms: 0.2 },
    ],
    ['src'],
    'note'
  );
  assert.equal(m.tp, 1);
  assert.equal(m.fn, 1);
  assert.equal(m.tn, 1);
  assert.equal(m.fp, 1);
  assert.equal(m.accuracyPct, 50);
  assert.equal(m.precisionPct, 50);
  assert.equal(m.recallPct, 50);
  assert.equal(m.fprPct, 50);
  assert.equal(m.f1, 0.5);
});
