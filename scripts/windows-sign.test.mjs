import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { signMode, signArgs, squirrelParams, azureMetadata, findSigntool, updateExeVersionInfo, prepareSquirrelVendor } from './windows-sign.mjs';

const azureEnv = {
  AZURE_SIGNING_ENDPOINT: 'https://weu.codesigning.azure.net',
  AZURE_SIGNING_ACCOUNT: 'example-account',
  AZURE_SIGNING_PROFILE: 'example-profile',
  AZURE_SIGNING_DLIB: 'D:\\t\\Azure.CodeSigning.Dlib.dll',
};

test('signMode: unsigned, pfx, azure (azure wins), incomplete azure fails', () => {
  assert.equal(signMode({}), null);
  assert.deepEqual(signMode({ WINDOWS_CERT_FILE: 'c.pfx', WINDOWS_CERT_PASSWORD: 'pw' }), { kind: 'pfx', file: 'c.pfx', password: 'pw' });
  assert.equal(signMode({ ...azureEnv, WINDOWS_CERT_FILE: 'c.pfx' }).kind, 'azure');
  assert.throws(() => signMode({ AZURE_SIGNING_ENDPOINT: 'x' }), /missing: AZURE_SIGNING_ACCOUNT, AZURE_SIGNING_PROFILE/);
  assert.throws(() => signMode({ ...azureEnv, AZURE_SIGNING_DLIB: '' }), /AZURE_SIGNING_DLIB/);
});

test('signArgs and the Azure metadata', () => {
  const azure = signMode(azureEnv);
  assert.deepEqual(signArgs(azure, 'm.json'), ['/fd', 'SHA256', '/tr', 'http://timestamp.acs.microsoft.com', '/td', 'SHA256', '/dlib', azureEnv.AZURE_SIGNING_DLIB, '/dmdf', 'm.json']);
  assert.deepEqual(azureMetadata(azure), { Endpoint: 'https://weu.codesigning.azure.net', CodeSigningAccountName: 'example-account', CertificateProfileName: 'example-profile' });
  const pfx = signMode({ WINDOWS_CERT_FILE: 'C:\\my certs\\c.pfx', WINDOWS_CERT_PASSWORD: '' });
  assert.equal(squirrelParams(pfx), '/fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /f "C:\\my certs\\c.pfx" /p ""');
});

test('findSigntool: newest SDK that knows /dlib, SIGNTOOL first', () => {
  const kits = 'C:\\K\\Windows Kits\\10\\bin';
  const have = new Set([`${kits}\\10.0.26100.0\\x64\\signtool.exe`, `${kits}\\10.0.22621.0\\x64\\signtool.exe`, `${kits}\\10.0.19041.0\\x64\\signtool.exe`]);
  const env = { 'ProgramFiles(x86)': 'C:\\K' };
  const list = () => ['10.0.19041.0', '10.0.26100.0', '10.0.22621.0', 'x64'];
  assert.equal(findSigntool(env, (p) => have.has(p), list), `${kits}\\10.0.26100.0\\x64\\signtool.exe`);
  assert.throws(() => findSigntool(env, (p) => p.includes('19041'), list), /22621 or newer/);
  assert.equal(findSigntool({ SIGNTOOL: 'C:\\s.exe' }, () => true, list), 'C:\\s.exe');
});

test('updateExeVersionInfo stamps Dreamshift name and publisher onto Update.exe (#5737)', () => {
  assert.deepEqual(updateExeVersionInfo('0.6.366'), {
    'file-version': '0.6.366',
    'product-version': '0.6.366',
    'version-string': {
      ProductName: 'Dreamshift',
      FileDescription: 'Dreamshift',
      CompanyName: 'Dreamshift',
      LegalCopyright: 'MIT License, Dreamshift contributors',
      OriginalFilename: 'Update.exe',
      InternalFilename: 'Update',
    },
  });
});

test('prepareSquirrelVendor stamps a copy of Squirrel.exe without mutating the source (unsigned and signed)', async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'td-vendor-test-'));
  try {
    const src = path.join(base, 'vendor');
    fs.mkdirSync(src);
    fs.writeFileSync(path.join(src, 'Squirrel.exe'), 'original');

    // Unsigned: copies into its own temp folder, stamps Squirrel.exe there, and cleanup removes it.
    const unsignedCalls = [];
    const u = await prepareSquirrelVendor({
      vendor: src,
      version: '0.6.366',
      rceditFn: async (exe, opts) => {
        unsignedCalls.push({ exe, opts });
        fs.writeFileSync(exe, 'stamped');
      },
    });
    assert.notEqual(u.vendor, src);
    assert.equal(fs.readFileSync(path.join(src, 'Squirrel.exe'), 'utf8'), 'original');
    assert.equal(fs.readFileSync(path.join(u.vendor, 'Squirrel.exe'), 'utf8'), 'stamped');
    assert.deepEqual(unsignedCalls, [{ exe: path.join(u.vendor, 'Squirrel.exe'), opts: updateExeVersionInfo('0.6.366') }]);
    u.cleanup();
    assert.equal(fs.existsSync(u.vendor), false);

    // Unsigned error path: cleans up the temp copy before rethrowing.
    let failedDir = null;
    await assert.rejects(
      prepareSquirrelVendor({
        vendor: src,
        version: '0.6.366',
        rceditFn: async (exe) => {
          failedDir = path.dirname(exe);
          throw new Error('rcedit boom');
        },
      }),
      /rcedit boom/,
    );
    assert.ok(failedDir && !fs.existsSync(failedDir));

    // Signed: delegates copying to signer.squirrelVendor and leaves its lifetime to signer.done().
    const signedDir = path.join(base, 'signed-vendor');
    const signedCalls = [];
    const signer = {
      squirrelVendor: (v) => {
        assert.equal(v, src);
        fs.cpSync(v, signedDir, { recursive: true });
        return signedDir;
      },
    };
    const s = await prepareSquirrelVendor({
      vendor: src,
      version: '0.6.367',
      signer,
      rceditFn: async (exe, opts) => {
        signedCalls.push({ exe, opts });
        fs.writeFileSync(exe, 'signed-stamped');
      },
    });
    assert.equal(s.vendor, signedDir);
    assert.equal(fs.readFileSync(path.join(src, 'Squirrel.exe'), 'utf8'), 'original');
    assert.equal(fs.readFileSync(path.join(signedDir, 'Squirrel.exe'), 'utf8'), 'signed-stamped');
    assert.deepEqual(signedCalls, [{ exe: path.join(signedDir, 'Squirrel.exe'), opts: updateExeVersionInfo('0.6.367') }]);
    s.cleanup();
    assert.equal(fs.existsSync(signedDir), true);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('build-desktop.mjs passes Squirrel vendor through prepareSquirrelVendor unconditionally', () => {
  const src = fs.readFileSync(path.join(import.meta.dirname, 'build-desktop.mjs'), 'utf8');
  assert.match(src, /prepareSquirrelVendor\(\{/);
  assert.match(src, /vendorDirectory: squirrel\.vendor/);
  assert.match(src, /squirrel\.cleanup\(\)/);
});
