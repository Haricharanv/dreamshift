import { test } from 'node:test';
import assert from 'node:assert/strict';
import { signMode, signArgs, squirrelParams, azureMetadata, findSigntool } from './windows-sign.mjs';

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
