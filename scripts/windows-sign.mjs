// Code signing of the Windows app (scripts/build-desktop.mjs). Two ways, picked by the environment:
//
// - Azure Artifact Signing (the release workflow): AZURE_SIGNING_ENDPOINT (the account's region endpoint, e.g.
//   https://weu.codesigning.azure.net), AZURE_SIGNING_ACCOUNT, AZURE_SIGNING_PROFILE (the certificate profile) and
//   AZURE_SIGNING_DLIB (Azure.CodeSigning.Dlib.dll, x64, from the NuGet package Microsoft.ArtifactSigning.Client).
//   signtool hands the digest to the dlib, which signs it in Azure with the signed-in identity (DefaultAzureCredential:
//   in CI the azure/login OIDC session).
// - A .pfx certificate: WINDOWS_CERT_FILE and WINDOWS_CERT_PASSWORD.
//
// Without either the app stays unsigned. signtool is the Windows SDK's (10.0.22621 or newer, which knows /dlib;
// SIGNTOOL overrides the path). Squirrel signs what it adds itself (Update.exe, the stub executables, Setup.exe) with its
// own old signtool.exe, which knows no /dlib: `squirrelVendor` gives it a copy of its tool folder with the SDK's
// signtool in its place.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const PFX_TIMESTAMP = 'http://timestamp.digicert.com';
const AZURE_TIMESTAMP = 'http://timestamp.acs.microsoft.com';

/** How to sign, from the environment: {kind: 'azure', …} | {kind: 'pfx', …} | null (unsigned). */
export function signMode(env = process.env) {
  const azure = ['AZURE_SIGNING_ENDPOINT', 'AZURE_SIGNING_ACCOUNT', 'AZURE_SIGNING_PROFILE'];
  const set = azure.filter((k) => env[k]);
  if (set.length && set.length < azure.length) throw new Error(`Azure signing needs ${azure.join(', ')} (missing: ${azure.filter((k) => !env[k]).join(', ')}).`);
  if (set.length) {
    if (!env.AZURE_SIGNING_DLIB) throw new Error('Azure signing needs AZURE_SIGNING_DLIB (the path of Azure.CodeSigning.Dlib.dll).');
    return { kind: 'azure', endpoint: env.AZURE_SIGNING_ENDPOINT, account: env.AZURE_SIGNING_ACCOUNT, profile: env.AZURE_SIGNING_PROFILE, dlib: env.AZURE_SIGNING_DLIB };
  }
  if (env.WINDOWS_CERT_FILE) return { kind: 'pfx', file: env.WINDOWS_CERT_FILE, password: env.WINDOWS_CERT_PASSWORD || '' };
  return null;
}

/** The metadata file the Azure dlib reads (account and certificate profile). */
export function azureMetadata(mode) {
  return { Endpoint: mode.endpoint, CodeSigningAccountName: mode.account, CertificateProfileName: mode.profile };
}

/** signtool's options after `sign`, without the files. `metadata`: the path of the Azure metadata file. */
export function signArgs(mode, metadata) {
  if (mode.kind === 'azure') return ['/fd', 'SHA256', '/tr', AZURE_TIMESTAMP, '/td', 'SHA256', '/dlib', mode.dlib, '/dmdf', metadata];
  return ['/fd', 'SHA256', '/tr', PFX_TIMESTAMP, '/td', 'SHA256', '/f', mode.file, '/p', mode.password];
}

/** The same options as one string for Squirrel's --signWithParams (it runs `signtool sign <params> "<file>"`). */
export function squirrelParams(mode, metadata) {
  return signArgs(mode, metadata)
    .map((a) => (/[\s"]/.test(a) || a === '' ? `"${a.replace(/"/g, '\\"')}"` : a))
    .join(' ');
}

/** "10.0.26100.0" > "10.0.22621.0". */
function compareVersions(a, b) {
  const x = a.split('.').map(Number);
  const y = b.split('.').map(Number);
  for (let i = 0; i < Math.max(x.length, y.length); i++) if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) - (y[i] || 0);
  return 0;
}

/** The newest x64 signtool.exe of the installed Windows 10/11 SDKs (or SIGNTOOL). */
export function findSigntool(env = process.env, exists = fs.existsSync, list = (d) => fs.readdirSync(d)) {
  if (env.SIGNTOOL) {
    if (!exists(env.SIGNTOOL)) throw new Error(`SIGNTOOL ${env.SIGNTOOL} is not there.`);
    return env.SIGNTOOL;
  }
  const kits = path.win32.join(env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)', 'Windows Kits', '10', 'bin');
  let versions = [];
  try {
    versions = list(kits).filter((v) => /^10\.\d+\.\d+\.\d+$/.test(v));
  } catch {}
  versions.sort(compareVersions).reverse();
  for (const v of versions) {
    if (compareVersions(v, '10.0.22621.0') < 0) break; // older ones know no /dlib
    const tool = path.win32.join(kits, v, 'x64', 'signtool.exe');
    if (exists(tool)) return tool;
  }
  throw new Error(`No signtool.exe of Windows SDK 10.0.22621 or newer in ${kits}. Install the Windows SDK or set SIGNTOOL.`);
}

/** A signer for this build: sign(files), squirrelParams, squirrelVendor(vendorDir), done(). Null when unsigned. */
export function createSigner(env = process.env) {
  const mode = signMode(env);
  if (!mode) return null;
  if (mode.kind === 'pfx' && !fs.existsSync(mode.file)) throw new Error(`WINDOWS_CERT_FILE ${mode.file} is not there.`);
  if (mode.kind === 'azure' && !fs.existsSync(mode.dlib)) throw new Error(`AZURE_SIGNING_DLIB ${mode.dlib} is not there.`);
  const signtool = findSigntool(env);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'taskdesk-sign-'));
  const metadata = path.join(tmp, 'metadata.json');
  if (mode.kind === 'azure') fs.writeFileSync(metadata, `${JSON.stringify(azureMetadata(mode), null, 2)}\n`);
  const label = mode.kind === 'azure' ? `Azure Artifact Signing (${mode.account}/${mode.profile})` : 'the certificate of WINDOWS_CERT_FILE';

  return {
    kind: mode.kind,
    label,
    signtool,
    squirrelParams: squirrelParams(mode, metadata),
    /** Signs the files that carry no signature yet (Electron ships some DLLs signed by Microsoft: they stay as they are). */
    sign(files) {
      const todo = unsigned(files);
      if (!todo.length) return [];
      const r = spawnSync(signtool, ['sign', ...signArgs(mode, metadata), ...todo], { encoding: 'utf8' });
      if (r.status !== 0) {
        // signtool's output carries no secret (the password is an argument, not printed).
        process.stderr.write(r.stdout || '');
        process.stderr.write(r.stderr || '');
        throw new Error(`signtool failed (exit ${r.status ?? r.signal}).`);
      }
      return todo;
    },
    /** A copy of Squirrel's tool folder whose signtool.exe is the SDK's. */
    squirrelVendor(vendor) {
      const copy = path.join(tmp, 'squirrel-vendor');
      fs.cpSync(vendor, copy, { recursive: true });
      const sdk = path.dirname(signtool);
      fs.copyFileSync(signtool, path.join(copy, 'signtool.exe'));
      // signtool's manifest names private assemblies next to it (Microsoft.Windows.Build.*.dll): they come along.
      const along = fs.readdirSync(sdk).filter((f) => /^signtool\.exe\.manifest$/i.test(f) || /^Microsoft\.Windows\.Build\./i.test(f) || /^(appx\w*|opcservices|mssign32|wintrust)\.dll$/i.test(f));
      for (const f of along) fs.copyFileSync(path.join(sdk, f), path.join(copy, f));
      console.log(`Squirrel signs with ${signtool} (with ${along.join(', ') || 'no other file'}).`);
      return copy;
    },
    done() {
      fs.rmSync(tmp, { recursive: true, force: true });
    },
  };
}

/** The files of `files` without an Authenticode signature (PowerShell's Get-AuthenticodeSignature). */
function unsigned(files) {
  if (!files.length) return [];
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'taskdesk-sigs-'));
  const list = path.join(dir, 'files.txt');
  const script = path.join(dir, 'status.ps1');
  fs.writeFileSync(list, files.join('\r\n'));
  fs.writeFileSync(script, "param([string]$List)\r\nforeach ($f in Get-Content -LiteralPath $List) { if ($f) { Write-Output ('{0}|{1}' -f (Get-AuthenticodeSignature -LiteralPath $f).Status, $f) } }\r\n");
  // Without PSModulePath: started from PowerShell 7 it points at 7's modules, which Windows PowerShell cannot load.
  const env = { ...process.env };
  for (const k of Object.keys(env)) if (k.toLowerCase() === 'psmodulepath') delete env[k];
  const r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', script, '-List', list], { encoding: 'utf8', env });
  fs.rmSync(dir, { recursive: true, force: true });
  if (r.status !== 0) throw new Error(`Could not read the signatures: ${r.stderr || r.stdout}`);
  const rows = r.stdout.split(/\r?\n/).map((s) => s.trim()).filter(Boolean).map((l) => [l.slice(0, l.indexOf('|')), l.slice(l.indexOf('|') + 1)]);
  if (rows.length !== files.length) throw new Error(`Read ${rows.length} signatures for ${files.length} files: ${r.stdout}${r.stderr}`);
  return rows.filter(([status]) => status === 'NotSigned').map(([, f]) => f);
}

/**
 * Version info stamped onto Squirrel.exe (installed and self-updated as Update.exe). Without it Update.exe has blank
 * FileDescription, ProductName and CompanyName, so Windows 11 Startup apps and its sign-in toast call Dreamshift
 * "Update" with no publisher (#5737).
 */
export function updateExeVersionInfo(version) {
  return {
    'file-version': version,
    'product-version': version,
    'version-string': {
      ProductName: 'Dreamshift',
      FileDescription: 'Dreamshift',
      CompanyName: 'Dreamshift',
      LegalCopyright: 'MIT License, Dreamshift contributors',
      OriginalFilename: 'Update.exe',
      InternalFilename: 'Update',
    },
  };
}

/**
 * Prepares a copy of electron-winstaller's vendor folder for createWindowsInstaller: swaps in the SDK signtool when
 * signing (`signer.squirrelVendor`) and stamps Squirrel.exe with Dreamshift's version info so Update.exe carries
 * Dreamshift's name and publisher. Never mutates node_modules.
 */
export async function prepareSquirrelVendor({ vendor, version, rceditFn, signer = null }) {
  let ownTmp = null;
  let dir;
  if (signer) {
    dir = signer.squirrelVendor(vendor);
  } else {
    ownTmp = fs.mkdtempSync(path.join(os.tmpdir(), 'taskdesk-squirrel-'));
    dir = path.join(ownTmp, 'squirrel-vendor');
    fs.cpSync(vendor, dir, { recursive: true });
  }
  const cleanup = () => {
    if (ownTmp) fs.rmSync(ownTmp, { recursive: true, force: true });
  };
  try {
    await rceditFn(path.join(dir, 'Squirrel.exe'), updateExeVersionInfo(version));
  } catch (err) {
    cleanup();
    throw err;
  }
  return { vendor: dir, cleanup };
}

/** Every file Windows runs code from, in a folder (exe, dll, node). */
export function peFiles(dir) {
  const out = [];
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) out.push(...peFiles(p));
    else if (/\.(exe|dll|node)$/i.test(e.name)) out.push(p);
  }
  return out;
}
