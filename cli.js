#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { writeFile } from 'node:fs/promises';
import { InspectionError } from './lib.js';
import { normalizeCliTarget } from './cli-target.js';
import { formatReport, terminalText } from './cli-format.js';
import { serverChainPem } from './public/export.js';

const help = `TLS Inspector — CLI

  npm run cli -- <domain[:port] | https://URL> [options]

  --lang de|en          Sprache / language (default: de)
  --json               Maschinenlesbare Ausgabe / JSON output
  --verbose            Zusätzliche Zertifikatsdetails / certificate details
  --no-color           Keine ANSI-Farben / no ANSI colors
  --allow-private      Interne Domains/IPs erlauben / allow local targets
  --export-chain FILE  Gesendete Serverkette als PEM / server chain PEM
  --export-leaf FILE   Serverzertifikat als PEM / leaf certificate PEM
  --help               Hilfe / help

Exit codes: 0 = checks passed (revocation not checked),
            1 = certificate checks failed, 2 = input/network/export error.
Exports never overwrite existing files.
`;

let options;
const reportOptions = stream => ({
  lang: options?.values.lang, verbose: options?.values.verbose,
  width: stream.columns || 80,
  color: Boolean(stream.isTTY && !options?.values['no-color'] && !('NO_COLOR' in process.env) && process.env.TERM !== 'dumb')
});
try {
  options = parseArgs({ allowPositionals: true, options: {
    lang: { type: 'string', default: 'de' }, json: { type: 'boolean' }, verbose: { type: 'boolean' },
    'no-color': { type: 'boolean' }, 'export-chain': { type: 'string' }, 'export-leaf': { type: 'string' },
    'allow-private': { type: 'boolean' },
    help: { type: 'boolean', short: 'h' }
  } });
  if (options.values.help) { process.stdout.write(help); }
  else {
    if (!['de', 'en'].includes(options.values.lang) || options.positionals.length !== 1) throw new InspectionError('INVALID_ARGUMENTS');
    const input = options.positionals[0];
    const target = normalizeCliTarget(input, options.values['allow-private']);
    const started = performance.now();
    // Lazy import: --help works even without provisioned OpenSSL libraries.
    const { inspect } = await import('./inspection.js');
    const result = { ...await inspect(target, { allowPrivate: options.values['allow-private'] }), durationMs: performance.now() - started };
    for (const [option, pem] of [['export-chain', serverChainPem(result.certificates)], ['export-leaf', result.certificates[0].pem]]) {
      if (options.values[option]) await writeFile(options.values[option], pem, { flag: 'wx', mode: 0o600 });
    }
    process.stdout.write(options.values.json ? `${JSON.stringify(result, null, 2)}\n` : formatReport(result, reportOptions(process.stdout)));
    process.exitCode = result.connection.authorized && result.connection.hostnameMatches && result.validity.validNow ? 0 : 1;
  }
} catch (error) {
  const code = error.code || 'CHECK_FAILED';
  if (options?.values.json) process.stdout.write(`${JSON.stringify({ error: { code }, ...(error.partial ? { partial: error.partial } : {}) }, null, 2)}\n`);
  else {
    process.stderr.write(`TLS Inspector: ${terminalText(code)}\n`);
    if (error.partial) process.stderr.write(formatReport(error.partial, reportOptions(process.stderr)));
    if (!options || code === 'INVALID_ARGUMENTS') process.stderr.write(help);
  }
  process.exitCode = 2;
}
