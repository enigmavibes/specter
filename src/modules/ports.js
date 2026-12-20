import net from 'node:net';
import { pool } from '../core/pool.js';
import { TOP_PORTS } from '../core/wordlists.js';
import { hostOf } from '../core/scope.js';

function parsePorts(spec) {
  if (!spec || spec === 'top') return Object.keys(TOP_PORTS).map(Number).sort((a, b) => a - b);
  const set = new Set();
  for (const part of spec.split(',')) {
    const m = part.trim().match(/^(\d+)-(\d+)$/);
    if (m) { for (let p = +m[1]; p <= +m[2]; p++) set.add(p); }
    else if (/^\d+$/.test(part.trim())) set.add(+part.trim());
  }
  return [...set].filter((p) => p > 0 && p < 65536).sort((a, b) => a - b);
}

function check(host, port, timeout) {
  return new Promise((resolve) => {
    const sock = new net.Socket();
    let done = false;
    const finish = (open) => { if (done) return; done = true; sock.destroy(); resolve(open); };
    sock.setTimeout(timeout);
    sock.once('connect', () => finish(true));
    sock.once('timeout', () => finish(false));
    sock.once('error', () => finish(false));
    sock.connect(port, host);
  });
}

export default {
  name: 'ports',
  summary: 'TCP connect port scan (top ports by default, or --ports 1-1024)',
  usage: 'specter ports <host> [--ports top|22,80,443|1-1024] [--concurrency 100]',
  intrusive: true,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    const host = hostOf(target);
    const ports = parsePorts(opts.ports);
    log.step(`TCP scan of ${c.bold(host)} ${c.dim(`(${ports.length} ports)`)}`);

    const timeout = opts.timeout || 2000;
    const open = [];
    const results = await pool(ports, async (port) => {
      const isOpen = await check(host, port, timeout);
      if (isOpen) {
        const svc = TOP_PORTS[port] || 'unknown';
        open.push({ port, service: svc });
        log.find(`${String(port).padEnd(6)} ${c.green('open')}   ${c.gray(svc)}`);
      }
      return isOpen;
    }, { concurrency: opts.concurrency || 100, rate: opts.rate || 0, onProgress: (d, t) => log.status(`scanned ${d}/${t}…`) });

    log.clearStatus();
    open.sort((a, b) => a.port - b.port);
    if (!open.length) log.warn('No open ports found (host may be down, filtered, or all closed).');
    else log.ok(`${open.length} open port${open.length > 1 ? 's' : ''} of ${ports.length} scanned`);

    return { sections: [{ title: `Open ports — ${host}`, summary: `${open.length}/${ports.length} open`, rows: open, columns: ['port', 'service'] }] };
  },
};
