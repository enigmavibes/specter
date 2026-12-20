import { request } from '../core/http.js';
import { pool } from '../core/pool.js';

// Each site: profile URL + how to read presence from the response.
// present: status 200 (and optional body check). absent: 404. else: unknown.
const SITES = [
  ['GitHub', (u) => `https://github.com/${u}`],
  ['GitLab', (u) => `https://gitlab.com/${u}`],
  ['npm', (u) => `https://www.npmjs.com/~${u}`],
  ['PyPI', (u) => `https://pypi.org/user/${u}/`],
  ['Dev.to', (u) => `https://dev.to/${u}`],
  ['Reddit', (u) => `https://www.reddit.com/user/${u}`],
  ['Keybase', (u) => `https://keybase.io/${u}`],
  ['Replit', (u) => `https://replit.com/@${u}`],
  ['HackerOne', (u) => `https://hackerone.com/${u}`],
  ['Medium', (u) => `https://medium.com/@${u}`],
  ['Dribbble', (u) => `https://dribbble.com/${u}`],
  ['GitHubGist', (u) => `https://gist.github.com/${u}`],
  ['Gumroad', (u) => `https://${u}.gumroad.com`],
  ['itch.io', (u) => `https://${u}.itch.io`],
  ['Pastebin', (u) => `https://pastebin.com/u/${u}`],
  ['CodePen', (u) => `https://codepen.io/${u}`],
  ['Steam', (u) => `https://steamcommunity.com/id/${u}`],
  ['SoundCloud', (u) => `https://soundcloud.com/${u}`],
  ['Last.fm', (u) => `https://www.last.fm/user/${u}`],
  ['Chess.com', (u) => `https://www.chess.com/member/${u}`],
  ['LeetCode', (u) => `https://leetcode.com/${u}`],
  ['Kaggle', (u) => `https://www.kaggle.com/${u}`],
  ['Docker Hub', (u) => `https://hub.docker.com/u/${u}`],
  ['Behance', (u) => `https://www.behance.net/${u}`],
  ['Linktree', (u) => `https://linktr.ee/${u}`],
  ['Buy Me a Coffee', (u) => `https://www.buymeacoffee.com/${u}`],
  ['Telegram', (u) => `https://t.me/${u}`],
  ['TryHackMe', (u) => `https://tryhackme.com/p/${u}`],
  ['Bluesky', (u) => `https://bsky.app/profile/${u}.bsky.social`],
  ['Twitch', (u) => `https://www.twitch.tv/${u}`],
  ['Vimeo', (u) => `https://vimeo.com/${u}`],
  ['Patreon', (u) => `https://www.patreon.com/${u}`],
  ['Flickr', (u) => `https://www.flickr.com/people/${u}`],
  ['Bitbucket', (u) => `https://bitbucket.org/${u}/`],
  ['Wattpad', (u) => `https://www.wattpad.com/user/${u}`],
  ['Gitea', (u) => `https://gitea.com/${u}`],
  ['HackerNews', (u) => `https://news.ycombinator.com/user?id=${u}`],
];

export default {
  name: 'user',
  summary: 'Check whether a username exists across popular public platforms',
  usage: 'specter user <username> [--concurrency 16]',
  intrusive: false,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    const u = encodeURIComponent(target.replace(/^@/, ''));
    log.step(`Username ${c.bold(target)} across ${SITES.length} platforms`);

    const results = await pool(SITES, async ([name, make]) => {
      const url = make(u);
      try {
        const res = await request(url, { method: 'GET', timeout: opts.timeout || 8000, maxBytes: 80_000 });
        let state = 'unknown';
        if (res.status === 404 || res.status === 410) state = 'absent';
        else if (res.status === 200) state = 'present';
        else if (res.status >= 300 && res.status < 400) state = 'absent';
        return { name, url, status: res.status, state };
      } catch {
        return { name, url, status: 'ERR', state: 'unknown' };
      }
    }, { concurrency: opts.concurrency || 12, onProgress: (d, t) => log.status(`checking ${d}/${t}…`) });

    log.clearStatus();
    const rows = results.map((r) => r.value).filter(Boolean);
    const present = rows.filter((r) => r.state === 'present');

    for (const r of rows.sort((a, b) => order(a.state) - order(b.state))) {
      const mark = r.state === 'present' ? c.green('✓ found   ') : r.state === 'absent' ? c.dim('· free    ') : c.yellow('? unknown ');
      log.plain(`      ${mark} ${r.name.padEnd(12)} ${c.gray(r.url)}`);
    }
    log.plain('');
    log.ok(`${present.length} likely profiles found`);

    return { sections: [{ title: `Username — ${target}`, summary: `${present.length} found`, rows: rows.map((r) => ({ platform: r.name, state: r.state, status: r.status, url: r.url })), columns: ['platform', 'state', 'status', 'url'] }] };
  },
};

const order = (s) => (s === 'present' ? 0 : s === 'unknown' ? 1 : 2);
